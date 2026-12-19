// Run only against a disposable local deployment. Creates synthetic accounts and events.
const assert = require('node:assert/strict')
const { randomBytes } = require('node:crypto')
const { execFileSync } = require('node:child_process')
const local = process.argv.includes('--local')
const port = process.env.SIF_PORT || '3000'
if (!/^\d{1,5}$/.test(port) || Number(port)>65535 || Number(port)<1) throw Error('Invalid port')
const base = 'http://127.0.0.1:'+port
const suffix = randomBytes(6).toString('hex')
const password = randomBytes(24).toString('hex')
const admin = 'admin-'+suffix+'@example.test', target = 'target-'+suffix+'@example.test'
async function req(path, expected, {body, token, ua='SIF-Deployment-Smoke', method=body?'POST':'GET'}={}) {
  const response=await fetch(base+path,{method,headers:{'Content-Type':'application/json','User-Agent':ua,'Accept-Language':'en-US',...(token?{Authorization:'Bearer '+token}:{})},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(10000)})
  assert.equal(response.status,expected,path)
  return response.json()
}
async function main() {
  await req('/live',200)
  await req('/ready',200)
  await req('/health',403)
  assert.equal((await fetch(base+'/dashboard/')).status,200)
  for (const email of [admin,target]) await req('/auth/register',201,{body:{username:email.split('@')[0],email,password,role:'admin'}})
  const t = await req('/auth/login',200,{body:{email:target,password}})
  await req('/api/dashboard/summary',403,{token:t.token})
  await req('/health',200,{token:t.token})
  await req('/health',401,{token:t.token,ua:'Changed-Deployment-Context'})
  const rotated=await req('/auth/reauthenticate',200,{token:t.token,body:{password},ua:'Changed-Deployment-Context'})
  await req('/health',403,{token:t.token})
  await req('/health',200,{token:rotated.token,ua:'Changed-Deployment-Context'})
  // Explicit local mode uses migrator credentials from the shell; default uses Compose.
  if (local) {
    assert.equal(process.env.DB_USER,'sif_migrator')
    execFileSync(process.execPath,['src/db/setRole.js',admin,'admin'],{stdio:'inherit'})
  } else {
    execFileSync('docker',['compose','run','--rm','--no-deps','migrate','node','src/db/setRole.js',admin,'admin'],{stdio:'inherit'})
  }
  const a=await req('/auth/login',200,{body:{email:admin,password}})
  const alerts=await req('/api/dashboard/alerts?status=open',200,{token:a.token})
  const alert=alerts.items.find(row=>row.username===target.split('@')[0])
  assert.ok(alert,'Expected persisted contextual alert')
  await req('/api/dashboard/alerts/'+alert.alert_id+'/acknowledge',200,{method:'POST',token:a.token})
  await req('/api/dashboard/sessions/'+rotated.sessionId+'/terminate',200,{method:'POST',token:a.token})
  await req('/health',403,{token:rotated.token,ua:'Changed-Deployment-Context'})
  const actions=await req('/api/dashboard/actions',200,{token:a.token})
  assert.ok(actions.items.some(row=>row.action==='alert_acknowledged'))
  assert.ok(actions.items.some(row=>row.action==='session_terminated'))
  await req('/auth/logout',200,{method:'POST',token:a.token})
  console.log('Deployment smoke passed: readiness, authentication, challenge, rotation, RBAC, alert, termination and logout.')
}
main().catch(err=>{console.error(err.message);process.exitCode=1})
