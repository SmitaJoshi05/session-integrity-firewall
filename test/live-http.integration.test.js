const { test } = require('node:test')
const assert = require('node:assert/strict')
const { randomBytes } = require('node:crypto')
const { once } = require('node:events')
const connection = require('../src/db/connection')
const { createTestDatabase } = require('../scripts/lib/testDatabase')
const { createApp } = require('../src/app')
const { setUserRole } = require('../src/services/dashboard')
const { hashToken } = require('../src/utils/hash')

test('live PostgreSQL HTTP: authentication, concurrent reuse, step-up, RBAC and actions', {
  skip: process.env.SIF_TEST_POSTGRES !== '1', timeout: 90000
}, async () => {
  const fixture = await createTestDatabase()
  const original = {query:connection.query,connect:connection.connect}
  Object.assign(connection,fixture.database)
  process.env.JWT_SECRET=randomBytes(32).toString('hex')
  process.env.JWT_EXPIRES_IN='1h'
  process.env.TRUST_PROXY='127.0.0.1'
  Object.assign(process.env,{SIF_RISK_IP_WEIGHT:'55',SIF_RISK_UA_WEIGHT:'45',SIF_RISK_DEVICE_WEIGHT:'45',
    SIF_RISK_RECENT_CONTEXT_WEIGHT:'95',SIF_RISK_BLOCK_THRESHOLD:'90',SIF_CONTEXT_WINDOW_SECONDS:'120'})
  let server
  try {
    server=createApp().listen(0,'127.0.0.1')
    await once(server,'listening')
    const base='http://127.0.0.1:'+server.address().port
    const password='valid local integration password'
    async function req(path,{method='GET',body,token,ip='198.51.100.1',ua='SIF-Integration'}={}) {
      const response=await fetch(base+path,{method,headers:{'User-Agent':ua,'Accept-Language':'en-US','X-Forwarded-For':ip,
        ...(token?{Authorization:'Bearer '+token}:{}),...(body?{'Content-Type':'application/json'}:{})},
      body:body?JSON.stringify(body):undefined})
      return {status:response.status,data:await response.json()}
    }
    async function register(name,role) {
      const email=name+'@example.test'
      // Public registration must ignore attempted privilege assignment.
      const response=await req('/auth/register',{method:'POST',body:{username:name,email,password,role:'admin'}})
      assert.equal(response.status,201)
      assert.equal((await connection.query('SELECT role FROM users WHERE email=$1',[email])).rows[0].role,'user')
      if(role) assert.equal(await setUserRole(email,role),true)
      return email
    }
    assert.equal((await req('/ready')).status,200)
    const user=await register('ordinary'),analyst=await register('analyst','analyst'),admin=await register('admin','admin')
    async function login(email) {
      const response=await req('/auth/login',{method:'POST',body:{email,password}})
      assert.equal(response.status,200);return response.data
    }
    const a=await login(user), b=await login(user), an=await login(analyst), ad=await login(admin)
    assert.equal((await req('/health',{token:a.token})).status,200)
    assert.equal((await req('/health',{token:'invalid'})).status,403)
    assert.equal((await req('/api/dashboard/summary',{token:a.token})).status,403)
    assert.equal((await req('/health',{token:b.token,ua:'Changed-UA'})).status,401)
    const bad=await req('/auth/reauthenticate',{method:'POST',token:b.token,ua:'Changed-UA',body:{password:'wrong'}})
    assert.equal(bad.status,401)
    const rotated=await req('/auth/reauthenticate',{method:'POST',token:b.token,ua:'Changed-UA',body:{password}})
    assert.equal(rotated.status,200)
    assert.equal((await req('/health',{token:b.token})).status,403)
    assert.equal((await req('/health',{token:rotated.data.token,ua:'Changed-UA'})).status,200)
    // Same token, two contexts concurrently against real row locks.
    const decisions=await Promise.all([req('/health',{token:a.token,ip:'198.51.100.2'}),req('/health',{token:a.token})])
    assert.ok(decisions.some(r=>r.status===403))
    assert.equal((await connection.query('SELECT status FROM active_sessions WHERE token_hash=$1',[hashToken(a.token)])).rows[0].status,'blocked')
    assert.equal((await req('/health',{token:a.token})).status,403)
    const alerts=await req('/api/dashboard/alerts?status=open',{token:an.token})
    assert.equal(alerts.status,200);assert.ok(alerts.data.items.some(item=>item.severity==='critical'))
    const critical=alerts.data.items.find(item=>item.severity==='critical')
    assert.equal((await req('/api/dashboard/alerts/'+critical.alert_id+'/acknowledge',{method:'POST',token:an.token})).status,200)
    assert.equal((await req('/api/dashboard/sessions/'+rotated.data.sessionId+'/terminate',{method:'POST',token:an.token})).status,403)
    assert.equal((await req('/api/dashboard/sessions/'+rotated.data.sessionId+'/terminate',{method:'POST',token:ad.token})).status,200)
    assert.equal((await req('/health',{token:rotated.data.token,ua:'Changed-UA'})).status,403)
    assert.equal((await req('/api/dashboard/summary',{token:ad.token})).status,200)
    const actions=await req('/api/dashboard/actions',{token:ad.token})
    assert.ok(actions.data.items.some(item=>item.action==='session_terminated'))
    assert.ok(actions.data.items.some(item=>item.action==='alert_acknowledged'))
    await setUserRole(analyst,'user')
    assert.equal((await req('/api/dashboard/events',{token:an.token})).status,403)
  } finally {
    if(server) await new Promise(resolve=>server.close(resolve))
    Object.assign(connection,original)
    await fixture.close()
  }
})
