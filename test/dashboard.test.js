const { test, before, after } = require('node:test')
const assert = require('node:assert/strict')
const { once } = require('node:events')
const { randomBytes, randomUUID } = require('node:crypto')
process.env.JWT_SECRET=randomBytes(32).toString('hex')
delete process.env.TRUST_PROXY
const db=require('../src/db/connection')
const { issueToken }=require('../src/utils/jwt')
const { hashValue,hashToken,buildDeviceHash }=require('../src/utils/hash')
const { createApp }=require('../src/app')
const context={ip:'127.0.0.1',ua:'Dashboard-Test',lang:'en'}
const roles=new Map([[1,'admin'],[2,'analyst'],[3,'user']])
const tokens={},sessions=new Map(), actions=[]
let alertOpen=true, roleCheckFailed=false, server, base
for(const id of roles.keys()){
  const token=issueToken({userId:id});tokens[id]=token
  sessions.set(hashToken(token),{session_id:randomUUID(),user_id:id,ip_hash:hashValue(context.ip),ua_hash:hashValue(context.ua),device_hash:buildDeviceHash(context.ip,context.ua,context.lang),status:'active'})
}
const originalQuery=db.query,originalConnect=db.connect
db.query=async(sql,params=[])=>{
  if(['BEGIN','COMMIT','ROLLBACK'].includes(sql))return {rows:[]}
  if(sql.includes('SELECT session_id,')&&sql.includes('FROM active_sessions')){
    const row=sessions.get(params[0]);return {rows:row?.status==='active'&&row.user_id===params[1]?[{...row,recent_cross_ip:false}]:[]}
  }
  if(sql.includes('SET observed_ip_hash'))return {rowCount:1}
  if(sql.includes('INSERT INTO session_events'))return {rows:[]}
  if(sql.includes('SELECT id, username, role')){
    if(roleCheckFailed)throw Error('private db detail')
    return {rows:[{id:params[0],username:'operator'+params[0],role:roles.get(params[0])}]}
  }
  if(sql.includes('SELECT u.role FROM users'))return {rows:[{role:roles.get(params[0])}]}
  if(sql.includes('UPDATE active_sessions SET status=')){
    const row=[...sessions.values()].find(s=>s.session_id===params[0]&&s.status==='active')
    if(!row)return {rowCount:0};row.status='terminated';return {rowCount:1}
  }
  if(sql.includes('UPDATE security_alerts SET')){
    if(!alertOpen)return {rowCount:0};alertOpen=false;return {rowCount:1}
  }
  if(sql.includes('INSERT INTO admin_actions')){actions.push(params);return {rowCount:1}}
  if(sql.includes('AS active_sessions'))return {rows:[{active_sessions:3,open_alerts:1,blocked:2,challenged:1,allowed:9,critical:2,high:1,medium:0,low:9}]}
  if(sql.includes('generate_series'))return {rows:[{day:'2026-12-19',allowed:9,challenged:1,blocked:2}]}
  if(sql.includes('FROM active_sessions s JOIN users')){assert.equal(params[1],26);return {rows:[{session_id:sessions.get(hashToken(tokens[3])).session_id,username:'operator3',status:'active'}]}}
  if(sql.includes('FROM session_events e LEFT JOIN')){assert.equal(params[2],26);return {rows:[{event_id:1,risk_level:'high',action_taken:'challenge',reason:'ua_mismatch'}]}}
  if(sql.includes('FROM security_alerts a JOIN'))return {rows:[{alert_id:'1',status:alertOpen?'open':'acknowledged'}]}
  if(sql.includes('FROM admin_actions a LEFT JOIN'))return {rows:actions.map(a=>({action:a[2],target_id:a[3]}))}
  throw Error('Unexpected query: '+sql)
}
db.connect=async()=>({query:(...args)=>db.query(...args),release(){}})
before(async()=>{server=createApp().listen(0,'127.0.0.1');await once(server,'listening');base='http://127.0.0.1:'+server.address().port})
after(async()=>{db.query=originalQuery;db.connect=originalConnect;await new Promise(resolve=>server.close(resolve))})
async function get(path,id,method='GET'){
  const response=await fetch(base+path,{method,headers:{'User-Agent':context.ua,'Accept-Language':context.lang,...(id?{Authorization:'Bearer '+tokens[id]}:{})}})
  return {status:response.status,headers:response.headers,data:await response.json()}
}
test('dashboard shell is public, API requires authentication and privileged role',async()=>{
  const shell=await fetch(base+'/dashboard/')
  assert.equal(shell.status,200);assert.match(await shell.text(),/Sign in to SIF/)
  assert.match(shell.headers.get('content-security-policy'),/frame-ancestors 'none'/)
  assert.equal((await get('/api/dashboard/summary')).status,403)
  assert.equal((await get('/api/dashboard/summary',3)).status,403)
  const admin=await get('/api/dashboard/me',1)
  assert.equal(admin.status,200);assert.equal(admin.data.role,'admin')
  assert.equal(admin.headers.get('cache-control'),'no-store')
})
test('analyst can read bounded lists and summary without secret fields',async()=>{
  const summary=await get('/api/dashboard/summary',2)
  assert.equal(summary.status,200);assert.equal(summary.data.blocked,2)
  const sessions=await get('/api/dashboard/sessions?status=active',2)
  assert.equal(sessions.status,200);assert.equal(sessions.data.hasMore,false)
  assert.ok(!JSON.stringify(sessions.data).includes('token_hash'))
  assert.equal((await get('/api/dashboard/events?risk=high&action=challenge',2)).status,200)
  assert.equal((await get('/api/dashboard/alerts',2)).status,200)
})
test('filters and malformed IDs are rejected',async()=>{
  for(const path of ['/api/dashboard/sessions?status=unknown','/api/dashboard/events?risk=high&risk=low','/api/dashboard/events?offset=-1','/api/dashboard/events?offset=10001'])assert.equal((await get(path,1)).status,400)
  assert.equal((await get('/api/dashboard/sessions/not-an-id/terminate',1,'POST')).status,400)
  assert.equal((await get('/api/dashboard/alerts/9223372036854775808/acknowledge',1,'POST')).status,400)
})
test('analyst cannot terminate, admin can terminate target and audit action',async()=>{
  const target=sessions.get(hashToken(tokens[3])).session_id
  assert.equal((await get('/api/dashboard/sessions/'+target+'/terminate',2,'POST')).status,403)
  assert.equal((await get('/api/dashboard/sessions/'+sessions.get(hashToken(tokens[1])).session_id+'/terminate',1,'POST')).status,409)
  assert.equal((await get('/api/dashboard/sessions/'+target+'/terminate',1,'POST')).status,200)
  assert.equal(sessions.get(hashToken(tokens[3])).status,'terminated')
  assert.equal((await get('/health',3)).status,403)
  assert.equal((await get('/api/dashboard/sessions/'+target+'/terminate',1,'POST')).status,409)
  assert.equal(actions[0][2],'session_terminated')
})
test('analyst can acknowledge one open alert and audit action',async()=>{
  assert.equal((await get('/api/dashboard/alerts/1/acknowledge',2,'POST')).status,200)
  assert.equal((await get('/api/dashboard/alerts/1/acknowledge',2,'POST')).status,409)
  assert.equal(actions[1][2],'alert_acknowledged')
  assert.equal((await get('/api/dashboard/actions',2)).data.items.length,2)
})
test('role changes take effect on existing token and role DB errors deny access',async()=>{
  roles.set(2,'user')
  assert.equal((await get('/api/dashboard/summary',2)).status,403)
  roleCheckFailed=true
  try{const response=await get('/api/dashboard/summary',1);assert.equal(response.status,500);assert.equal(response.data.error,'Something went wrong')}
  finally{roleCheckFailed=false}
})
