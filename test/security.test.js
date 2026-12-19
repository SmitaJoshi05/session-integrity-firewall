const { test, before, after } = require('node:test')
const assert = require('node:assert/strict')
const { once } = require('node:events')
const { randomBytes, randomUUID } = require('node:crypto')
process.env.JWT_SECRET = randomBytes(32).toString('hex')
process.env.JWT_EXPIRES_IN = '1h'
delete process.env.TRUST_PROXY
const bcrypt = require('bcryptjs')
const jwt = require('jsonwebtoken')
const db = require('../src/db/connection')
const { issueToken, verifyToken, getJwtConfig } = require('../src/utils/jwt')
const { hashToken } = require('../src/utils/hash')
const { parseTrustProxy } = require('../src/utils/trustProxy')
const { createRateLimit } = require('../src/utils/rateLimit')
const { enforce } = require('../src/modules/enforcementLayer')
const originalQuery = db.query
const originalConnect = db.connect
const users = new Map(), sessions = new Map(), events = [], alerts = []
const password = 'a long local test password'
let outage = false, registrationFault = false, revokeOnTouch = false, server, base

// Query-level fake: tests real HTTP/middleware, not PostgreSQL SQL semantics.
db.query = async (sql, params) => {
  if (outage) throw new Error('private database error')
  if (sql.endsWith('LIMIT 0')) return { rows: [] }
  if (['BEGIN','COMMIT','ROLLBACK'].includes(sql)) return { rows: [] }
  if (sql.includes('INSERT INTO users')) {
    if (registrationFault) throw new Error('private database error')
    if (users.has(params[1])) throw Object.assign(new Error('duplicate'), { code: '23505' })
    const id = users.size + 1
    users.set(params[1], { id, password: params[2] })
    return { rows: [{ id, username: params[0], email: params[1] }] }
  }
  if (sql.includes('SELECT id, password FROM users')) return { rows: users.has(params[0]) ? [users.get(params[0])] : [] }
  if (sql.includes('INSERT INTO active_sessions')) {
    const [user_id, token_hash, ip_hash, ua_hash, device_hash, expires_at] = params
    assert.ok(!sessions.has(token_hash))
    const session_id = randomUUID()
    sessions.set(token_hash, { session_id, user_id, token_hash, ip_hash, ua_hash, device_hash, expires_at, last_seen: null, status: 'active' })
    return { rows: [{ session_id }] }
  }
  if (sql.includes('SELECT session_id,') && sql.includes('active_sessions')) {
    const row = sessions.get(params[0])
    if (!row || row.status !== 'active' || row.user_id !== params[1] || !(row.expires_at > new Date())) return { rows: [] }
    const recent_cross_ip = Boolean(row.observed_ip_hash && row.observed_ip_hash !== params[2] &&
      row.observed_at >= new Date(Date.now() - params[3] * 1000))
    return { rows: [{ ...row, recent_cross_ip }] }
  }
  if (sql.includes('SELECT s.session_id, u.password')) {
    const row = sessions.get(params[0])
    const user = [...users.values()].find(u => u.id === params[1])
    return { rows: row?.status === 'active' && row.user_id === params[1] &&
      row.expires_at > new Date() && user ? [{session_id: row.session_id,password:user.password}] : [] }
  }
  if (sql.includes('SET observed_ip_hash =')) {
    const row = sessions.get(params[5])
    if (revokeOnTouch) { row.status = 'terminated'; revokeOnTouch = false }
    if (row?.session_id === params[3] && row.user_id === params[4] &&
        row.status === 'active' && row.expires_at > new Date()) {
      row.observed_ip_hash = params[0]
      row.observed_at = new Date()
      if (params[1]) row.last_seen = new Date()
      if (params[2]) { row.status = 'blocked'; row.ended_at = new Date() }
      return { rowCount: 1, rows: [] }
    }
    return { rowCount: 0, rows: [] }
  }
  if (sql.includes('UPDATE active_sessions')) {
    const row = sessions.get(params[0])
    const allowed = row?.user_id === params[1] && row.status === 'active' &&
      (!sql.includes('RETURNING') || row.expires_at > new Date())
    if (allowed) { row.status = 'terminated'; row.ended_at = new Date() }
    return { rowCount: allowed ? 1 : 0, rows: allowed ? [{session_id:row.session_id}] : [] }
  }
  if (sql.includes('INSERT INTO session_events')) {
    events.push(params)
    if (params[9]) alerts.push(params)
    return { rows: [] }
  }
  throw new Error('Unexpected query')
}
db.connect = async () => ({ query: (...args) => db.query(...args), release() {} })
const { createApp } = require('../src/app')
const app = createApp()
before(async () => {
  server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  base = 'http://127.0.0.1:' + server.address().port
})
after(async () => {
  db.query = originalQuery
  db.connect = originalConnect
  await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve()))
})
const context = { 'User-Agent': 'SIF-Test', 'Accept-Language': 'en-US' }
async function request(path, { method = 'GET', body, token, headers = {}, raw } = {}) {
  const response = await fetch(base + path, {
    method, headers: { ...context, ...(token ? { Authorization: 'Bearer ' + token } : {}),
      ...(body !== undefined || raw !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: raw ?? (body === undefined ? undefined : JSON.stringify(body))
  })
  return { status: response.status, headers: response.headers, data: await response.json() }
}
let token, token2
test('registration validates input and hashes password', async () => {
  for (const body of [{}, {username:'demo',email:'invalid',password}, {username:'demo',email:'demo@example.test',password:'short'}, {username:'demo',email:'demo@example.test',password:'é'.repeat(37)}]) {
    assert.equal((await request('/auth/register', {method:'POST',body})).status, 400)
  }
  const res = await request('/auth/register', {method:'POST',body:{username:'demo',email:'demo@example.test',password}})
  assert.equal(res.status, 201)
  assert.equal(res.data.user.password, undefined)
  assert.ok(await bcrypt.compare(password, users.get('demo@example.test').password))
})
test('duplicate registration and database errors do not expose internal details', async () => {
  const body = {username:'demo',email:'demo@example.test',password}
  assert.equal((await request('/auth/register',{method:'POST',body})).status,409)
  registrationFault = true
  try {
    const result=await request('/auth/register',{method:'POST',body:{...body,email:'new@example.test'}})
    assert.equal(result.status,500)
    assert.equal(result.data.error,'Authentication operation failed')
  } finally { registrationFault=false }
})
test('malformed JSON is rejected safely',async () => {
  assert.equal((await request('/auth/login',{method:'POST',raw:'{"email":'})).status,400)
})
test('invalid credentials produce identical responses', async () => {
  const a=await request('/auth/login',{method:'POST',body:{email:'demo@example.test',password:'wrong'}})
  const b=await request('/auth/login',{method:'POST',body:{email:'absent@example.test',password:'wrong'}})
  assert.equal(a.status,401); assert.equal(b.status,401); assert.deepEqual(a.data,b.data)
})
test('login issues unique tokens and stores hashed session context', async () => {
  const body={email:'demo@example.test',password}
  const a=await request('/auth/login',{method:'POST',body})
  const b=await request('/auth/login',{method:'POST',body})
  assert.equal(a.status,200); assert.equal(b.status,200)
  assert.equal(a.headers.get('cache-control'),'no-store')
  token=a.data.token; token2=b.data.token
  assert.notEqual(token,token2); assert.ok(sessions.has(hashToken(token))); assert.ok(!sessions.has(token))
  assert.equal(sessions.get(hashToken(token)).expires_at.getTime(), verifyToken(token).decoded.exp * 1000)
})
test('JWT validation pins claims, algorithm, expiry and unique IDs', () => {
  const a = issueToken({userId:1}), b=issueToken({userId:1})
  assert.notEqual(a,b); assert.ok(verifyToken(a).valid)
  const claims={userId:1}, secret=process.env.JWT_SECRET
  for (const bad of [
    jwt.sign(claims,secret,{expiresIn:'1h'}),
    jwt.sign(claims,secret,{algorithm:'HS384',issuer:'session-integrity-firewall',audience:'sif-api',jwtid:randomUUID(),expiresIn:'1h'}),
    jwt.sign(claims,secret,{issuer:'session-integrity-firewall',audience:'sif-api',jwtid:randomUUID(),expiresIn:-1}),
    jwt.sign({userId:'1'},secret,{issuer:'session-integrity-firewall',audience:'sif-api',jwtid:randomUUID(),expiresIn:'1h'})
  ]) assert.equal(verifyToken(bad).valid,false)
})
test('invalid JWT configuration fails closed', () => {
  const previous = process.env.JWT_SECRET
  process.env.JWT_SECRET='short'
  try { assert.throws(getJwtConfig,/JWT_SECRET/) } finally { process.env.JWT_SECRET=previous }
  process.env.JWT_EXPIRES_IN='1000'
  try { assert.throws(getJwtConfig,/JWT_EXPIRES_IN/) } finally { process.env.JWT_EXPIRES_IN='1h' }
})
test('matching context allows access without exposing tokens or internals', async () => {
  const result=await request('/health',{token})
  assert.equal(result.status,200)
  assert.deepEqual(result.data.sifData,{riskScore:0,riskLevel:'low',decision:'allow'})
  assert.equal(result.headers.get('cache-control'),'no-store')
  assert.ok(!JSON.stringify(result.data).includes(token))
  assert.ok(sessions.get(hashToken(token)).last_seen instanceof Date)
})
test('missing and invalid token cannot access protected endpoint', async () => {
  assert.equal((await request('/health')).status,403)
  assert.equal((await request('/health',{token:'not-a-token'})).status,403)
  assert.equal((await request('/health',{token:issueToken({userId:1})})).status,403)
})
test('context mismatch challenges without leaking details', async () => {
  assert.deepEqual((await request('/health',{token,headers:{'User-Agent':'changed'}})).data,{error:'Verification required'})
  assert.equal((await request('/health',{token,headers:{'Accept-Language':'fr'}})).status,401)
})
test('untrusted forwarded IP cannot alter directly connected context', async () => {
  assert.equal(app.get('trust proxy'),false)
  const result=await request('/health',{token,headers:{'X-Forwarded-For':'198.51.100.10'}})
  assert.equal(result.status,200)
  assert.equal(parseTrustProxy(''),false)
  assert.deepEqual(parseTrustProxy('127.0.0.1, 10.0.0.0/24'),['127.0.0.1','10.0.0.0/24'])
  for(const value of ['true','1','0.0.0.0/0','::/0','proxy.local']) assert.throws(()=>parseTrustProxy(value))
})
test('database outage denies access with 503 and no internal details',async()=>{
  outage=true
  try {
    const result=await request('/health',{token})
    assert.equal(result.status,503)
    assert.deepEqual(result.data,{error:'Security validation unavailable'})
  } finally {outage=false}
})
test('enforcement denies unknown or contradictory decisions',()=>{
  for(const sif of [{valid:false,decision:'allow',riskLevel:'low',reason:'unexpected'},{valid:true,decision:'bogus',riskLevel:'low',reason:'ok'}]){
    let status
    const res={set(){},status(s){status=s;return this},json(){}}
    enforce({sif},res,()=>assert.fail('Unexpected allow'))
    assert.equal(status,403)
  }
})
test('readiness checks the schema and fails closed during database outage', async () => {
  assert.deepEqual((await request('/ready')).data, { status: 'ready' })
  outage = true
  try {
    const result = await request('/ready')
    assert.equal(result.status, 503)
    assert.deepEqual(result.data, { status: 'unavailable' })
  } finally { outage = false }
})
test('public liveness is independent of database connectivity', async () => {
  outage = true
  try {
    assert.deepEqual((await request('/live')).data, { status: 'ok' })
    assert.equal((await request('/not-a-route')).status, 404)
    assert.equal((await request('/health', { token })).status, 503)
  } finally { outage = false }
})
test('expired database session is blocked despite still-valid JWT', async () => {
  const row = sessions.get(hashToken(token))
  const original = row.expires_at
  row.expires_at = new Date(Date.now() - 1000)
  try {
    assert.ok(verifyToken(token).valid)
    assert.equal((await request('/health', { token })).status, 403)
  } finally { row.expires_at = original }
})
test('challenge does not update last_seen', async () => {
  const row = sessions.get(hashToken(token))
  const prior = row.last_seen
  assert.equal((await request('/health', {token, headers:{'User-Agent':'changed'}})).status,401)
  assert.equal(row.last_seen, prior)
})
test('session revoked between lookup and activity update is blocked', async () => {
  const row = sessions.get(hashToken(token))
  revokeOnTouch = true
  try { assert.equal((await request('/health', { token })).status, 403) }
  finally { row.status = 'active'; revokeOnTouch = false }
})
test('logout revokes only requested token and is idempotent',async()=>{
  assert.equal((await request('/auth/logout',{method:'POST'})).status,401)
  assert.equal((await request('/auth/logout',{method:'POST',token:'bad'})).status,401)
  assert.equal((await request('/auth/logout',{method:'POST',token,headers:{'User-Agent':'changed'}})).status,200)
  assert.equal((await request('/auth/logout',{method:'POST',token})).status,200)
  assert.equal((await request('/health',{token})).status,403)
  assert.equal((await request('/health',{token:token2})).status,200)
  assert.ok(events.some(event=>event[5]==='block'))
})
test('recent cross-IP reuse revokes the exact token and creates structured alert', async () => {
  app.set('trust proxy', '127.0.0.1')
  try {
    const body = {email:'demo@example.test',password}
    const a = await request('/auth/login',{method:'POST',body,headers:{'X-Forwarded-For':'198.51.100.1'}})
    const b = await request('/auth/login',{method:'POST',body,headers:{'X-Forwarded-For':'198.51.100.1'}})
    assert.equal(a.status,200); assert.equal(b.status,200)
    const first = a.data.token
    assert.equal((await request('/health',{token:first,headers:{'X-Forwarded-For':'198.51.100.1'}})).status,200)
    assert.equal((await request('/health',{token:first,headers:{'X-Forwarded-For':'198.51.100.2'}})).status,403)
    assert.equal(sessions.get(hashToken(first)).status,'blocked')
    assert.equal((await request('/health',{token:first,headers:{'X-Forwarded-For':'198.51.100.1'}})).status,403)
    assert.equal((await request('/health',{token:b.data.token,headers:{'X-Forwarded-For':'198.51.100.1'}})).status,200)
    const alert = alerts.find(event => event[0] === a.data.sessionId && event[4] === 'critical')
    assert.ok(alert)
    const meta=JSON.parse(alert[8])
    assert.ok(meta.revoked)
    assert.ok(meta.signals.some(signal=>signal.code==='recent_cross_ip_reuse'))
    assert.ok(!alert[8].includes(first))
    assert.equal((await request('/auth/reauthenticate',{method:'POST',token:first,body:{password}})).status,401)
  } finally { app.set('trust proxy',false) }
})
test('older IP observation triggers challenge, not critical revocation', async () => {
  app.set('trust proxy','127.0.0.1')
  try {
    const a=await request('/auth/login',{method:'POST',body:{email:'demo@example.test',password},headers:{'X-Forwarded-For':'198.51.100.1'}})
    assert.equal(a.status,200)
    const t=a.data.token
    assert.equal((await request('/health',{token:t,headers:{'X-Forwarded-For':'198.51.100.1'}})).status,200)
    sessions.get(hashToken(t)).observed_at = new Date(Date.now()-3601000)
    assert.equal((await request('/health',{token:t,headers:{'X-Forwarded-For':'198.51.100.2'}})).status,401)
    assert.equal(sessions.get(hashToken(t)).status,'active')
  } finally { app.set('trust proxy',false) }
})
test('password reauthentication rotates token, binds context, denies wrong password and reuse', async () => {
  const a=await request('/auth/login',{method:'POST',body:{email:'demo@example.test',password}})
  assert.equal(a.status,200)
  const t=a.data.token, headers={'User-Agent':'VerifiedNewClient'}
  assert.equal((await request('/health',{token:t,headers})).status,401)
  assert.equal((await request('/auth/reauthenticate',{method:'POST',token:t,headers,body:{password:'wrong'}})).status,401)
  assert.equal(sessions.get(hashToken(t)).status,'active')
  const renew=await request('/auth/reauthenticate',{method:'POST',token:t,headers,body:{password}})
  assert.equal(renew.status,200)
  assert.notEqual(renew.data.token,t)
  assert.equal(sessions.get(hashToken(t)).status,'terminated')
  assert.equal((await request('/health',{token:t})).status,403)
  assert.equal((await request('/health',{token:renew.data.token,headers})).status,200)
  assert.equal((await request('/auth/reauthenticate',{method:'POST',token:t,headers,body:{password}})).status,401)
  assert.ok(events.some(event=>event[2]==='reauth_success'))
  assert.ok(events.some(event=>event[2]==='reauth_failed'))
})
test('login requests are rate limited, including altered forwarded IPs',async()=>{
  let result
  for (let i=0;i<25;i++){
    result=await request('/auth/login',{method:'POST',body:{},headers:{'X-Forwarded-For':'198.51.100.'+(i+1)}})
    if(result.status===429) break
  }
  assert.equal(result.status,429)
  assert.ok(Number(result.headers.get('retry-after'))>0)
})
test('rate limiter bounds distinct keys',()=>{
  const limiter=createRateLimit({max:1,windowMs:2000,maxKeys:1})
  let status, calls=0
  const res={set(){},status(s){status=s;return this},json(){}}
  limiter({ip:'one'},res,()=>calls++)
  limiter({ip:'one'},res,()=>assert.fail());assert.equal(status,429)
  limiter({ip:'two'},res,()=>assert.fail());assert.equal(status,503)
  assert.equal(calls,1)
})

test('reauthentication and logout have independent request limits', async () => {
  const isolated = createApp().listen(0, '127.0.0.1')
  await once(isolated, 'listening')
  try {
    const origin = 'http://127.0.0.1:' + isolated.address().port
    for (const [route, limit] of [['reauthenticate', 10], ['logout', 60]]) {
      for (let i = 0; i <= limit; i++) {
        const response = await fetch(origin + '/auth/' + route, { method: 'POST' })
        await response.arrayBuffer()
        assert.equal(response.status, i < limit ? 401 : 429)
        if (i === limit) assert.ok(Number(response.headers.get('retry-after')) > 0)
      }
    }
  } finally {
    await new Promise(resolve => isolated.close(resolve))
  }
})
