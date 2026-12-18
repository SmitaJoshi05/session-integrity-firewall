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
const users = new Map(), sessions = new Map(), events = []
const password = 'a long local test password'
let outage = false, registrationFault = false, revokeOnTouch = false, server, base

// Query-level fake: tests real HTTP/middleware, not PostgreSQL SQL semantics.
db.query = async (sql, params) => {
  if (outage) throw new Error('private database error')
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
    return { rows: row?.status === 'active' && row.user_id === params[1] && row.expires_at > new Date() ? [row] : [] }
  }
  if (sql.includes('COUNT(DISTINCT')) return { rows: [{ ip_count: '1' }] }
  if (sql.includes('SET last_seen =')) {
    const row = sessions.get(params[2])
    if (revokeOnTouch) { row.status = 'terminated'; revokeOnTouch = false }
    if (row?.session_id === params[0] && row.user_id === params[1] &&
        row.status === 'active' && row.expires_at > new Date()) {
      row.last_seen = new Date()
      return { rowCount: 1, rows: [] }
    }
    return { rowCount: 0, rows: [] }
  }
  if (sql.includes('UPDATE active_sessions')) {
    const row = sessions.get(params[0])
    if (row?.user_id === params[1] && row.status === 'active') { row.status = 'terminated'; row.ended_at = new Date() }
    return { rows: [] }
  }
  if (sql.includes('INSERT INTO session_events')) { events.push(params); return { rows: [] } }
  throw new Error('Unexpected query')
}
const { createApp } = require('../src/app')
const app = createApp()
before(async () => {
  server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  base = 'http://127.0.0.1:' + server.address().port
})
after(async () => {
  db.query = originalQuery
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
