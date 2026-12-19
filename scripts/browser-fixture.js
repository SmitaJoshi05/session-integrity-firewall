// Local, disposable browser fixture. Never use a production database.
const { randomBytes } = require('node:crypto')
const { once } = require('node:events')
const { createTestDatabase } = require('./lib/testDatabase')
const connection = require('../src/db/connection')
const { createApp } = require('../src/app')
const { setUserRole } = require('../src/services/dashboard')
async function main() {
  process.env.JWT_SECRET = randomBytes(32).toString('hex')
  process.env.JWT_EXPIRES_IN = '1h'
  process.env.TRUST_PROXY = '127.0.0.1'
  const fixture = await createTestDatabase()
  let server
  try {
    Object.assign(connection, fixture.database)
    server = createApp().listen(0, '127.0.0.1')
    await once(server, 'listening')
    const url = 'http://127.0.0.1:' + server.address().port
    const password = randomBytes(24).toString('hex')
    async function req(path, body, token, ua='Fixture') {
      const r = await fetch(url+path, {method:body?'POST':'GET', headers:{
        'Content-Type':'application/json','User-Agent':ua,'Accept-Language':'en-US',
        ...(token?{Authorization:'Bearer '+token}:{})}, body:body?JSON.stringify(body):undefined})
      return {status:r.status,data:await r.json()}
    }
    for (const username of ['admin','target']) {
      const email = username+'@example.test'
      if ((await req('/auth/register',{username,email,password})).status !== 201) throw new Error('Fixture registration failed')
      if (username==='admin') await setUserRole(email,'admin')
    }
    const login = await req('/auth/login',{email:'target@example.test',password})
    if (login.status!==200) throw new Error('Fixture login failed')
    if ((await req('/health',null,login.data.token)).status!==200) throw new Error('Fixture protected request failed')
    if ((await req('/health',null,login.data.token,'Changed-Fixture')).status!==401) throw new Error('Fixture challenge failed')
    console.log(JSON.stringify({url,email:'admin@example.test',password}))
    process.stdin.resume()
    await once(process.stdin,'end')
  } finally {
    if(server) await new Promise(resolve=>server.close(resolve))
    await fixture.close()
  }
}
main().catch(err=>{console.error(err.message);process.exitCode=1})
