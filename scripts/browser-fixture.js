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
  const password = process.env.SIF_FIXTURE_PASSWORD
  if (!/^[a-f0-9]{48}$/.test(password || '')) throw new Error('Fixture requires a generated local password')
  const fixture = await createTestDatabase()
  let server
  try {
    Object.assign(connection, fixture.database)
    server = createApp().listen(0, '127.0.0.1')
    await once(server, 'listening')
    const url = 'http://127.0.0.1:' + server.address().port
    async function req(path, body, token, ua='Fixture', ip, method) {
      const r = await fetch(url+path, {method:method || (body?'POST':'GET'), headers:{
        'Content-Type':'application/json','User-Agent':ua,'Accept-Language':'en-US',
        ...(ip?{'X-Forwarded-For':ip}:{}),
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
    if (process.argv.includes('--portfolio')) {
      // Actual synthetic HTTP traffic; no direct insertion of event/metric data.
      for (const username of ['demo-analyst','demo-client','demo-remote']) {
        const email=username+'@example.test'
        if ((await req('/auth/register',{username,email,password})).status!==201) throw new Error('Portfolio registration failed')
        if (username==='demo-analyst') await setUserRole(email,'analyst')
        const session=await req('/auth/login',{email,password})
        if (session.status!==200) throw new Error('Portfolio login failed')
        for (let i=0;i<3;i++) {
          if ((await req('/health',null,session.data.token)).status!==200) throw new Error('Portfolio allowed request failed')
        }
        if (username==='demo-client' && (await req('/health',null,session.data.token,'Changed-Fixture')).status!==401) throw new Error('Portfolio challenge failed')
        // The fixture alone trusts its loopback proxy, so this is a controlled context change.
        if (username==='demo-remote' && (await req('/health',null,session.data.token,'Fixture','192.0.2.20')).status!==403) throw new Error('Portfolio block failed')
      }
    }
    console.log(JSON.stringify({url,email:'admin@example.test'}))
    process.stdin.resume()
    await once(process.stdin,'end')
  } finally {
    if(server) await new Promise(resolve=>server.close(resolve))
    await fixture.close()
  }
}
main().catch(err=>{console.error(err.message);process.exitCode=1})
