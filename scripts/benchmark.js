// Isolated loopback benchmark, no user-supplied target or production database.
const { randomBytes, randomUUID } = require('node:crypto')
const { once } = require('node:events')
const { performance } = require('node:perf_hooks')
const db = require('../src/db/connection')
const { createTestDatabase } = require('./lib/testDatabase')
const { createApp } = require('../src/app')
const { issueToken } = require('../src/utils/jwt')
const { bindSession } = require('../src/modules/sessionBinder')
const { hashValue, buildDeviceHash } = require('../src/utils/hash')
const usePostgres = process.argv.includes('--postgres')
async function main(){
  process.env.JWT_SECRET=randomBytes(32).toString('hex')
  process.env.JWT_EXPIRES_IN='1h'
  process.env.TRUST_PROXY=''
  let fixture,server
  const original={query:db.query,connect:db.connect}
  try{
    let userId=1
    const context={ip:'127.0.0.1',headers:{'user-agent':'SIF-Benchmark','accept-language':'en-US'}}
    if(usePostgres){
      fixture=await createTestDatabase()
      Object.assign(db,fixture.database)
      userId=(await db.query("INSERT INTO users(username,email,password) VALUES ('benchmark','bench@example.test','unused') RETURNING id")).rows[0].id
    }else{
      const row={session_id:randomUUID(),ip_hash:hashValue(context.ip),ua_hash:hashValue(context.headers['user-agent']),
        device_hash:buildDeviceHash(context.ip,context.headers['user-agent'],'en-US'),recent_cross_ip:false}
      db.query=async sql=>{
        if(sql.includes('SELECT session_id,'))return {rows:[row]}
        if(sql.includes('SET observed_ip_hash'))return {rowCount:1}
        return {rows:[]}
      }
      db.connect=async()=>({query:(...args)=>db.query(...args),release(){}})
    }
    const token=issueToken({userId})
    if(usePostgres) await bindSession(userId,token,context)
    server=createApp().listen(0,'127.0.0.1');await once(server,'listening')
    const base='http://127.0.0.1:'+server.address().port
    async function run(path,count){
      const samples=[];let errors=0
      const started=performance.now()
      for(let i=0;i<count;i++){
        const start=performance.now()
        const response=await fetch(base+path,{headers:{Authorization:'Bearer '+token,'User-Agent':'SIF-Benchmark','Accept-Language':'en-US'}})
        await response.arrayBuffer()
        if(response.status!==200)errors++
        samples.push(performance.now()-start)
      }
      const elapsed=performance.now()-started
      samples.sort((a,b)=>a-b)
      const pct=p=>Number(samples[Math.ceil(p*count)-1].toFixed(3))
      return {path,requests:count,errors,p50_ms:pct(.50),p95_ms:pct(.95),p99_ms:pct(.99),requests_per_second:Number((count/elapsed*1000).toFixed(1))}
    }
    await run('/live',25);await run('/health',25)
    const result={node:process.version,database:usePostgres?'local PostgreSQL, disposable schema':'query-level fake; no database/network/locking costs',concurrency:1,warmup_per_route:25,results:[await run('/live',250),await run('/health',250)]}
    console.log(JSON.stringify(result,null,2))
    if(result.results.some(row=>row.errors))process.exitCode=1
  }finally{
    if(server)await new Promise(resolve=>server.close(resolve))
    Object.assign(db,original)
    if(fixture)await fixture.close()
  }
}
main().catch(err=>{console.error('[benchmark]',err.message);process.exitCode=1})
