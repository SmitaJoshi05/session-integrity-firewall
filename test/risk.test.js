const { test } = require('node:test')
const assert = require('node:assert/strict')
const { scoreRisk } = require('../src/modules/riskEngine')
const { decideRisk } = require('../src/modules/decisionEngine')
const { getRiskConfig } = require('../src/config')
const { withTransaction } = require('../src/db/transaction')

const policy = { ipWeight:55, uaWeight:45, deviceWeight:45,
  recentContextWeight:95, blockThreshold:90, contextWindowSeconds:120 }
const base = { valid:false, reason:'ip_mismatch', ipMatch:false, uaMatch:true, deviceMatch:false, concurrent:false }

test('correlated device fingerprint is not double counted with IP/UA', () => {
  assert.equal(scoreRisk(base, policy).riskScore,55)
  assert.equal(scoreRisk({...base,uaMatch:false},policy).riskScore,100)
  assert.equal(scoreRisk({...base,ipMatch:true,reason:'device_mismatch'},policy).riskScore,45)
})
test('recent cross-IP signal uses maximum rather than summing correlated IP risk', () => {
  const risk=scoreRisk({...base,concurrent:true,reason:'concurrent_session'},policy)
  assert.equal(risk.riskScore,95)
  assert.equal(risk.riskLevel,'critical')
  assert.equal(decideRisk({...base,...risk}),'block')
})
test('configured threshold changes risk decision without allowing a mismatch', () => {
  const lowWeight=scoreRisk(base,{...policy,ipWeight:1,blockThreshold:100})
  assert.equal(decideRisk({...base,...lowWeight}),'challenge')
  const highWeight=scoreRisk(base,{...policy,blockThreshold:50})
  assert.equal(decideRisk({...base,...highWeight}),'block')
})
test('unknown and failed authentication states remain hard deny regardless of policy', () => {
  for (const reason of ['db_error','invalid_token','unexpected','no_token','session_not_found']) {
    const risk=scoreRisk({...base,reason},{...policy,blockThreshold:100})
    assert.equal(risk.riskScore,100)
    assert.equal(decideRisk({...base,...risk}),'block')
  }
})
test('risk configuration rejects out-of-range or noninteger values', () => {
  const key='SIF_CONTEXT_WINDOW_SECONDS', orig=process.env[key]
  try {
    for (const raw of ['0','3601','1.5','invalid']) {
      process.env[key]=raw
      assert.throws(getRiskConfig,/SIF_CONTEXT_WINDOW_SECONDS/)
    }
  } finally { if(orig===undefined)delete process.env[key];else process.env[key]=orig }
})
test('database transaction rolls back and releases on failed work', async () => {
  const calls=[]
  const db={connect:async()=>({query:async q=>calls.push(q),release:()=>calls.push('release')})}
  await assert.rejects(withTransaction(async client=>{await client.query('work');throw Error('fail')},db),/fail/)
  assert.deepEqual(calls,['BEGIN','work','ROLLBACK','release'])
})
