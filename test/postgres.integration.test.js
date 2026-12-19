// Opt-in real PostgreSQL smoke test. Use only a disposable *_test database.
// Each run creates and drops a randomly named private schema.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { randomBytes } = require('node:crypto')
const { Client } = require('pg')
const { getDatabaseConfig } = require('../src/config')
const { readMigrations, runMigrations } = require('../src/db/migrate')
const { expireSessions } = require('../src/services/sessionLifecycle')
const { recordEvent } = require('../src/modules/auditLogger')
const { issueToken } = require('../src/utils/jwt')
const { bindSession } = require('../src/modules/sessionBinder')
const { validateSession } = require('../src/modules/sessionValidator')
const { interceptRequest } = require('../src/modules/interceptor')
const connection = require('../src/db/connection')
const dashboard = require('../src/services/dashboard')

test('PostgreSQL: fresh and legacy schemas migrate, retain history and expire sessions', {
  skip: process.env.SIF_TEST_POSTGRES !== '1'
}, async () => {
  const config = getDatabaseConfig()
  assert.match(config.database, /_test$/, 'Use a dedicated database whose name ends in _test')
  const client = new Client(config)
  await client.connect()
  try {
    for (const legacy of [false, true]) {
      const schema = 'sif_test_' + randomBytes(8).toString('hex')
      await client.query(`CREATE SCHEMA "${schema}"`)
      try {
        await client.query(`SET search_path TO "${schema}"`)
        const db = { connect: async () => ({ query: (...args) => client.query(...args), release() {} }),
          query: (...args) => client.query(...args) }
        let legacyId
        if (legacy) {
          for (const migration of readMigrations().slice(0, 3)) await client.query(migration.sql)
          const user = (await client.query("INSERT INTO users(username,email,password) VALUES ('legacy','legacy@example.test','hash') RETURNING id")).rows[0]
          legacyId = (await client.query(
            "INSERT INTO active_sessions(user_id,token_hash,ip_hash,ua_hash,device_hash) VALUES ($1,'old','ip','ua','device') RETURNING session_id",
            [user.id])).rows[0].session_id
          await client.query("INSERT INTO session_events(session_id,event_type,action_taken) VALUES ($1,'legacy','allow')", [legacyId])
        }
        assert.equal((await runMigrations(db)).length, 6)
        assert.deepEqual(await runMigrations(db), [])
        if (legacy) {
          assert.equal((await client.query('SELECT status FROM active_sessions WHERE session_id = $1', [legacyId])).rows[0].status, 'terminated')
          assert.equal((await client.query('SELECT COUNT(*)::int AS count FROM session_events WHERE session_id = $1', [legacyId])).rows[0].count, 1)
        }
        const user = (await client.query("INSERT INTO users(username,email,password) VALUES ('new','new@example.test','hash') RETURNING id")).rows[0]
        const insert = "INSERT INTO active_sessions(user_id,token_hash,ip_hash,ua_hash,device_hash,expires_at) VALUES ($1,$2,'ip','ua','device',$3) RETURNING session_id"
        const stale = (await client.query(insert, [user.id, 'expired', new Date(Date.now() - 60000)])).rows[0].session_id
        const live = (await client.query(insert, [user.id, 'live', new Date(Date.now() + 60000)])).rows[0].session_id
        await assert.rejects(client.query(insert, [user.id, 'no-expiry', null]), err => err.code === '23514')
        assert.equal(await expireSessions(db), 1)
        assert.equal(await expireSessions(db), 0)
        const expiredRow = (await client.query('SELECT status, ended_at FROM active_sessions WHERE session_id=$1', [stale])).rows[0]
        assert.equal(expiredRow.status, 'expired')
        assert.ok(expiredRow.ended_at)
        assert.equal((await client.query('SELECT status FROM active_sessions WHERE session_id=$1', [live])).rows[0].status, 'active')
        // Exercise the actual validation/update SQL and event/alert CTE.
        const oldConnect = connection.connect
        const oldSecret = process.env.JWT_SECRET
        process.env.JWT_SECRET = randomBytes(32).toString('hex')
        connection.connect = db.connect
        try {
          const token = issueToken({userId:user.id})
          const request = ip => ({ip, headers:{authorization:'Bearer '+token,'user-agent':'Integration-Test'}})
          const bound = await bindSession(user.id, token, request('198.51.100.1'), db)
          const check = async ip => {
            const req = request(ip)
            interceptRequest(req, {}, () => {})
            await validateSession(req, {}, () => {})
            return req.sif
          }
          const original = await check('198.51.100.1')
          assert.equal(original.decision, 'allow')
          await recordEvent(db, original)
          const suspicious = await check('198.51.100.2')
          assert.equal(suspicious.decision, 'block')
          assert.equal(suspicious.revoked, true)
          await recordEvent(db, {...suspicious,alert:true})
          assert.equal((await client.query('SELECT status FROM active_sessions WHERE session_id=$1',[bound])).rows[0].status,'blocked')
          const alerts = await client.query('SELECT a.severity,e.metadata FROM security_alerts a JOIN session_events e ON e.event_id=a.event_id WHERE e.session_id=$1',[bound])
          assert.equal(alerts.rows.length,1)
          assert.equal(alerts.rows[0].severity,'critical')
          assert.equal(alerts.rows[0].metadata.revoked,true)
          // Validate real dashboard SQL, role provisioning and auditable mutations.
          assert.ok(await dashboard.setUserRole('new@example.test','admin',db))
          assert.equal((await dashboard.getOperator(user.id,db)).role,'admin')
          const operatorToken=issueToken({userId:user.id})
          const operatorSession=await bindSession(user.id,operatorToken,request('198.51.100.1'),db)
          const actor={userId:user.id,sessionId:operatorSession}
          assert.equal((await dashboard.summary(db)).open_alerts,1)
          assert.ok((await dashboard.listSessions({status:'active',limit:25,offset:0},db)).items.length>=2)
          assert.ok((await dashboard.listEvents({risk:'critical',action:'block',limit:25,offset:0},db)).items.length>=1)
          const list=await dashboard.listAlerts({status:'open',limit:25,offset:0},db)
          assert.equal(list.items.length,1)
          assert.equal(await dashboard.acknowledgeAlert(actor,list.items[0].alert_id,db),'ok')
          assert.equal(await dashboard.terminateSession(actor,live,db),'ok')
          assert.equal((await dashboard.listActions({limit:25,offset:0},db)).items.length,3)

        } finally {
          connection.connect = oldConnect
          if (oldSecret === undefined) delete process.env.JWT_SECRET
          else process.env.JWT_SECRET = oldSecret
        }

      } finally {
        await client.query('RESET search_path')
        await client.query(`DROP SCHEMA "${schema}" CASCADE`)
      }
    }
  } finally { await client.end() }
})
