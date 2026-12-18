// Opt-in real PostgreSQL smoke test. Use only a disposable *_test database.
// Each run creates and drops a randomly named private schema.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { randomBytes } = require('node:crypto')
const { Client } = require('pg')
const { getDatabaseConfig } = require('../src/config')
const { readMigrations, runMigrations } = require('../src/db/migrate')
const { expireSessions } = require('../src/services/sessionLifecycle')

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
        assert.equal((await runMigrations(db)).length, 4)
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
      } finally {
        await client.query('RESET search_path')
        await client.query(`DROP SCHEMA "${schema}" CASCADE`)
      }
    }
  } finally { await client.end() }
})
