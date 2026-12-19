const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { randomBytes } = require('node:crypto')
const { runMigrations, readMigrations } = require('../src/db/migrate')
const { getAppConfig, getDatabaseConfig } = require('../src/config')
const { expireSessions, startSessionCleanup } = require('../src/services/sessionLifecycle')

function migrationFake({ failOn, recorded = [] } = {}) {
  let rows = recorded.map(row => ({ ...row }))
  let original
  let releaseCount = 0
  const commands = []
  const client = {
    async query(sql, params) {
      commands.push(sql)
      if (sql === 'BEGIN') original = rows.map(row => ({ ...row }))
      if (sql === 'ROLLBACK') rows = original
      if (sql === failOn) throw new Error('simulated migration failure')
      if (sql === 'SELECT name, checksum FROM schema_migrations') return { rows: [...rows] }
      if (sql.startsWith('INSERT INTO schema_migrations')) rows.push({ name: params[0], checksum: params[1] })
      return { rows: [] }
    },
    release() { releaseCount++ }
  }
  return { connect: async () => client, commands, rows: () => rows, releases: () => releaseCount }
}

test('migration runner applies all files in sequence and skips recorded migrations', async () => {
  const db = migrationFake()
  const names = readMigrations().map(m => m.name)
  assert.deepEqual(await runMigrations(db), names)
  assert.equal(db.commands[0], 'BEGIN')
  assert.match(db.commands[1], /pg_advisory_xact_lock/)
  assert.equal(db.commands.at(-1), 'COMMIT')
  assert.deepEqual(db.rows().map(row => row.name), names)
  assert.deepEqual(await runMigrations(db), [])
  assert.equal(db.releases(), 2)
})

test('migration failure rolls back ledger and releases client', async () => {
  const migration = readMigrations()[2]
  const db = migrationFake({ failOn: migration.sql })
  await assert.rejects(runMigrations(db), /simulated migration failure/)
  assert.equal(db.commands.at(-1), 'ROLLBACK')
  assert.deepEqual(db.rows(), [])
  assert.equal(db.releases(), 1)
})

test('changed or missing recorded migrations fail before applying new ones', async () => {
  const migration = readMigrations()[0]
  for (const name of [migration.name, '999_missing.sql']) {
    const db = migrationFake({ recorded: [{ name, checksum: '0'.repeat(64) }] })
    await assert.rejects(runMigrations(db), /missing or changed/)
    assert.equal(db.commands.at(-1), 'ROLLBACK')
    assert.ok(!db.commands.includes(migration.sql))
  }
})

test('duplicate migration sequence numbers are rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sif-migrations-'))
  try {
    fs.writeFileSync(path.join(dir, '001_first.sql'), 'SELECT 1;')
    fs.writeFileSync(path.join(dir, '001_second.sql'), 'SELECT 2;')
    assert.throws(() => readMigrations(dir), /Duplicate migration/)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('configuration validates invalid port, pool size and cleanup interval', () => {
  const keys = ['JWT_SECRET', 'PORT', 'DB_USER', 'DB_PASSWORD', 'DB_NAME', 'DB_POOL_MAX', 'SESSION_CLEANUP_INTERVAL_MS']
  const orig = Object.fromEntries(keys.map(key => [key, process.env[key]]))
  try {
    Object.assign(process.env, { JWT_SECRET: randomBytes(32).toString('hex'), PORT: '3000',
      DB_USER: 'fake_user', DB_PASSWORD: 'fake_password', DB_NAME: 'fake_database', DB_POOL_MAX: '10',
      SESSION_CLEANUP_INTERVAL_MS: '60000' })
    assert.equal(getAppConfig().port, 3000)
    assert.equal(getDatabaseConfig().max, 10)
    process.env.PORT = 'invalid'
    assert.throws(getAppConfig, /PORT/)
    process.env.PORT = '3000'
    process.env.SESSION_CLEANUP_INTERVAL_MS = '0'
    assert.throws(getAppConfig, /SESSION_CLEANUP_INTERVAL_MS/)
    process.env.DB_POOL_MAX = '0'
    assert.throws(getDatabaseConfig, /DB_POOL_MAX/)
  } finally {
    for (const [key, value] of Object.entries(orig)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
})

test('cleanup marks only active expired rows and preserves history', async () => {
  let sql
  const count = await expireSessions({ query: async statement => { sql = statement; return { rowCount: 3 } } })
  assert.equal(count, 3)
  assert.match(sql, /UPDATE active_sessions/)
  assert.match(sql, /SET status = 'expired'/)
  assert.match(sql, /WHERE status = 'active' AND expires_at <= clock_timestamp/)
  assert.doesNotMatch(sql, /DELETE/i)
})

test('cleanup waits for in-flight work on shutdown', async () => {
  let finish, calls = 0
  const stop = startSessionCleanup({ intervalMs: 5, database: { query: () => {
    calls++; return new Promise(resolve => { finish = resolve })
  } } })
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(calls, 1)
  let stopped = false
  const pending = stop().then(() => { stopped = true })
  assert.equal(stopped, false)
  finish({ rowCount: 1 })
  await pending
  assert.equal(stopped, true)
  assert.equal(calls, 1)
})
