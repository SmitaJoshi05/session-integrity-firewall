const fs = require('node:fs')
const path = require('node:path')
const { createHash } = require('node:crypto')
const db = require('./connection')

const migrationsDir = path.join(__dirname, 'migrations')

function readMigrations(directory = migrationsDir) {
  const files = fs.readdirSync(directory).filter(file => file.endsWith('.sql')).sort()
  if (!files.length || files.some(file => !/^\d{3}_[a-z0-9_]+\.sql$/.test(file))) {
    throw new Error('Invalid migration filenames or empty migration directory')
  }
  if (new Set(files.map(file => file.slice(0, 3))).size !== files.length) {
    throw new Error('Duplicate migration sequence number')
  }
  return files.map(name => {
    const sql = fs.readFileSync(path.join(directory, name), 'utf8')
    return { name, sql, checksum: createHash('sha256').update(sql).digest('hex') }
  })
}

async function runMigrations(database = db, directory = migrationsDir) {
  const migrations = readMigrations(directory)
  const client = await database.connect()
  let failure
  try {
    await client.query('BEGIN')
    // Transaction-scoped lock serializes migration runners for this database.
    await client.query('SELECT pg_advisory_xact_lock(1936287270, 1)')
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name TEXT PRIMARY KEY,
      checksum CHAR(64) NOT NULL,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`)
    const result = await client.query('SELECT name, checksum FROM schema_migrations')
    const recorded = new Map(result.rows.map(row => [row.name, row.checksum]))
    const known = new Map(migrations.map(migration => [migration.name, migration.checksum]))
    for (const [name, checksum] of recorded) {
      if (known.get(name) !== checksum) throw new Error(`Recorded migration is missing or changed: ${name}`)
    }
    const applied = []
    for (const { name, sql, checksum } of migrations) {
      if (recorded.has(name)) continue
      await client.query(sql)
      await client.query('INSERT INTO schema_migrations (name, checksum) VALUES ($1, $2)', [name, checksum])
      applied.push(name)
    }
    await client.query('COMMIT')
    return applied
  } catch (err) {
    failure = err
    try { await client.query('ROLLBACK') } catch (rollbackError) { failure = rollbackError }
    throw err
  } finally {
    client.release(failure)
  }
}

if (require.main === module) {
  runMigrations().then(applied => {
    console.log(applied.length ? `Applied migrations: ${applied.join(', ')}` : 'Database schema is up to date')
  }).catch(err => {
    console.error('[migration] failed:', err.code || err.name, err.message)
    process.exitCode = 1
  }).finally(() => db.close())
}

module.exports = { runMigrations, readMigrations }
