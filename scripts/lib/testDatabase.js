const { randomBytes } = require('node:crypto')
const { Client, Pool } = require('pg')
const { getDatabaseConfig } = require('../../src/config')
const { runMigrations } = require('../../src/db/migrate')

// Never run integration tests against the normal application database.
async function createTestDatabase() {
  const config = getDatabaseConfig()
  if (!/_test$/.test(config.database)) throw new Error('Use a disposable database ending in _test')
  const control = new Client(config)
  const schema = 'sif_test_' + randomBytes(12).toString('hex')
  await control.connect()
  let pool, created = false
  async function close() {
    try { if (pool) await pool.end() }
    finally {
      try { if (created) await control.query(`DROP SCHEMA "${schema}" CASCADE`) }
      finally { await control.end() }
    }
  }
  try {
    await control.query(`CREATE SCHEMA "${schema}"`)
    created = true
    // Every pooled connection uses only this randomly generated schema.
    pool = new Pool({ ...config, options: `-c search_path=${schema}` })
    const database = { query: (...args) => pool.query(...args), connect: () => pool.connect() }
    await runMigrations(database)
    return { database, close }
  } catch (err) { await close(); throw err }
}
module.exports = { createTestDatabase }
