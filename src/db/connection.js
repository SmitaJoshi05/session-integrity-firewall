const { Pool } = require('pg')
const { getDatabaseConfig } = require('../config')

let pool

function getPool() {
  if (!pool) {
    pool = new Pool(getDatabaseConfig())
    pool.on('error', err => console.error('[db] unexpected pool error:', err.code || err.name || 'Error'))
  }
  return pool
}

async function close() {
  if (!pool) return
  const current = pool
  pool = undefined
  await current.end()
}

module.exports = {
  query: (text, params) => getPool().query(text, params),
  connect: () => getPool().connect(),
  close
}
