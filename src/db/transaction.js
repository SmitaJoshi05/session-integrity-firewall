const db = require('./connection')

async function withTransaction(work, database = db) {
  const client = await database.connect()
  let failure
  try {
    await client.query('BEGIN')
    const result = await work(client)
    await client.query('COMMIT')
    return result
  } catch (err) {
    try { await client.query('ROLLBACK') } catch (rollbackError) { failure = rollbackError }
    throw err
  } finally {
    client.release(failure)
  }
}
module.exports = { withTransaction }
