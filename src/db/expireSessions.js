const db = require('./connection')
const { expireSessions } = require('../services/sessionLifecycle')

expireSessions().then(count => {
  console.log(`Expired sessions: ${count}`)
}).catch(err => {
  console.error('[sessions] cleanup failed:', err.code || err.name || 'Error')
  process.exitCode = 1
}).finally(() => db.close())
