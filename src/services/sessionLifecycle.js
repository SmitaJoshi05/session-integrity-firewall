const db = require('../db/connection')

// Retain session rows and event references; only transition their state.
async function expireSessions(database = db) {
  const result = await database.query(`UPDATE active_sessions
    SET status = 'expired', ended_at = clock_timestamp()
    WHERE status = 'active' AND expires_at <= clock_timestamp()`)
  return result.rowCount
}

function startSessionCleanup({ intervalMs, database = db, onError = err => {
  console.error('[sessions] expiry cleanup failed:', err.code || err.name || 'Error')
} }) {
  let inFlight
  let stopped = false
  const tick = () => {
    if (stopped || inFlight) return
    inFlight = expireSessions(database).catch(onError).finally(() => { inFlight = undefined })
  }
  const timer = setInterval(tick, intervalMs)
  timer.unref()
  tick()
  return async function stop() {
    stopped = true
    clearInterval(timer)
    await inFlight
  }
}

module.exports = { expireSessions, startSessionCleanup }
