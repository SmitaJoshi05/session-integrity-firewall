const { createApp } = require('./app')
const { getAppConfig } = require('./config')
const db = require('./db/connection')
const { startSessionCleanup } = require('./services/sessionLifecycle')

async function start() {
  const config = getAppConfig()
  const app = createApp()
  // Check the required lifecycle schema without modifying it at startup.
  // Migrations are an explicit deployment step.
  await db.query('SELECT expires_at, ended_at, observed_ip_hash, observed_at FROM active_sessions LIMIT 0')
  await db.query('SELECT event_id, severity FROM security_alerts LIMIT 0')
  await db.query('SELECT role FROM users LIMIT 0')
  await db.query('SELECT action FROM admin_actions LIMIT 0')
  const server = app.listen(config.port)
  await new Promise((resolve, reject) => {
    server.once('listening', resolve)
    server.once('error', reject)
  })
  console.log(`SIF server running on port ${config.port}`)
  const stopCleanup = startSessionCleanup({ intervalMs: config.cleanupIntervalMs })
  let stopping = false
  async function stop() {
    if (stopping) return
    stopping = true
    const deadline = setTimeout(() => {
      console.error('[server] graceful shutdown timed out')
      process.exit(1)
    }, 35000)
    deadline.unref()
    try {
      await Promise.all([stopCleanup(), new Promise((resolve, reject) => {
        server.close(err => err ? reject(err) : resolve())
      })])
      await db.close()
    } catch (err) {
      console.error('[server] shutdown failed:', err.code || err.name || 'Error')
      process.exitCode = 1
    } finally {
      clearTimeout(deadline)
    }
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
}

if (require.main === module) {
  start().catch(async err => {
    console.error('[server] startup failed:', err.code || err.name, err.message)
    process.exitCode = 1
    await db.close()
  })
}
module.exports = { start }
