// Only the one-shot migration container has schema-owner credentials.
const db = require('../src/db/connection')
const { runMigrations } = require('../src/db/migrate')
async function migrate() {
  const applied = await runMigrations()
  // The app cannot alter users' roles, delete rows, modify the migration ledger,
  // or create schema objects. UPDATE(username) is required by PostgreSQL
  // for FOR SHARE row locks on users. Role provisioning uses the trusted migrator CLI.
  await db.query(`
    GRANT SELECT, INSERT (username, email, password), UPDATE (username) ON users TO sif_app;
    GRANT SELECT, INSERT, UPDATE ON active_sessions, security_alerts TO sif_app;
    GRANT SELECT, INSERT ON session_events, admin_actions TO sif_app;
    GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO sif_app;
  `)
  console.log(applied.length ? 'Applied migrations: '+applied.join(', ') : 'Database schema is up to date')
  console.log('Runtime privileges configured')
}
if (require.main === module) migrate().catch(err => {
  console.error('[deploy] migration failed:', err.code || err.name)
  process.exitCode = 1
}).finally(() => db.close())
module.exports = { migrate }
