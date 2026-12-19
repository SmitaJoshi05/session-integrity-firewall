// Run as the runtime database role, e.g. docker compose exec -T app node - < deploy/check-runtime.js
const assert = require('node:assert/strict')
const { Client } = require('pg')
async function main() {
  const client = new Client({
    host:process.env.DB_HOST,port:Number(process.env.DB_PORT),database:process.env.DB_NAME,
    user:process.env.DB_USER,password:process.env.DB_PASSWORD
  })
  await client.connect()
  try {
    const {rows:[role]}=await client.query("SELECT current_user AS name, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname=current_user")
    assert.equal(role.name,'sif_app')
    assert.ok(!role.rolsuper&&!role.rolcreatedb&&!role.rolcreaterole)
    const {rows:[grants]}=await client.query(`
      SELECT has_schema_privilege(current_user,'public','CREATE') AS create_schema_object,
      has_column_privilege(current_user,'users','role','UPDATE') AS update_role,
      has_column_privilege(current_user,'users','role','INSERT') AS assign_role,
      has_table_privilege(current_user,'session_events','UPDATE') AS change_events,
      has_table_privilege(current_user,'session_events','DELETE') AS delete_events,
      has_table_privilege(current_user,'schema_migrations','UPDATE') AS change_migrations,
      has_table_privilege(current_user,'active_sessions','UPDATE') AS update_sessions
    `)
    assert.deepEqual(grants,{create_schema_object:false,update_role:false,assign_role:false,change_events:false,delete_events:false,change_migrations:false,update_sessions:true})
    console.log('Runtime database privilege checks passed.')
  } finally { await client.end() }
}
main().catch(err=>{console.error(err.message);process.exitCode=1})
