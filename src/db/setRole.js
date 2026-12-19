const db = require('./connection')
const { setUserRole } = require('../services/dashboard')
const [email, role, ...extra] = process.argv.slice(2)
async function main() {
  if (!email || !['user','analyst','admin'].includes(role) || extra.length) {
    throw new Error('Usage: npm run user:role -- <existing-email> <user|analyst|admin>')
  }
  if (!await setUserRole(email, role)) throw new Error('User not found')
  console.log('Role updated')
}
main().catch(err => { console.error(err.message); process.exitCode=1 }).finally(()=>db.close())
