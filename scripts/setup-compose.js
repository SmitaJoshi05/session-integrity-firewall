// Generate local-only credentials without printing or overwriting them.
const { randomBytes } = require('node:crypto')
const { writeFileSync } = require('node:fs')
const path = require('node:path')
const target = path.join(__dirname, '../.env')
const keys = ['SIF_BOOTSTRAP_PASSWORD', 'SIF_MIGRATOR_PASSWORD', 'SIF_RUNTIME_PASSWORD', 'SIF_JWT_SECRET']
const contents = keys.map(key => key+'='+randomBytes(32).toString('hex')).join('\n')+'\nSIF_PORT=3000\n'
try {
  writeFileSync(target, contents, { flag: 'wx', mode: 0o600 })
  console.log('Created local .env. Keep it private and backed up.')
} catch (err) {
  console.error(err.code === 'EEXIST' ? '.env already exists; refusing to overwrite it.' : 'Could not create .env: '+err.code)
  process.exitCode = 1
}
