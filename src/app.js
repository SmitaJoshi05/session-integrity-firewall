const express = require('express')
const { getAppConfig } = require('./config')
const { createAuthRouter } = require('./routes/auth')
const { createProtectedRouter } = require('./routes/protected')

function createApp() {
  const config = getAppConfig()
  const app = express()
  app.disable('x-powered-by')
  app.set('trust proxy', config.trustProxy)
  app.use(express.json({ limit: '16kb' }))
  // Process liveness is deliberately separate from authenticated session validation.
  app.get('/live', (req, res) => res.set('Cache-Control', 'no-store').json({ status: 'ok' }))
  app.use('/auth', createAuthRouter())
  app.use(createProtectedRouter())
  app.use((req, res) => res.status(404).json({ error: 'Route not found' }))
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON body' })
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body too large' })
    console.error('[app] request failed:', err.code || err.name || 'Error')
    res.status(500).json({ error: 'Something went wrong' })
  })
  return app
}
module.exports = { createApp }
