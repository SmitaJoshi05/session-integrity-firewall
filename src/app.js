const express = require('express')
const path = require('node:path')
const { createDashboardRouter } = require('./routes/dashboard')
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
  app.use((req,res,next)=>{
    res.set('X-Content-Type-Options','nosniff')
    res.set('Referrer-Policy','no-referrer')
    res.set('X-Frame-Options','DENY')
    res.set('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    next()
  })
  app.use('/auth', createAuthRouter())
  app.use('/api/dashboard', createDashboardRouter())
  app.use('/dashboard', express.static(path.join(__dirname,'../public'), {index:'index.html',dotfiles:'deny'}))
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
