const express = require('express')
const bcrypt = require('bcryptjs')
const pool = require('../db/connection')
const { issueToken, verifyToken } = require('../utils/jwt')
const { bindSession } = require('../modules/sessionBinder')
const { hashToken } = require('../utils/hash')
const { createRateLimit } = require('../utils/rateLimit')
const { reauthenticate } = require('../services/reauthentication')

// Compare against a dummy bcrypt hash for non-existent accounts to reduce
// the timing discrepancy. It is not a user credential.
const dummyHash = bcrypt.hashSync('sif-dummy-password-not-a-credential', 10)

function validEmail(value) {
  return typeof value === 'string' && value.length <= 150 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
}
function validPassword(value, registering = false) {
  return typeof value === 'string' && !value.includes('\0') &&
    value.length >= (registering ? 15 : 1) && Buffer.byteLength(value, 'utf8') <= 72
}
function errorResponse(res, error) {
  console.error('[auth] operation failed:', error.code || error.name || 'Error')
  return res.status(500).json({ error: 'Authentication operation failed' })
}

function createAuthRouter() {
  const router = express.Router()
  const loginLimit = createRateLimit({ max: 20 })
  const registerLimit = createRateLimit({ max: 10 })
  const reauthLimit = createRateLimit({ max: 10 })
  const logoutLimit = createRateLimit({ max: 60 })
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  })

  router.post('/register', registerLimit, async (req, res) => {
    const { username, email, password } = req.body || {}
    if (typeof username !== 'string' || username.length < 1 || username.length > 100 ||
        username.trim() !== username || !username.trim() ||
        !validEmail(email) || !validPassword(password, true)) {
      return res.status(400).json({ error: 'Provide a valid username, email and password (15 characters minimum, 72 UTF-8 bytes maximum)' })
    }
    try {
      const hashedPassword = await bcrypt.hash(password, 10)
      const result = await pool.query(
        'INSERT INTO users (username, email, password) VALUES ($1, $2, $3) RETURNING id, username, email',
        [username, email, hashedPassword]
      )
      return res.status(201).json({ message: 'User created', user: result.rows[0] })
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'Unable to register with the supplied details' })
      return errorResponse(res, err)
    }
  })

  router.post('/login', loginLimit, async (req, res) => {
    const { email, password } = req.body || {}
    if (!validEmail(email) || !validPassword(password)) {
      return res.status(400).json({ error: 'Provide a valid email and password' })
    }
    try {
      const result = await pool.query('SELECT id, password FROM users WHERE email = $1', [email])
      const user = result.rows[0]
      const valid = await bcrypt.compare(password, user ? user.password : dummyHash)
      if (!user || !valid) return res.status(401).json({ error: 'Invalid credentials' })
      const token = issueToken({ userId: user.id })
      const sessionId = await bindSession(user.id, token, req)
      return res.json({ message: 'Login successful', token, sessionId })
    } catch (err) {
      return errorResponse(res, err)
    }
  })

  // Password step-up rotates the token and binds the replacement to this context.
  router.post('/reauthenticate', reauthLimit, async (req, res) => {
    const match = /^Bearer ([^\s]+)$/i.exec(req.get('authorization') || '')
    const { password } = req.body || {}
    if (!match) return res.status(401).json({ error: 'Verification failed' })
    if (!validPassword(password)) return res.status(400).json({ error: 'Provide a valid password' })
    try {
      const result = await reauthenticate(match[1], password, req)
      if (!result) return res.status(401).json({ error: 'Verification failed' })
      return res.json({ message: 'Session verified', ...result })
    } catch (err) {
      return errorResponse(res, err)
    }
  })

  // Possession of a valid bearer token permits revoking only that token's
  // session, even if the client's network context has changed. Idempotent.
  router.post('/logout', logoutLimit, async (req, res) => {
    const match = /^Bearer ([^\s]+)$/i.exec(req.get('authorization') || '')
    if (!match) return res.status(401).json({ error: 'Valid bearer token required' })
    try {
      const token = match[1]
      const { valid, decoded } = verifyToken(token)
      if (!valid) return res.status(401).json({ error: 'Valid bearer token required' })
      await pool.query(
        "UPDATE active_sessions SET status = 'terminated', ended_at = clock_timestamp() WHERE token_hash = $1 AND user_id = $2 AND status = 'active'",
        [hashToken(token), decoded.userId]
      )
      return res.json({ message: 'Logged out successfully' })
    } catch (err) {
      return errorResponse(res, err)
    }
  })

  return router
}

module.exports = { createAuthRouter }
