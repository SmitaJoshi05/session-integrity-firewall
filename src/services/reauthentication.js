const bcrypt = require('bcryptjs')
const db = require('../db/connection')
const { withTransaction } = require('../db/transaction')
const { issueToken, verifyToken } = require('../utils/jwt')
const { hashToken, hashValue } = require('../utils/hash')
const { bindSession } = require('../modules/sessionBinder')
const { recordEvent } = require('../modules/auditLogger')

const dummyHash = bcrypt.hashSync('sif-reauth-dummy-password-not-a-credential', 10)

async function reauthenticate(token, password, req) {
  const { valid, decoded } = verifyToken(token)
  if (!valid) return null
  const tokenHash = hashToken(token)
  const result = await db.query(
    `SELECT s.session_id, u.password FROM active_sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND s.user_id = $2 AND s.status = 'active'
        AND s.expires_at > clock_timestamp()`, [tokenHash, decoded.userId]
  )
  const row = result.rows[0]
  const correct = await bcrypt.compare(password, row ? row.password : dummyHash)
  const event = {
    sessionId: row?.session_id, userId: decoded.userId,
    ipHash: hashValue(req.ip || req.socket?.remoteAddress || 'unknown'),
    uaHash: hashValue(req.get('user-agent') || 'unknown')
  }
  if (!row || !correct) {
    if (row) {
      try {
        await recordEvent(db, { ...event, eventType: 'reauth_failed', riskScore: 65, riskLevel: 'high',
          decision: 'block', reason: 'password_verification_failed' })
      } catch (err) { console.error('[reauth] audit failed:', err.code || err.name || 'Error') }
    }
    return null
  }
  return withTransaction(async client => {
    // Atomic single-use rotation. A revoked/expired token cannot be renewed.
    const ended = await client.query(
      `UPDATE active_sessions SET status = 'terminated', ended_at = clock_timestamp()
        WHERE token_hash = $1 AND user_id = $2 AND status = 'active'
          AND expires_at > clock_timestamp() RETURNING session_id`,
      [tokenHash, decoded.userId]
    )
    if (ended.rowCount !== 1) return null
    const replacement = issueToken({ userId: decoded.userId })
    const sessionId = await bindSession(decoded.userId, replacement, req, client)
    await recordEvent(client, { ...event, eventType: 'reauth_success', riskScore: 0, riskLevel: 'low',
      decision: 'allow', reason: 'password_verified_token_rotated' })
    return { token: replacement, sessionId }
  })
}
module.exports = { reauthenticate }
