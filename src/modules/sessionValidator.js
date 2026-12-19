const { verifyToken } = require('../utils/jwt')
const { getRiskConfig } = require('../config')
const { withTransaction } = require('../db/transaction')
const { scoreRisk } = require('./riskEngine')
const { decideRisk } = require('./decisionEngine')

function evaluate(sif, policy) {
  Object.assign(sif, scoreRisk(sif, policy))
  sif.decision = decideRisk(sif)
}

// Serialize observations, scoring and session state changes for the same
// token on one database connection. No access is granted before commit.
async function validateSession(req, res, next) {
  const sif = req.sif
  const policy = getRiskConfig()
  sif.policy = policy
  sif.revoked = false
  if (!sif.rawToken) {
    sif.reason = 'no_token'
    delete sif.rawToken
    evaluate(sif, policy)
    return next()
  }
  const { valid, decoded } = verifyToken(sif.rawToken)
  if (!valid) {
    sif.reason = 'invalid_token'
    delete sif.rawToken
    evaluate(sif, policy)
    return next()
  }
  try {
    await withTransaction(async client => {
      const result = await client.query(
        `SELECT session_id, ip_hash, ua_hash, device_hash,
           (observed_ip_hash IS NOT NULL AND observed_ip_hash <> $3 AND
            observed_at >= clock_timestamp() - ($4::integer * interval '1 second')) AS recent_cross_ip
         FROM active_sessions
         WHERE token_hash = $1 AND user_id = $2 AND status = 'active'
           AND expires_at > clock_timestamp()
         FOR UPDATE`,
        [sif.tokenHash, decoded.userId, sif.ipHash, policy.contextWindowSeconds]
      )
      const row = result.rows[0]
      if (!row) {
        sif.reason = 'session_not_found'
        evaluate(sif, policy)
        return
      }
      sif.userId = decoded.userId
      sif.sessionId = row.session_id
      sif.ipMatch = row.ip_hash === sif.ipHash
      sif.uaMatch = row.ua_hash === sif.uaHash
      sif.deviceMatch = row.device_hash === sif.deviceHash
      sif.concurrent = row.recent_cross_ip === true
      sif.reason = sif.concurrent ? 'concurrent_session' : !sif.ipMatch ? 'ip_mismatch'
        : !sif.uaMatch ? 'ua_mismatch' : !sif.deviceMatch ? 'device_mismatch' : 'ok'
      sif.valid = sif.reason === 'ok'
      evaluate(sif, policy)

      // A critical context anomaly on an authenticated active session revokes
      // that session only, inside the same transaction as the observation.
      const revoke = sif.decision === 'block' && !sif.valid
      const update = await client.query(
        `UPDATE active_sessions SET observed_ip_hash = $1, observed_at = clock_timestamp(),
          last_seen = CASE WHEN $2::boolean THEN clock_timestamp() ELSE last_seen END,
          status = CASE WHEN $3::boolean THEN 'blocked' ELSE status END,
          ended_at = CASE WHEN $3::boolean THEN clock_timestamp() ELSE ended_at END
         WHERE session_id = $4 AND user_id = $5 AND token_hash = $6
           AND status = 'active' AND expires_at > clock_timestamp()`,
        [sif.ipHash, sif.decision === 'allow', revoke, sif.sessionId, sif.userId, sif.tokenHash]
      )
      if (update.rowCount !== 1) {
        sif.valid = false
        sif.reason = 'session_not_found'
        evaluate(sif, policy)
        return
      }
      sif.revoked = revoke
    })
  } catch (err) {
    console.error('[sessionValidator] DB error:', err.code || err.name || 'Error')
    sif.valid = false
    sif.revoked = false
    sif.reason = 'db_error'
    evaluate(sif, policy)
  } finally {
    // No downstream component requires the raw bearer token.
    delete sif.rawToken
  }
  next()
}

module.exports = { validateSession }
