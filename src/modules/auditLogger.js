const db = require('../db/connection')

// One SQL statement commits the event and optional alert together. Never
// store raw tokens, passwords, request bodies or unhashed context.
async function recordEvent(database, event) {
  const { sessionId, userId, eventType = 'api_access', riskScore, riskLevel, decision,
    ipHash, uaHash, reason, signals = [], aggregation, policy, revoked = false, alert = false } = event
  const metadata = { reason, signals, aggregation, policy, revoked }
  await database.query(
    `WITH inserted_event AS (
      INSERT INTO session_events
        (session_id, user_id, event_type, risk_score, risk_level, action_taken, ip_hash, ua_hash, metadata)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) RETURNING event_id
    )
    INSERT INTO security_alerts (event_id, severity)
    SELECT event_id, $5 FROM inserted_event WHERE $10::boolean`,
    [sessionId || null, userId || null, eventType, riskScore ?? 100, riskLevel || 'critical',
      decision || 'block', ipHash || null, uaHash || null, JSON.stringify(metadata), alert]
  )
}

async function logEvent(req, res, next) {
  if (req.sif) {
    const sif = req.sif
    try {
      // Only authenticated context anomalies create alerts; anonymous invalid
      // tokens remain audit events, not an unbounded alert stream.
      await recordEvent(db, { ...sif, eventType: req.sifEventType || 'api_access', alert: Boolean(sif.sessionId &&
        (sif.decision === 'challenge' || sif.revoked)) })
    } catch (err) {
      console.error('[auditLogger] DB error:', err.code || err.name || 'Error')
    }
  }
  next()
}
module.exports = { logEvent, recordEvent }
