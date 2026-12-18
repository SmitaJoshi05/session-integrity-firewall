// Unknown or failed validation must never be treated as an authentication success.
const policy = {
  concurrent_session: [95, 'critical'],
  ip_mismatch: [85, 'critical'],
  device_mismatch: [65, 'high'],
  ua_mismatch: [65, 'high'],
  session_not_found: [100, 'critical'],
  invalid_token: [100, 'critical'],
  no_token: [100, 'critical'],
  db_error: [100, 'critical']
}
function evaluateRisk(req, res, next) {
  if (!req.sif) return next()
  const [score, level] = req.sif.valid === true && req.sif.reason === 'ok'
    ? [0, 'low']
    : (Object.hasOwn(policy, req.sif.reason) ? policy[req.sif.reason] : [100, 'critical'])
  req.sif.riskScore = score
  req.sif.riskLevel = level
  next()
}
module.exports = { evaluateRisk }
