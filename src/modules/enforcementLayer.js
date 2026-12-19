function enforce(req, res, next) {
  if (!req.sif) return res.status(500).json({ error: 'Security validation unavailable' })
  const { decision, reason, valid, riskLevel } = req.sif
  res.set('Cache-Control', 'no-store')
  if (reason === 'db_error') return res.status(503).json({ error: 'Security validation unavailable' })
  if (decision === 'allow' && valid === true && reason === 'ok' && riskLevel === 'low') return next()
  if (decision === 'challenge' && riskLevel === 'high') {
    return res.status(401).json({ error: 'Verification required' })
  }
  return res.status(403).json({ error: 'Access denied' })
}
module.exports = { enforce }
