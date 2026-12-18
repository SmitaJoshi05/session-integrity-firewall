function makeDecision(req, res, next) {
  if (!req.sif) return next()
  const { valid, reason, riskLevel } = req.sif
  req.sif.decision = valid === true && reason === 'ok' && riskLevel === 'low'
    ? 'allow' : riskLevel === 'high' ? 'challenge' : 'block'
  next()
}
module.exports = { makeDecision }
