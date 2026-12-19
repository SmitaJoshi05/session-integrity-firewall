function decideRisk(sif) {
  if (sif.valid === true && sif.reason === 'ok' && sif.riskLevel === 'low' && sif.riskScore === 0) return 'allow'
  if (sif.valid === false && sif.riskLevel === 'high') return 'challenge'
  return 'block'
}

function makeDecision(req, res, next) {
  if (req.sif) req.sif.decision = decideRisk(req.sif)
  next()
}
module.exports = { decideRisk, makeDecision }
