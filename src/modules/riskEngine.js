const { getRiskConfig } = require('../config')

// IP and UA are separate signals. The composite device hash includes both,
// so count its mismatch only if IP and UA already match. Recent cross-IP
// reuse overlaps with the IP signal: take max, not the sum of both.
function scoreRisk(sif, policy = getRiskConfig()) {
  const contextReasons = ['ip_mismatch', 'ua_mismatch', 'device_mismatch', 'concurrent_session']
  if (sif.valid === true && sif.reason === 'ok' && !sif.concurrent &&
      sif.ipMatch === true && sif.uaMatch === true && sif.deviceMatch === true) {
    return { riskScore: 0, riskLevel: 'low', signals: [], aggregation: 'none' }
  }
  if (!contextReasons.includes(sif.reason)) {
    return { riskScore: 100, riskLevel: 'critical',
      signals: [{ code: sif.reason || 'validation_failed', weight: 100 }], aggregation: 'hard_deny' }
  }
  const signals = []
  const add = (code, weight) => signals.push({ code, weight })
  if (sif.ipMatch === false) add('ip_mismatch', policy.ipWeight)
  if (sif.uaMatch === false) add('ua_mismatch', policy.uaWeight)
  if (sif.ipMatch === true && sif.uaMatch === true && sif.deviceMatch === false) {
    add('device_mismatch', policy.deviceWeight)
  }
  const baseline = signals.reduce((total, signal) => total + signal.weight, 0)
  if (sif.concurrent) add('recent_cross_ip_reuse', policy.recentContextWeight)
  if (!signals.length) return { riskScore: 100, riskLevel: 'critical',
    signals: [{ code: 'inconsistent_context', weight: 100 }], aggregation: 'hard_deny' }
  const riskScore = Math.min(100, Math.max(baseline, sif.concurrent ? policy.recentContextWeight : 0))
  return { riskScore, riskLevel: riskScore >= policy.blockThreshold ? 'critical' : 'high',
    signals, aggregation: 'max(context_sum,recent_cross_ip_reuse)' }
}

function evaluateRisk(req, res, next) {
  if (req.sif) Object.assign(req.sif, scoreRisk(req.sif))
  next()
}
module.exports = { scoreRisk, evaluateRisk }
