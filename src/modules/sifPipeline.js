const { interceptRequest } = require('./interceptor')
const { validateSession } = require('./sessionValidator')
const { evaluateRisk } = require('./riskEngine')
const { makeDecision } = require('./decisionEngine')
const { logEvent } = require('./auditLogger')
const { enforce } = require('./enforcementLayer')

// Preserve ordering: audit decisions before enforcement; only explicitly
// validated requests can reach the protected route handler.
const sifPipeline = [interceptRequest, validateSession, evaluateRisk, makeDecision, logEvent, enforce]
module.exports = { sifPipeline }
