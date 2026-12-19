const { interceptRequest } = require('./interceptor')
const { validateSession } = require('./sessionValidator')
const { logEvent } = require('./auditLogger')
const { enforce } = require('./enforcementLayer')

// Validation invokes the risk and decision engines under the per-session row
// lock so context observation and critical revocation are atomic.
const sifPipeline = [interceptRequest, validateSession, logEvent, enforce]
module.exports = { sifPipeline }
