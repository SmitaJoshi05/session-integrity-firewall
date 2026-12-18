const jwt = require('jsonwebtoken')
const { randomUUID } = require('node:crypto')

const ISSUER = 'session-integrity-firewall'
const AUDIENCE = 'sif-api'
const ALGORITHM = 'HS256'

function getJwtConfig() {
  const secret = process.env.JWT_SECRET
  if (!secret || Buffer.byteLength(secret, 'utf8') < 32) {
    throw new Error('JWT_SECRET must contain at least 32 bytes of randomly generated secret material')
  }
  const expiresIn = process.env.JWT_EXPIRES_IN || '1h'
  if (!/^[1-9]\d*(s|m|h|d)$/.test(expiresIn)) {
    throw new Error('JWT_EXPIRES_IN must be a positive duration with a unit (s, m, h or d)')
  }
  const units = { s: 1, m: 60, h: 3600, d: 86400 }
  if (Number(expiresIn.slice(0, -1)) * units[expiresIn.slice(-1)] > 7 * 86400) {
    throw new Error('JWT_EXPIRES_IN cannot exceed seven days')
  }
  return { secret, expiresIn }
}

function issueToken({ userId }) {
  if (!Number.isSafeInteger(userId) || userId < 1) throw new Error('Invalid user ID')
  const { secret, expiresIn } = getJwtConfig()
  return jwt.sign({ userId }, secret, {
    algorithm: ALGORITHM, issuer: ISSUER, audience: AUDIENCE,
    jwtid: randomUUID(), expiresIn
  })
}

function verifyToken(token) {
  const { secret } = getJwtConfig()
  try {
    const decoded = jwt.verify(token, secret, {
      algorithms: [ALGORITHM], issuer: ISSUER, audience: AUDIENCE
    })
    if (!decoded || !Number.isSafeInteger(decoded.userId) || decoded.userId < 1 ||
        typeof decoded.jti !== 'string' || !decoded.jti ||
        !Number.isSafeInteger(decoded.exp)) return { valid: false }
    return { valid: true, decoded }
  } catch {
    return { valid: false }
  }
}

module.exports = { issueToken, verifyToken, getJwtConfig }
