const jwt = require('jsonwebtoken')
const { randomUUID } = require('node:crypto')
const { getJwtConfig } = require('../config')

const ISSUER = 'session-integrity-firewall'
const AUDIENCE = 'sif-api'
const ALGORITHM = 'HS256'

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
