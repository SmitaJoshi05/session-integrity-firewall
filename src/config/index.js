const path = require('node:path')
const dotenv = require('dotenv')
const { parseTrustProxy } = require('../utils/trustProxy')

// Always resolve the local file relative to the project, not the current
// working directory. Explicit environment variables take precedence.
dotenv.config({ path: path.resolve(__dirname, '../../config/.env'), quiet: true })

function integer(name, fallback, min, max) {
  const raw = process.env[name] ?? String(fallback)
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw)) ||
      Number(raw) < min || Number(raw) > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`)
  }
  return Number(raw)
}

function required(name) {
  const value = process.env[name]
  if (!value || !value.trim()) throw new Error(`${name} is required`)
  return value
}

function getJwtConfig() {
  const secret = required('JWT_SECRET')
  if (Buffer.byteLength(secret, 'utf8') < 32) {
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

function getRiskConfig() {
  return {
    ipWeight: integer('SIF_RISK_IP_WEIGHT', 55, 1, 100),
    uaWeight: integer('SIF_RISK_UA_WEIGHT', 45, 1, 100),
    deviceWeight: integer('SIF_RISK_DEVICE_WEIGHT', 45, 1, 100),
    recentContextWeight: integer('SIF_RISK_RECENT_CONTEXT_WEIGHT', 95, 1, 100),
    blockThreshold: integer('SIF_RISK_BLOCK_THRESHOLD', 90, 1, 100),
    contextWindowSeconds: integer('SIF_CONTEXT_WINDOW_SECONDS', 120, 1, 3600)
  }
}

function getAppConfig() {
  getJwtConfig()
  getRiskConfig()
  return {
    port: integer('PORT', 3000, 1, 65535),
    trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
    cleanupIntervalMs: integer('SESSION_CLEANUP_INTERVAL_MS', 60000, 1000, 86400000)
  }
}

function getDatabaseConfig() {
  return {
    host: process.env.DB_HOST || 'localhost',
    port: integer('DB_PORT', 5432, 1, 65535),
    user: required('DB_USER'),
    password: required('DB_PASSWORD'),
    database: required('DB_NAME'),
    max: integer('DB_POOL_MAX', 10, 1, 100),
    connectionTimeoutMillis: integer('DB_CONNECT_TIMEOUT_MS', 5000, 100, 60000),
    statement_timeout: integer('DB_STATEMENT_TIMEOUT_MS', 30000, 100, 600000),
    idleTimeoutMillis: 30000
  }
}

module.exports = { getJwtConfig, getAppConfig, getDatabaseConfig, getRiskConfig }
