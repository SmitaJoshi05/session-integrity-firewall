const { isIP } = require('node:net')

// Trust only explicitly configured proxy addresses/subnets, never a universal
// boolean or hop count. Direct connections ignore X-Forwarded-For by default.
function parseTrustProxy(value = '') {
  if (!value.trim()) return false
  return value.split(',').map(entry => {
    const subnet = entry.trim()
    const [address, prefix, ...extra] = subnet.split('/')
    const family = isIP(address)
    const max = family === 4 ? 32 : 128
    if (!family || extra.length || (prefix !== undefined &&
      (!/^\d+$/.test(prefix) || Number(prefix) < 1 || Number(prefix) > max))) {
      throw new Error('TRUST_PROXY must be a comma-separated list of explicit IP addresses or non-universal CIDRs')
    }
    return subnet
  })
}

module.exports = { parseTrustProxy }
