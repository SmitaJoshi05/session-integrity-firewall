// Bounded, process-local fixed-window limiter. Multi-instance deployments need
// a shared store and an upstream rate limit.
function createRateLimit({ max, windowMs = 15 * 60 * 1000, maxKeys = 10000, key = req => req.ip }) {
  const buckets = new Map()
  let nextSweep = 0
  return (req, res, next) => {
    const now = Date.now()
    if (now >= nextSweep) {
      for (const [id, bucket] of buckets) {
        if (bucket.reset <= now) buckets.delete(id)
      }
      nextSweep = now + Math.min(windowMs, 60000)
    }
    const id = key(req)
    let bucket = buckets.get(id)
    if (!bucket || bucket.reset <= now) {
      if (!bucket && buckets.size >= maxKeys) {
        return res.status(503).json({ error: 'Authentication temporarily unavailable' })
      }
      bucket = { count: 0, reset: now + windowMs }
      buckets.set(id, bucket)
    }
    if (bucket.count >= max) {
      res.set('Retry-After', String(Math.max(1, Math.ceil((bucket.reset - now) / 1000))))
      return res.status(429).json({ error: 'Too many requests; try again later' })
    }
    bucket.count++
    next()
  }
}
module.exports = { createRateLimit }
