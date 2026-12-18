const express = require('express')
const { sifPipeline } = require('../modules/sifPipeline')

function createProtectedRouter() {
  const router = express.Router()
  // Public routes belong elsewhere; all handlers on this router are protected.
  router.get('/health', ...sifPipeline, (req, res) => {
    res.status(200).json({
      status: 'SIF is running securely',
      time: new Date().toISOString(),
      sifData: { riskScore: req.sif.riskScore, riskLevel: req.sif.riskLevel, decision: req.sif.decision }
    })
  })
  return router
}
module.exports = { createProtectedRouter }
