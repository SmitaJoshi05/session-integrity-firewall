const express = require('express')
const { sifPipeline } = require('../modules/sifPipeline')
const service = require('../services/dashboard')
const db = require('../db/connection')
const { recordEvent } = require('../modules/auditLogger')

const allowedRoles = ['analyst','admin']
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
function filter(value, allowed) {
  if (value === undefined || value === '') return null
  if (typeof value !== 'string' || !allowed.includes(value)) throw new Error('Invalid filter')
  return value
}
function pagination(query) {
  const raw = query.offset ?? '0'
  if (typeof raw !== 'string' || !/^\d{1,5}$/.test(raw) || Number(raw)>10000) throw new Error('Invalid offset')
  return {offset:Number(raw),limit:25}
}
function actor(req) { return {userId:req.sif.userId,sessionId:req.sif.sessionId} }
function sendMutation(res, result) {
  if (result==='ok') return res.json({status:'ok'})
  if (result==='forbidden') return res.status(403).json({error:'Dashboard permission denied'})
  return res.status(409).json({error:result==='own_session'?'Use sign out to end your own session':'Target is no longer available for this action'})
}
function createDashboardRouter() {
  const router=express.Router()
  router.use((req,res,next)=>{ res.set('Cache-Control','no-store'); req.sifEventType='dashboard_access'; next() })
  router.use(...sifPipeline)
  router.use(async (req,res,next)=>{
    const operator=await service.getOperator(req.sif.userId)
    if (!operator || !allowedRoles.includes(operator.role)) {
      try {
        await recordEvent(db,{...req.sif,eventType:'dashboard_denied',riskScore:100,riskLevel:'critical',
          decision:'block',reason:'dashboard_role_denied',alert:false})
      } catch (err) { console.error('[dashboard] denied access audit failed:',err.code||err.name||'Error') }
      return res.status(403).json({error:'Dashboard permission denied'})
    }
    req.operator=operator
    next()
  })
  router.get('/me',(req,res)=>res.json({...req.operator,sessionId:req.sif.sessionId}))
  router.get('/summary',async(req,res)=>res.json(await service.summary()))
  const listing=(handler,parse)=>async(req,res)=>{
    let options
    try {options={...pagination(req.query),...parse(req.query)}} catch {return res.status(400).json({error:'Invalid filter or pagination'})}
    res.json(await handler(options))
  }
  router.get('/sessions',listing(service.listSessions,q=>({status:filter(q.status,['active','terminated','blocked','expired'])})))
  router.get('/events',listing(service.listEvents,q=>({risk:filter(q.risk,['low','medium','high','critical']),action:filter(q.action,['allow','challenge','block'])})))
  router.get('/alerts',listing(service.listAlerts,q=>({status:filter(q.status,['open','acknowledged'])})))
  router.get('/actions',listing(service.listActions,()=>({})))
  router.post('/sessions/:id/terminate',async(req,res)=>{
    if(req.operator.role!=='admin')return res.status(403).json({error:'Dashboard permission denied'})
    if(!uuid.test(req.params.id))return res.status(400).json({error:'Invalid session ID'})
    sendMutation(res,await service.terminateSession(actor(req),req.params.id.toLowerCase()))
  })
  router.post('/alerts/:id/acknowledge',async(req,res)=>{
    if(!/^[1-9]\d{0,18}$/.test(req.params.id)||BigInt(req.params.id)>9223372036854775807n)return res.status(400).json({error:'Invalid alert ID'})
    sendMutation(res,await service.acknowledgeAlert(actor(req),req.params.id))
  })
  return router
}
module.exports={createDashboardRouter}
