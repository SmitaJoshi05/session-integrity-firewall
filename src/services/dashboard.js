const db = require('../db/connection')
const { withTransaction } = require('../db/transaction')

const roles = ['analyst', 'admin']
async function getOperator(userId, database = db) {
  const { rows } = await database.query('SELECT id, username, role FROM users WHERE id = $1', [userId])
  return rows[0]
}

async function summary(database = db) {
  const { rows } = await database.query(`
    SELECT
      (SELECT COUNT(*)::int FROM active_sessions WHERE status='active' AND expires_at > clock_timestamp()) AS active_sessions,
      (SELECT COUNT(*)::int FROM security_alerts WHERE status='open') AS open_alerts,
      COUNT(*) FILTER (WHERE action_taken='block')::int AS blocked,
      COUNT(*) FILTER (WHERE action_taken='challenge')::int AS challenged,
      COUNT(*) FILTER (WHERE action_taken='allow')::int AS allowed,
      COUNT(*) FILTER (WHERE risk_level='critical')::int AS critical,
      COUNT(*) FILTER (WHERE risk_level='high')::int AS high,
      COUNT(*) FILTER (WHERE risk_level='medium')::int AS medium,
      COUNT(*) FILTER (WHERE risk_level='low')::int AS low
    FROM session_events WHERE event_type='api_access' AND timestamp >= CURRENT_TIMESTAMP - interval '24 hours'`)
  const trend = await database.query(`
    SELECT to_char(day, 'YYYY-MM-DD') AS day,
      COUNT(e.event_id) FILTER (WHERE e.action_taken='allow')::int AS allowed,
      COUNT(e.event_id) FILTER (WHERE e.action_taken='challenge')::int AS challenged,
      COUNT(e.event_id) FILTER (WHERE e.action_taken='block')::int AS blocked
    FROM generate_series(CURRENT_DATE - 6, CURRENT_DATE, interval '1 day') AS days(day)
    LEFT JOIN session_events e ON e.timestamp >= day AND e.timestamp < day + interval '1 day'
      AND e.event_type='api_access'
    GROUP BY day ORDER BY day`)
  return { ...rows[0], trend: trend.rows }
}

function page(rows, limit) {
  return { items: rows.slice(0, limit), hasMore: rows.length > limit }
}

async function listSessions({ status, offset, limit }, database = db) {
  const { rows } = await database.query(`
    SELECT s.session_id, s.user_id, u.username,
      CASE WHEN s.status='active' AND s.expires_at <= clock_timestamp() THEN 'expired' ELSE s.status END AS status,
      s.created_at, s.last_seen, s.expires_at, s.ended_at
    FROM active_sessions s JOIN users u ON u.id=s.user_id
    WHERE ($1::text IS NULL OR
       CASE WHEN s.status='active' AND s.expires_at <= clock_timestamp() THEN 'expired' ELSE s.status END = $1)
    ORDER BY s.created_at DESC, s.session_id DESC LIMIT $2 OFFSET $3`, [status, limit+1, offset])
  return page(rows, limit)
}

async function listEvents({ risk, action, offset, limit }, database = db) {
  const { rows } = await database.query(`
    SELECT e.event_id, e.event_type, e.session_id, e.risk_score, e.risk_level,
      e.action_taken, e.timestamp, u.username,
      e.metadata->>'reason' AS reason, COALESCE(e.metadata->'signals','[]'::jsonb) AS signals,
      COALESCE(e.metadata->'revoked','false'::jsonb) AS revoked
    FROM session_events e LEFT JOIN users u ON u.id=e.user_id
    WHERE e.event_type IN ('api_access','reauth_success','reauth_failed','dashboard_denied')
      AND ($1::text IS NULL OR e.risk_level=$1)
      AND ($2::text IS NULL OR e.action_taken=$2)
    ORDER BY e.timestamp DESC, e.event_id DESC LIMIT $3 OFFSET $4`, [risk, action, limit+1, offset])
  return page(rows, limit)
}

async function listAlerts({ status, offset, limit }, database = db) {
  const { rows } = await database.query(`
    SELECT a.alert_id::text, a.severity, a.status, a.created_at, a.acknowledged_at,
      u.username, e.session_id, e.risk_score, e.metadata->>'reason' AS reason
    FROM security_alerts a JOIN session_events e ON e.event_id=a.event_id
      LEFT JOIN users u ON u.id=e.user_id
    WHERE ($1::text IS NULL OR a.status=$1)
    ORDER BY a.created_at DESC, a.alert_id DESC LIMIT $2 OFFSET $3`, [status, limit+1, offset])
  return page(rows, limit)
}

async function listActions({ offset, limit }, database = db) {
  const { rows } = await database.query(`
    SELECT a.action_id::text, a.action, a.target_id, a.details, a.created_at, u.username AS actor
    FROM admin_actions a LEFT JOIN users u ON u.id=a.actor_user_id
    ORDER BY a.created_at DESC, a.action_id DESC LIMIT $1 OFFSET $2`, [limit+1,offset])
  return page(rows,limit)
}

async function lockOperator(client, actor, allowed) {
  const { rows } = await client.query(`
    SELECT u.role FROM users u JOIN active_sessions s ON s.user_id=u.id
    WHERE u.id=$1 AND s.session_id=$2 AND s.status='active' AND s.expires_at > clock_timestamp()
    FOR SHARE OF u,s`, [actor.userId, actor.sessionId])
  return rows.length === 1 && allowed.includes(rows[0].role)
}

async function logAction(client, actor, action, targetId, details = {}) {
  await client.query(`INSERT INTO admin_actions(actor_user_id,actor_session_id,action,target_id,details)
    VALUES ($1,$2,$3,$4,$5::jsonb)`,
  [actor?.userId || null, actor?.sessionId || null, action, String(targetId), JSON.stringify(details)])
}

async function terminateSession(actor, target, database = db) {
  if (actor.sessionId === target) return 'own_session'
  return withTransaction(async client => {
    if (!await lockOperator(client, actor, ['admin'])) return 'forbidden'
    const result = await client.query(`UPDATE active_sessions SET status='terminated',ended_at=clock_timestamp()
      WHERE session_id=$1 AND status='active' AND expires_at > clock_timestamp() RETURNING session_id`, [target])
    if (result.rowCount !== 1) return 'not_active'
    await logAction(client, actor, 'session_terminated', target)
    return 'ok'
  }, database)
}

async function acknowledgeAlert(actor, target, database = db) {
  return withTransaction(async client => {
    if (!await lockOperator(client, actor, roles)) return 'forbidden'
    const result = await client.query(`UPDATE security_alerts SET status='acknowledged',
      acknowledged_at=clock_timestamp(),acknowledged_by=$2 WHERE alert_id=$1 AND status='open' RETURNING alert_id`,
      [target, actor.userId])
    if (result.rowCount !== 1) return 'not_open'
    await logAction(client, actor, 'alert_acknowledged', target)
    return 'ok'
  }, database)
}

async function setUserRole(email, role, database = db) {
  if (!['user',...roles].includes(role)) throw new Error('Invalid role')
  return withTransaction(async client => {
    const { rows } = await client.query('SELECT id, role FROM users WHERE email=$1 FOR UPDATE',[email])
    const user = rows[0]
    if (!user) return false
    if (user.role !== role) {
      await client.query('UPDATE users SET role=$1 WHERE id=$2',[role,user.id])
      await logAction(client, null, 'role_changed', user.id, {previous:user.role, role, source:'local_cli'})
    }
    return true
  }, database)
}

module.exports = { getOperator, summary, listSessions, listEvents, listAlerts, listActions, terminateSession, acknowledgeAlert, setUserRole }
