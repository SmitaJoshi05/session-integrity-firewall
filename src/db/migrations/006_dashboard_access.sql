ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user'
  CHECK (role IN ('user', 'analyst', 'admin'));

ALTER TABLE security_alerts ADD COLUMN acknowledged_at TIMESTAMPTZ;
ALTER TABLE security_alerts ADD COLUMN acknowledged_by INTEGER REFERENCES users(id) ON DELETE SET NULL;

CREATE TABLE admin_actions (
  action_id BIGSERIAL PRIMARY KEY,
  actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  actor_session_id UUID REFERENCES active_sessions(session_id) ON DELETE SET NULL,
  action VARCHAR(50) NOT NULL CHECK (action IN ('role_changed', 'session_terminated', 'alert_acknowledged')),
  target_id TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_admin_actions_created_at ON admin_actions(created_at DESC);
CREATE INDEX idx_session_events_type_time ON session_events(event_type, timestamp DESC);
