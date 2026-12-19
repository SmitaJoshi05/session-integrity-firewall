-- Store only the latest observed IP hash per token-bound session.
ALTER TABLE active_sessions ADD COLUMN observed_ip_hash VARCHAR(255);
ALTER TABLE active_sessions ADD COLUMN observed_at TIMESTAMPTZ;
ALTER TABLE active_sessions ADD CONSTRAINT active_sessions_observation_check
  CHECK ((observed_ip_hash IS NULL) = (observed_at IS NULL));

CREATE TABLE security_alerts (
  alert_id BIGSERIAL PRIMARY KEY,
  event_id INTEGER NOT NULL UNIQUE REFERENCES session_events(event_id) ON DELETE CASCADE,
  severity VARCHAR(20) NOT NULL CHECK (severity IN ('high', 'critical')),
  status VARCHAR(20) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_security_alerts_status_time ON security_alerts(status, created_at DESC);
