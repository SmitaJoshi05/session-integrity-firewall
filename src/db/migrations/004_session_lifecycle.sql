-- Support both the initial migration schema and the older init.sql users table.
ALTER TABLE users ALTER COLUMN username TYPE VARCHAR(100);
ALTER TABLE users ALTER COLUMN email TYPE VARCHAR(150);

ALTER TABLE active_sessions ADD COLUMN expires_at TIMESTAMPTZ;
ALTER TABLE active_sessions ADD COLUMN ended_at TIMESTAMPTZ;
ALTER TABLE active_sessions DROP CONSTRAINT active_sessions_status_check;
-- Old JWTs were stored only as hashes; their exact expiration cannot be recovered.
-- Require a fresh login without deleting any session or event history.
UPDATE active_sessions
SET status = 'terminated', ended_at = CURRENT_TIMESTAMP
WHERE status = 'active' OR status IS NULL;
ALTER TABLE active_sessions ALTER COLUMN status SET NOT NULL;
ALTER TABLE active_sessions ADD CONSTRAINT active_sessions_status_check
  CHECK (status IN ('active', 'terminated', 'blocked', 'expired'));
ALTER TABLE active_sessions ADD CONSTRAINT active_sessions_active_expiry_check
  CHECK (status <> 'active' OR (expires_at IS NOT NULL AND ended_at IS NULL));

CREATE INDEX idx_active_sessions_expiry
  ON active_sessions(expires_at) WHERE status = 'active';
