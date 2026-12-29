CREATE INDEX IF NOT EXISTS events_auth_account_time_idx
ON events (account_id, timestamp)
INCLUDE (event_id, action)
WHERE action IN ('log_in', 'exceed_failed_password_limit');