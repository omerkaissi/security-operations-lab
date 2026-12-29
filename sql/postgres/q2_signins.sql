-- The reporting period is the final 20% of the log's time span.
WITH report AS (
    SELECT MIN(timestamp) + (MAX(timestamp) - MIN(timestamp)) * 0.8 AS starts_at
    FROM events
),

-- Keep one row per account and second, including 30 minutes of prior history.
activity AS (
    SELECT
        account_id,
        timestamp AS event_time,
        MIN(event_id) FILTER (WHERE action = 'log_in') AS sign_in_event_id,
        MIN(event_id) FILTER (WHERE action = 'exceed_failed_password_limit') AS warning_id,
        COUNT(*) > 1 AS tied
    FROM events
    WHERE action IN ('log_in', 'exceed_failed_password_limit')
      AND account_id ~ '^<user:[0-9]+>$'
      AND timestamp >= (SELECT starts_at FROM report) - INTERVAL '30 minutes'
    GROUP BY account_id, timestamp
),

-- Look back one step in each account's timeline.
pairs AS (
    SELECT
        account_id,
        sign_in_event_id,
        event_time AS sign_in_time,
        LAG(warning_id) OVER history AS warning_event_id,
        LAG(event_time) OVER history AS warning_time,
        tied OR LAG(tied) OVER history AS ambiguous
    FROM activity
    WINDOW history AS (PARTITION BY account_id ORDER BY event_time)
)

SELECT
    sign_in_event_id,
    account_id,
    sign_in_time,
    warning_event_id,
    warning_time,
    EXTRACT(EPOCH FROM (sign_in_time - warning_time))::INTEGER AS delay_seconds,
    ambiguous
FROM pairs
WHERE sign_in_event_id IS NOT NULL
  AND warning_event_id IS NOT NULL
  AND sign_in_time >= (SELECT starts_at FROM report)
  AND sign_in_time <= warning_time + INTERVAL '30 minutes'
ORDER BY sign_in_time, sign_in_event_id;