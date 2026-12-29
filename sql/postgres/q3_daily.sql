-- Use the same reporting period and matching rules as Q2.
WITH report AS (
    SELECT
        MIN(timestamp) + (MAX(timestamp) - MIN(timestamp)) * 0.8 AS starts_at,
        MAX(timestamp) AS ends_at
    FROM events
),

activity AS (
    SELECT
        account_id,
        timestamp AS event_time,
        MIN(event_id) FILTER (WHERE action = 'log_in') AS sign_in_event_id,
        MIN(event_id) FILTER (WHERE action = 'exceed_failed_password_limit') AS warning_id
    FROM events
    WHERE action IN ('log_in', 'exceed_failed_password_limit')
      AND account_id ~ '^<user:[0-9]+>$'
      AND timestamp >= (SELECT starts_at FROM report) - INTERVAL '30 minutes'
    GROUP BY account_id, timestamp
),

pairs AS (
    SELECT
        sign_in_event_id,
        event_time AS sign_in_time,
        LAG(warning_id) OVER history AS warning_event_id,
        LAG(event_time) OVER history AS warning_time
    FROM activity
    WINDOW history AS (PARTITION BY account_id ORDER BY event_time)
),

matches AS (
    SELECT sign_in_time::DATE AS day, sign_in_event_id
    FROM pairs
    WHERE sign_in_event_id IS NOT NULL
      AND warning_event_id IS NOT NULL
      AND sign_in_time >= (SELECT starts_at FROM report)
      AND sign_in_time <= warning_time + INTERVAL '30 minutes'
),

-- Include every calendar day, even when no sign-ins matched.
calendar AS (
    SELECT GENERATE_SERIES(
        DATE_TRUNC('day', starts_at),
        DATE_TRUNC('day', ends_at),
        INTERVAL '1 day'
    )::DATE AS day
    FROM report
),

daily AS (
    SELECT c.day, COUNT(m.sign_in_event_id) AS sign_in_count
    FROM calendar AS c
    LEFT JOIN matches AS m ON m.day = c.day
    GROUP BY c.day
)

-- Average the current day and up to six preceding days.
SELECT
    day,
    sign_in_count,
    ROUND(AVG(sign_in_count) OVER (
        ORDER BY day ROWS BETWEEN 6 PRECEDING AND CURRENT ROW
    ), 2) AS avg_7d
FROM daily
ORDER BY day;