-- Bind :start (inclusive) and :stop (exclusive) as ISO timestamps, and
-- :minutes as an integer. Find the next login before filtering by period:
-- an earlier login outside the period may already have used the warning.
WITH next_login AS (
    SELECT w.event_id AS warning_id, w.timestamp AS warned_at,
           (
               SELECT s.event_id
               FROM iam_events AS s
               WHERE s.actor = w.actor AND s.action = 'log_in'
                 AND s.timestamp > w.timestamp AND s.timestamp < :stop
               ORDER BY s.timestamp, s.event_id
               LIMIT 1
           ) AS sign_in_id
    FROM iam_events AS w
    WHERE w.action = 'exceed_failed_password_limit' AND w.timestamp < :stop
      AND w.actor GLOB '<user:[0-9]*>'
      AND substr(w.actor, 7, length(w.actor) - 7) NOT GLOB '*[^0-9]*'
), ranked AS (
    SELECT s.event_id AS sign_in_id, n.warning_id,
           row_number() OVER (
               PARTITION BY s.event_id
               ORDER BY n.warned_at DESC, n.warning_id
           ) AS priority
    FROM next_login AS n
    JOIN iam_events AS s ON s.event_id = n.sign_in_id
    WHERE s.timestamp >= :start AND s.timestamp < :stop
      AND strftime('%s', s.timestamp) - strftime('%s', n.warned_at) <= :minutes * 60
)
SELECT sign_in_id, warning_id
FROM ranked
WHERE priority = 1
ORDER BY sign_in_id;
