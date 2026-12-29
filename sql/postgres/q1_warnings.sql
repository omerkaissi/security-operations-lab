SELECT
    account_id,
    COUNT(*) AS warning_count
FROM events
WHERE action = 'exceed_failed_password_limit'
GROUP BY account_id
ORDER BY warning_count DESC, account_id ASC
LIMIT 10;