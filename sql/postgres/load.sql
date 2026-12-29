-- Record the dataset version once.
INSERT INTO import_batches (source_version)
VALUES ('IAM-UEBA v1')
ON CONFLICT (source_version) DO NOTHING;

-- Store each distinct actor, including the system account.
INSERT INTO accounts (account_id)
SELECT DISTINCT actor
FROM staging_events
ON CONFLICT (account_id) DO NOTHING;

-- Link each event to its account and import batch.
INSERT INTO events (
    event_id, batch_id, account_id, timestamp,
    event_source, session, action, action_target, action_data,
    os_family, os_variant, os_version,
    browser_family, browser_version, is_mobile,
    geo_ip, geo_country, geo_city
)
SELECT
    s.event_id,
    (SELECT batch_id FROM import_batches WHERE source_version = 'IAM-UEBA v1'),
    s.actor,
    s.timestamp,
    s.event_source,
    s.session,
    s.action,
    s.action_target,
    s.action_data,
    s.os_family,
    s.os_variant,
    s.os_version,
    s.browser_family,
    s.browser_version,
    NULLIF(s.is_mobile, '')::BOOLEAN,
    s.geo_ip,
    s.geo_country,
    s.geo_city
FROM staging_events AS s
ON CONFLICT (event_id) DO NOTHING;