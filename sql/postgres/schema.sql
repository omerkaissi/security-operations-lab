CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY CHECK (account_id <> ''),
    is_system BOOLEAN GENERATED ALWAYS AS (account_id = 'system') STORED
);

CREATE TABLE IF NOT EXISTS import_batches (
    batch_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_version TEXT NOT NULL UNIQUE CHECK (source_version <> ''),
    imported_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT LOCALTIMESTAMP
);

CREATE TABLE IF NOT EXISTS events (
    event_id BIGINT PRIMARY KEY,
    batch_id BIGINT NOT NULL REFERENCES import_batches(batch_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    timestamp TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    event_source TEXT NOT NULL,
    session TEXT NOT NULL,
    action TEXT NOT NULL,
    action_target TEXT NOT NULL,
    action_data TEXT NOT NULL,
    os_family TEXT NOT NULL,
    os_variant TEXT NOT NULL,
    os_version TEXT NOT NULL,
    browser_family TEXT NOT NULL,
    browser_version TEXT NOT NULL,
    is_mobile BOOLEAN,
    geo_ip TEXT NOT NULL,
    geo_country TEXT NOT NULL,
    geo_city TEXT NOT NULL
);

CREATE TEMP TABLE IF NOT EXISTS staging_events (
    event_id BIGINT,
    timestamp TIMESTAMP WITHOUT TIME ZONE,
    event_source TEXT,
    actor TEXT,
    session TEXT,
    action TEXT,
    action_target TEXT,
    action_data TEXT,
    os_family TEXT,
    os_variant TEXT,
    os_version TEXT,
    browser_family TEXT,
    browser_version TEXT,
    is_mobile TEXT,
    geo_ip TEXT,
    geo_country TEXT,
    geo_city TEXT
) ON COMMIT DELETE ROWS;