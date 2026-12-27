-- Section 5.3 tables.
CREATE TABLE IF NOT EXISTS external_bindings (
    binding_id               TEXT PRIMARY KEY,
    uri                      TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE,
    system                   TEXT NOT NULL,
    external_id              TEXT NOT NULL,
    direction                TEXT NOT NULL CHECK (direction IN ('pull', 'push', 'bidirectional')),
    last_exported_version_id TEXT,
    last_etag                TEXT,
    upstream_state           TEXT NOT NULL DEFAULT 'active' CHECK (upstream_state IN ('active', 'stale', 'deleted_upstream', 'conflict')),
    last_synced_at           TEXT,
    UNIQUE (uri, system, external_id)
);
CREATE TABLE IF NOT EXISTS external_exports (
    idempotency_key TEXT PRIMARY KEY CHECK (length(idempotency_key) = 64),
    uri             TEXT NOT NULL,
    system          TEXT NOT NULL,
    external_id     TEXT,
    response_json   TEXT,
    created_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS data_audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id   TEXT NOT NULL,
    act_as_id  TEXT,
    action     TEXT NOT NULL CHECK (action IN ('slice_mount', 'sensitive_read', 'doc_export', 'connector_export', 'hard_purge', 'trust_attestation')),
    target_uri TEXT,
    domain     TEXT,
    details    TEXT,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS data_audit_no_update BEFORE UPDATE ON data_audit_log
BEGIN SELECT RAISE(ABORT, 'data_audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS data_audit_no_delete BEFORE DELETE ON data_audit_log
BEGIN SELECT RAISE(ABORT, 'data_audit_log is append-only'); END;
CREATE TABLE IF NOT EXISTS cron_leases (
    job_id       TEXT NOT NULL,
    window_key   TEXT NOT NULL,
    lease_owner  TEXT NOT NULL,
    leased_until TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('leased', 'done', 'failed')),
    PRIMARY KEY (job_id, window_key)
);
CREATE TABLE IF NOT EXISTS runs (
    run_id                 TEXT PRIMARY KEY,
    role_id                TEXT NOT NULL,
    principal_id           TEXT NOT NULL,
    act_as_id              TEXT,
    model                  TEXT,
    prompt_sha256          TEXT,
    uris_read_json         TEXT NOT NULL DEFAULT '[]',
    proposals_created_json TEXT NOT NULL DEFAULT '[]',
    tokens_in              INTEGER NOT NULL DEFAULT 0,
    tokens_out             INTEGER NOT NULL DEFAULT 0,
    cost_usd               REAL NOT NULL DEFAULT 0,
    status                 TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'aborted')),
    started_at             TEXT NOT NULL,
    finished_at            TEXT
);
CREATE TABLE IF NOT EXISTS proposal_feedback (
    feedback_id        TEXT PRIMARY KEY,
    proposal_uri       TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL CHECK (length(fingerprint_sha256) = 64),
    decision           TEXT NOT NULL CHECK (decision IN ('accepted', 'rejected', 'deferred')),
    decided_by         TEXT NOT NULL,
    reason             TEXT,
    cooldown_until     TEXT,
    decided_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_fingerprint ON proposal_feedback(fingerprint_sha256, decided_at);
