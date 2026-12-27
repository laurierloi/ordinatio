CREATE TABLE slices (
    slice_id   TEXT PRIMARY KEY,
    definition JSONB NOT NULL,
    managed_by TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE validation_rules (
    rule_id    TEXT PRIMARY KEY,
    doc_type   TEXT NOT NULL,
    definition JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE external_bindings (
    binding_id               TEXT PRIMARY KEY,
    uri                      TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE,
    system                   TEXT NOT NULL,
    external_id              TEXT NOT NULL,
    direction                TEXT NOT NULL CHECK (direction IN ('pull', 'push', 'bidirectional')),
    last_exported_version_id TEXT,
    last_etag                TEXT,
    upstream_state           TEXT NOT NULL DEFAULT 'active' CHECK (upstream_state IN ('active', 'stale', 'deleted_upstream', 'conflict')),
    last_synced_at           TIMESTAMPTZ,
    UNIQUE (uri, system, external_id)
);
CREATE TABLE external_exports (
    idempotency_key TEXT PRIMARY KEY CHECK (idempotency_key ~ '^[0-9a-f]{64}$'),
    uri             TEXT NOT NULL,
    system          TEXT NOT NULL,
    external_id     TEXT,
    response_json   JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE cron_leases (
    job_id       TEXT NOT NULL,
    window_key   TEXT NOT NULL,
    lease_owner  TEXT NOT NULL,
    leased_until TIMESTAMPTZ NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('leased', 'done', 'failed')),
    PRIMARY KEY (job_id, window_key)
);
CREATE TABLE runs (
    run_id                 TEXT PRIMARY KEY,
    role_id                TEXT NOT NULL,
    principal_id           TEXT NOT NULL,
    act_as_id              TEXT,
    model                  TEXT,
    prompt_sha256          TEXT,
    uris_read_json         JSONB NOT NULL DEFAULT '[]',
    proposals_created_json JSONB NOT NULL DEFAULT '[]',
    tokens_in              BIGINT NOT NULL DEFAULT 0,
    tokens_out             BIGINT NOT NULL DEFAULT 0,
    cost_usd               NUMERIC(12, 6) NOT NULL DEFAULT 0,
    status                 TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'aborted')),
    started_at             TIMESTAMPTZ NOT NULL,
    finished_at            TIMESTAMPTZ
);
CREATE TABLE proposal_feedback (
    feedback_id        TEXT PRIMARY KEY,
    proposal_uri       TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL CHECK (fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
    decision           TEXT NOT NULL CHECK (decision IN ('accepted', 'rejected', 'deferred')),
    decided_by         TEXT NOT NULL,
    reason             TEXT,
    cooldown_until     TIMESTAMPTZ,
    decided_at         TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_feedback_fingerprint ON proposal_feedback (fingerprint_sha256, decided_at);
