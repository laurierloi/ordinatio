-- Frozen DDL, copied from specification section 5.2.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS documents (
    uri                  TEXT PRIMARY KEY,
    domain               TEXT NOT NULL,
    project              TEXT,
    path                 TEXT NOT NULL,             -- domain-relative lowercase-NFC
    display_path         TEXT,
    doc_type             TEXT NOT NULL,
    mime_type            TEXT,                      -- T3-01 (NULL for markdown or 'text/markdown')
    size_bytes           INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0),
    template_version     INTEGER CHECK (template_version IS NULL OR template_version >= 1), -- T3-07
    tier                 TEXT NOT NULL CHECK (tier IN ('session', 'working', 'canonical')),
    visibility           TEXT NOT NULL CHECK (visibility IN ('private', 'scoped', 'shared')),
    owner_id             TEXT NOT NULL,
    owner_agents_allowed INTEGER NOT NULL DEFAULT 0 CHECK (owner_agents_allowed IN (0, 1)),
    model_policy         TEXT NOT NULL DEFAULT 'local_only' CHECK (model_policy IN ('none', 'local_only', 'approved_cloud')),
    no_dream             INTEGER NOT NULL DEFAULT 0 CHECK (no_dream IN (0, 1)),
    source_trust         TEXT NOT NULL DEFAULT 'untrusted_external' CHECK (source_trust IN ('human_authored', 'agent_derived', 'untrusted_external', 'mixed')),
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deprecated', 'superseded')), -- T3-06
    superseded_by        TEXT,
    review_by            TEXT,
    last_verified_at     TEXT,
    pinned               INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    legal_hold           INTEGER NOT NULL DEFAULT 0 CHECK (legal_hold IN (0, 1)),
    upstream_acl_json    TEXT,                      -- T2-08 (required for doc_type = 'ref' by policy)
    current_version_id   TEXT NOT NULL,
    blob_sha256          TEXT NOT NULL CHECK (length(blob_sha256) = 64),
    has_conditionals     INTEGER NOT NULL DEFAULT 0 CHECK (has_conditionals IN (0, 1)),
    origin_pack          TEXT,
    origin_sha256        TEXT CHECK (origin_sha256 IS NULL OR length(origin_sha256) = 64),
    expires_at           TEXT,                      -- UTC RFC 3339 or NULL
    deleted_at           TEXT,                      -- UTC RFC 3339 soft-delete marker or NULL
    updated_at           TEXT NOT NULL              -- UTC RFC 3339
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_documents_shared_path
    ON documents(domain, path) WHERE deleted_at IS NULL AND visibility = 'shared';
CREATE UNIQUE INDEX IF NOT EXISTS uq_documents_private_path
    ON documents(domain, owner_id, path) WHERE deleted_at IS NULL AND visibility = 'private';
CREATE UNIQUE INDEX IF NOT EXISTS uq_documents_scoped_path
    ON documents(domain, owner_id, path) WHERE deleted_at IS NULL AND visibility = 'scoped';
CREATE INDEX IF NOT EXISTS idx_docs_slice
    ON documents(domain, tier, visibility, model_policy) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_docs_expires
    ON documents(expires_at) WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND pinned = 0 AND legal_hold = 0;

CREATE TABLE IF NOT EXISTS document_grants (
    uri                TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE,
    grantee_kind       TEXT NOT NULL CHECK (grantee_kind IN ('principal', 'group')),
    grantee_id         TEXT NOT NULL,
    can_write          INTEGER NOT NULL DEFAULT 0 CHECK (can_write IN (0, 1)),
    PRIMARY KEY (uri, grantee_kind, grantee_id)
);

CREATE TABLE IF NOT EXISTS document_versions (
    version_id         TEXT PRIMARY KEY,            -- ULID
    uri                TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE,
    parent_version_id  TEXT,
    blob_sha256        TEXT NOT NULL CHECK (length(blob_sha256) = 64),
    author_id          TEXT NOT NULL,
    act_as_id          TEXT,
    act_chain_json     TEXT,                        -- JSON array of delegating principals (T2-06)
    delegation_depth   INTEGER NOT NULL DEFAULT 0 CHECK (delegation_depth >= 0),
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_versions_uri_parent ON document_versions(uri, parent_version_id);

-- No hard FK on canonical_uri so Alias -> Tombstone survives expiry/purge & ord migrate
CREATE TABLE IF NOT EXISTS uri_aliases (
    alias_uri          TEXT PRIMARY KEY,
    canonical_uri      TEXT NOT NULL,
    reason             TEXT NOT NULL CHECK (reason IN ('domain_move', 'type_reclassify', 'promotion', 'merge', 'manual')),
    created_at         TEXT NOT NULL,
    created_by         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aliases_canonical ON uri_aliases(canonical_uri);

CREATE TABLE IF NOT EXISTS document_tombstones (
    uri                TEXT PRIMARY KEY,
    domain             TEXT NOT NULL,
    doc_type           TEXT NOT NULL,
    title              TEXT,
    author_id          TEXT,
    act_as_id          TEXT,
    last_version_id    TEXT,
    last_blob_sha256   TEXT CHECK (last_blob_sha256 IS NULL OR length(last_blob_sha256) = 64),
    summary_hint       TEXT CHECK (summary_hint IS NULL OR length(summary_hint) <= 240),
    reason             TEXT NOT NULL CHECK (reason IN ('ttl_expired', 'soft_deleted_purged', 'hard_purged', 'superseded')),
    created_at         TEXT NOT NULL,
    expired_at         TEXT NOT NULL,
    CHECK (reason <> 'hard_purged' OR (
        last_blob_sha256 IS NULL
        AND last_version_id IS NULL
        AND title IS NULL
        AND summary_hint IS NULL
        AND author_id IS NULL
    ))
);

-- Lean rdf_quads: domain is named graph slot g; ALL ACL/model_policy/no_dream/grants joined via source_uri -> documents
CREATE TABLE IF NOT EXISTS rdf_quads (
    quad_id            TEXT PRIMARY KEY,            -- SHA-256 hex of length-prefixed (domain, subject, predicate, object_value, object_kind, datatype, source_uri)
    domain             TEXT NOT NULL,
    subject            TEXT NOT NULL,
    predicate          TEXT NOT NULL,
    object_value       TEXT NOT NULL,
    object_kind        TEXT NOT NULL CHECK (object_kind IN ('uri', 'literal')),
    datatype           TEXT NOT NULL DEFAULT '',
    source_uri         TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_quads_gspo ON rdf_quads(domain, subject, predicate);
CREATE INDEX IF NOT EXISTS idx_quads_uri_obj ON rdf_quads(domain, object_value) WHERE object_kind = 'uri';
CREATE INDEX IF NOT EXISTS idx_quads_source ON rdf_quads(source_uri);

-- T3-03: Wikilink lookup index (distinct from uri_aliases; scoped strictly on query)
CREATE TABLE IF NOT EXISTS doc_link_targets (
    target_norm        TEXT NOT NULL,
    target_kind        TEXT NOT NULL CHECK (target_kind IN ('stem', 'alias', 'heading')),
    uri                TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE,
    PRIMARY KEY (target_norm, target_kind, uri)
);
CREATE INDEX IF NOT EXISTS idx_link_targets_norm ON doc_link_targets(target_norm);

-- T3-02: Unconditional-only full-text search index (excludes <!-- if --> branches)
CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
    uri UNINDEXED,
    domain UNINDEXED,
    title,
    body_text,
    tags
);

-- T1-08: Groups & Roles
CREATE TABLE IF NOT EXISTS groups (
    group_id           TEXT PRIMARY KEY,
    display_name       TEXT NOT NULL,
    created_at         TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS group_memberships (
    group_id           TEXT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
    principal_id       TEXT NOT NULL,
    PRIMARY KEY (group_id, principal_id)
);
CREATE TABLE IF NOT EXISTS principal_roles (
    principal_id       TEXT NOT NULL,
    role_id            TEXT NOT NULL,
    domain             TEXT NOT NULL DEFAULT '*',
    PRIMARY KEY (principal_id, role_id, domain)
);

-- Transactional outbox (denormalized scope retained because events outlive deleted docs)
CREATE TABLE IF NOT EXISTS events (
    seq                INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id           TEXT NOT NULL UNIQUE,
    event_type         TEXT NOT NULL CHECK (event_type IN ('upsert', 'delete', 'promote', 'expire', 'alias', 'policy_refresh')),
    domain             TEXT NOT NULL,               -- '*' allowed for instance-wide policy_refresh
    project            TEXT,
    visibility         TEXT NOT NULL CHECK (visibility IN ('private', 'scoped', 'shared')),
    owner_id           TEXT NOT NULL,
    uri                TEXT,
    version_id         TEXT,
    path               TEXT,
    emitted_at         TEXT NOT NULL,
    CHECK (
        (event_type IN ('upsert', 'delete', 'promote', 'expire') AND uri IS NOT NULL AND version_id IS NOT NULL AND path IS NOT NULL)
        OR (event_type = 'alias' AND uri IS NOT NULL)
        OR (event_type = 'policy_refresh')
    )
);
CREATE INDEX IF NOT EXISTS idx_events_domain_seq ON events(domain, seq);

-- Local-only sync bookkeeping (never migrated to PostgreSQL)
CREATE TABLE IF NOT EXISTS sync_state (
    key                TEXT PRIMARY KEY,
    value              TEXT NOT NULL
);
