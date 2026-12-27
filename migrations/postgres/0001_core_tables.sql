-- PostgreSQL counterpart of migrations/sqlite/0001_init.sql (sections 5.2 and 5.4).
-- Run as a superuser or as the database owner with CREATEROLE.

CREATE TABLE principals (
    principal_id TEXT PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('human', 'agent', 'service')),
    display_name TEXT,
    token_epoch  BIGINT NOT NULL DEFAULT 0 CHECK (token_epoch >= 0),
    suspended    BOOLEAN NOT NULL DEFAULT FALSE,
    model_policy_floor TEXT NOT NULL DEFAULT 'none' CHECK (model_policy_floor IN ('none', 'local_only', 'approved_cloud')),
    domains      TEXT[] NOT NULL DEFAULT '{}',
    projects     TEXT[] NOT NULL DEFAULT '{*}',
    managed_by   TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE documents (
    uri                  TEXT PRIMARY KEY,
    domain               TEXT NOT NULL,
    project              TEXT,
    path                 TEXT NOT NULL,
    display_path         TEXT,
    doc_type             TEXT NOT NULL,
    mime_type            TEXT,
    size_bytes           BIGINT CHECK (size_bytes IS NULL OR size_bytes >= 0),
    template_version     INTEGER CHECK (template_version IS NULL OR template_version >= 1),
    tier                 TEXT NOT NULL CHECK (tier IN ('session', 'working', 'canonical')),
    visibility           TEXT NOT NULL CHECK (visibility IN ('private', 'scoped', 'shared')),
    owner_id             TEXT NOT NULL,
    owner_agents_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    model_policy         TEXT NOT NULL DEFAULT 'local_only' CHECK (model_policy IN ('none', 'local_only', 'approved_cloud')),
    no_dream             BOOLEAN NOT NULL DEFAULT FALSE,
    source_trust         TEXT NOT NULL DEFAULT 'untrusted_external' CHECK (source_trust IN ('human_authored', 'agent_derived', 'untrusted_external', 'mixed')),
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deprecated', 'superseded')),
    superseded_by        TEXT,
    review_by            DATE,
    last_verified_at     DATE,
    pinned               BOOLEAN NOT NULL DEFAULT FALSE,
    legal_hold           BOOLEAN NOT NULL DEFAULT FALSE,
    upstream_acl_json    JSONB,
    current_version_id   TEXT NOT NULL,
    blob_sha256          TEXT NOT NULL CHECK (blob_sha256 ~ '^[0-9a-f]{64}$'),
    has_conditionals     BOOLEAN NOT NULL DEFAULT FALSE,
    origin_pack          TEXT,
    origin_sha256        TEXT CHECK (origin_sha256 IS NULL OR origin_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at           TIMESTAMPTZ,
    deleted_at           TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ NOT NULL,
    -- Unconditional text only, so search can never reveal a hidden branch.
    title                TEXT NOT NULL DEFAULT '',
    search_text          TEXT,
    search_tsv           TSVECTOR
);
CREATE UNIQUE INDEX uq_documents_shared_path ON documents (domain, path) WHERE deleted_at IS NULL AND visibility = 'shared';
CREATE UNIQUE INDEX uq_documents_private_path ON documents (domain, owner_id, path) WHERE deleted_at IS NULL AND visibility = 'private';
CREATE UNIQUE INDEX uq_documents_scoped_path ON documents (domain, owner_id, path) WHERE deleted_at IS NULL AND visibility = 'scoped';
CREATE INDEX idx_docs_slice ON documents (domain, tier, visibility, model_policy) WHERE deleted_at IS NULL;
CREATE INDEX idx_docs_project ON documents (project, domain) WHERE deleted_at IS NULL;
CREATE INDEX idx_docs_path ON documents (domain, path) WHERE deleted_at IS NULL;
CREATE INDEX idx_docs_expires ON documents (expires_at) WHERE deleted_at IS NULL AND expires_at IS NOT NULL AND NOT pinned AND NOT legal_hold;
CREATE INDEX idx_docs_blob ON documents (blob_sha256);
CREATE INDEX idx_docs_search ON documents USING GIN (search_tsv);

-- ON UPDATE CASCADE carries history and grants along when a document gets a new address.
CREATE TABLE document_grants (
    uri          TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE,
    grantee_kind TEXT NOT NULL CHECK (grantee_kind IN ('principal', 'group')),
    grantee_id   TEXT NOT NULL,
    can_write    BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (uri, grantee_kind, grantee_id)
);

CREATE TABLE document_versions (
    version_id        TEXT PRIMARY KEY,
    uri               TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE,
    parent_version_id TEXT,
    blob_sha256       TEXT NOT NULL CHECK (blob_sha256 ~ '^[0-9a-f]{64}$'),
    author_id         TEXT NOT NULL,
    act_as_id         TEXT,
    act_chain_json    JSONB,
    delegation_depth  INTEGER NOT NULL DEFAULT 0 CHECK (delegation_depth >= 0),
    created_at        TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_versions_uri_parent ON document_versions (uri, parent_version_id);

CREATE TABLE uri_aliases (
    alias_uri     TEXT PRIMARY KEY,
    canonical_uri TEXT NOT NULL,
    reason        TEXT NOT NULL CHECK (reason IN ('domain_move', 'type_reclassify', 'promotion', 'merge', 'manual')),
    created_at    TIMESTAMPTZ NOT NULL,
    created_by    TEXT NOT NULL,
    CHECK (alias_uri <> canonical_uri)
);
CREATE INDEX idx_aliases_canonical ON uri_aliases (canonical_uri);

CREATE TABLE document_tombstones (
    uri              TEXT PRIMARY KEY,
    domain           TEXT NOT NULL,
    doc_type         TEXT NOT NULL,
    title            TEXT,
    author_id        TEXT,
    act_as_id        TEXT,
    last_version_id  TEXT,
    last_blob_sha256 TEXT CHECK (last_blob_sha256 IS NULL OR last_blob_sha256 ~ '^[0-9a-f]{64}$'),
    summary_hint     TEXT CHECK (summary_hint IS NULL OR length(summary_hint) <= 240),
    reason           TEXT NOT NULL CHECK (reason IN ('ttl_expired', 'soft_deleted_purged', 'hard_purged', 'superseded')),
    created_at       TIMESTAMPTZ NOT NULL,
    expired_at       TIMESTAMPTZ NOT NULL,
    CHECK (reason <> 'hard_purged' OR (last_blob_sha256 IS NULL AND last_version_id IS NULL AND title IS NULL AND summary_hint IS NULL AND author_id IS NULL))
);

CREATE TABLE groups (
    group_id     TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    managed_by   TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE group_memberships (
    group_id     TEXT NOT NULL REFERENCES groups (group_id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    managed_by   TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    PRIMARY KEY (group_id, principal_id)
);

CREATE TABLE events (
    seq        BIGSERIAL PRIMARY KEY,
    event_id   TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL CHECK (event_type IN ('upsert', 'delete', 'promote', 'expire', 'alias', 'policy_refresh')),
    domain     TEXT NOT NULL,
    project    TEXT,
    visibility TEXT NOT NULL CHECK (visibility IN ('private', 'scoped', 'shared')),
    owner_id   TEXT NOT NULL,
    uri        TEXT,
    version_id TEXT,
    path       TEXT,
    emitted_at TIMESTAMPTZ NOT NULL,
    CHECK (
        (event_type IN ('upsert', 'delete', 'promote', 'expire') AND uri IS NOT NULL AND version_id IS NOT NULL AND path IS NOT NULL)
        OR (event_type = 'alias' AND uri IS NOT NULL)
        OR event_type = 'policy_refresh'
    )
);
CREATE INDEX idx_events_domain_seq ON events (domain, seq);
