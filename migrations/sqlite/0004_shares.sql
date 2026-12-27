-- Where each grant comes from, so that a share can be revoked exactly.
CREATE TABLE IF NOT EXISTS document_shares (
    uri          TEXT NOT NULL REFERENCES documents(uri) ON DELETE CASCADE,
    grantee_kind TEXT NOT NULL CHECK (grantee_kind IN ('principal', 'group', 'everyone')),
    grantee_id   TEXT NOT NULL,
    can_write    INTEGER NOT NULL DEFAULT 0 CHECK (can_write IN (0, 1)),
    via          TEXT NOT NULL DEFAULT '',  -- '' for a direct share, else the address or folder it started from
    shared_by    TEXT NOT NULL,
    shared_at    TEXT NOT NULL,
    PRIMARY KEY (uri, grantee_kind, grantee_id, via)
);
-- Documents whose text still names an access state that a newer decision replaced.
CREATE TABLE IF NOT EXISTS stale_access (lineage TEXT PRIMARY KEY);
