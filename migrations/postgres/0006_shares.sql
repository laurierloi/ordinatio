-- Shares with their origin, and the owner's right to share (decision of 24 December 2026:
-- people may share and unshare their own documents without doc:change_visibility).
CREATE FUNCTION app.may_share(owner TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT app.txt('kind') <> 'agent'
       AND (app.has_cap('doc:change_visibility') OR (app.txt('kind') = 'human' AND owner = app.txt('principal_id')))
$$;
GRANT EXECUTE ON FUNCTION app.may_share(TEXT) TO scr_runtime, scr_maintenance;

CREATE TABLE document_shares (
    uri          TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE,
    grantee_kind TEXT NOT NULL CHECK (grantee_kind IN ('principal', 'group', 'everyone')),
    grantee_id   TEXT NOT NULL,
    can_write    BOOLEAN NOT NULL DEFAULT FALSE,
    via          TEXT NOT NULL DEFAULT '',
    shared_by    TEXT NOT NULL,
    shared_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (uri, grantee_kind, grantee_id, via)
);
CREATE INDEX idx_shares_via ON document_shares (via) WHERE via <> '';
ALTER TABLE document_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_shares FORCE ROW LEVEL SECURITY;
-- `via` can name a document that a reader does not know, so only those who may change
-- the shares see them. Readers find the names in the document's `shared_with`.
CREATE POLICY shares_all ON document_shares FOR ALL TO scr_runtime
    USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = document_shares.uri
        AND app.may_share(d.owner_id)))
    WITH CHECK (shared_by = app.txt('principal_id') AND EXISTS (SELECT 1 FROM documents d WHERE d.uri = document_shares.uri
        AND app.may_share(d.owner_id)));
GRANT SELECT, INSERT, DELETE ON document_shares TO scr_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON document_shares TO scr_maintenance;

CREATE OR REPLACE FUNCTION guard_document_update() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE own BOOLEAN := app.txt('kind') = 'human' AND OLD.owner_id = app.txt('principal_id');
BEGIN
    IF current_user <> 'scr_runtime' THEN RETURN NEW; END IF;
    IF NEW.owner_id IS DISTINCT FROM OLD.owner_id AND NOT app.has_cap('doc:change_visibility') THEN
        RAISE EXCEPTION 'changing the owner needs doc:change_visibility' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.visibility IS DISTINCT FROM OLD.visibility AND NOT app.may_share(OLD.owner_id) THEN
        RAISE EXCEPTION 'only the owner may share this document' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.model_policy, NEW.no_dream, NEW.owner_agents_allowed) IS DISTINCT FROM (OLD.model_policy, OLD.no_dream, OLD.owner_agents_allowed)
       AND NOT (own OR app.has_cap('doc:change_visibility')) THEN
        RAISE EXCEPTION 'changing AI access needs doc:change_visibility' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.legal_hold IS DISTINCT FROM OLD.legal_hold THEN
        RAISE EXCEPTION 'a legal hold is set by an administrator' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.tier <> 'canonical' AND NEW.tier = 'canonical' AND NOT app.has_cap('doc:promote_canonical') THEN
        RAISE EXCEPTION 'promotion needs doc:promote_canonical' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.has_conditionals AND OLD.blob_sha256 <> NEW.blob_sha256 AND NOT app.has_cap('doc:read_raw') THEN
        RAISE EXCEPTION 'replacing conditional text needs doc:read_raw' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION app.set_grants(u TEXT, kinds TEXT[], ids TEXT[], writes BOOLEAN[]) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT app.can_read_uri(u) OR NOT EXISTS (SELECT 1 FROM documents d WHERE d.uri = u AND app.may_share(d.owner_id)) THEN
        RAISE EXCEPTION 'only the owner may share this document' USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM document_grants WHERE uri = u;
    INSERT INTO document_grants SELECT u, k, i, w FROM unnest(kinds, ids, writes) x (k, i, w);
END $$;
