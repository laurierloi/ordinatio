-- What the network server needs: sign-in state, share links and object keys.

-- Event numbers must become visible in order, or a client that has seen number 6
-- would never learn of a number 5 that was committed later. Writers take this lock
-- last, so it is held only while the transaction commits.
CREATE FUNCTION app.next_event_turn() RETURNS VOID LANGUAGE sql AS $$ SELECT pg_advisory_xact_lock(hashtext('ordinatio:events')) $$;
CREATE FUNCTION order_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM app.next_event_turn();
    -- The default was evaluated before the lock was taken.
    NEW.seq := nextval('events_seq_seq');
    RETURN NEW;
END $$;
CREATE TRIGGER in_order BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION order_events();

CREATE FUNCTION app.latest_seq() RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
    AS $$ SELECT coalesce(max(seq), 0) FROM events $$;

-- `via` is replaced for people who may read the document but not share it: it can name
-- a document that they do not know.
CREATE FUNCTION app.share_state(u TEXT) RETURNS SETOF document_shares LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT s.uri, s.grantee_kind, s.grantee_id, s.can_write, CASE WHEN app.may_share(d.owner_id) THEN s.via ELSE '' END, s.shared_by, s.shared_at
    FROM document_shares s JOIN documents d USING (uri) WHERE s.uri = u AND app.can_read_uri(u) $$;

-- Links that open a document without signing in. `grantee_id` is the hash of the link's
-- secret, so the database cannot be used to rebuild a link.
ALTER TABLE document_shares DROP CONSTRAINT document_shares_grantee_kind_check;
ALTER TABLE document_shares ADD CONSTRAINT document_shares_grantee_kind_check CHECK (grantee_kind IN ('principal', 'group', 'everyone', 'link'));
CREATE INDEX idx_shares_link ON document_shares (grantee_id) WHERE grantee_kind = 'link';

DO $$ DECLARE f TEXT; BEGIN
    FOREACH f IN ARRAY ARRAY['latest_seq()', 'share_state(TEXT)'] LOOP
        EXECUTE 'GRANT CREATE ON SCHEMA app TO scr_maintenance';
        EXECUTE 'ALTER FUNCTION app.' || f || ' OWNER TO scr_maintenance';
        EXECUTE 'REVOKE CREATE ON SCHEMA app FROM scr_maintenance';
    END LOOP;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA app TO scr_runtime, scr_maintenance;
GRANT EXECUTE ON FUNCTION app.next_event_turn() TO scr_admin;

-- Sign-in happens before there is a caller, so requests cannot see these tables. The
-- server reaches them through its own role, which cannot touch documents or rights.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scr_auth') THEN CREATE ROLE scr_auth NOLOGIN; END IF;
END $$;
ALTER ROLE scr_auth NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
GRANT USAGE ON SCHEMA public TO scr_auth;

-- Short-lived steps of a sign-in. Secrets are stored as hashes only.
CREATE TABLE auth_pending (
    key_sha256 TEXT PRIMARY KEY CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
    step       TEXT NOT NULL CHECK (step IN ('redirect', 'code', 'device', 'user_code')),
    data       JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_auth_pending_end ON auth_pending (expires_at);
-- One row per sign-in. A refresh token works once; using an old one again ends the
-- session, because it means that someone copied it.
CREATE TABLE auth_sessions (
    session_id     TEXT PRIMARY KEY,
    principal_id   TEXT NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    provider_id    TEXT NOT NULL,
    external_sub   TEXT NOT NULL,
    idp_session    TEXT,
    refresh_sha256 TEXT NOT NULL UNIQUE,
    used_sha256    TEXT[] NOT NULL DEFAULT '{}',
    token_epoch    BIGINT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    ended_at       TIMESTAMPTZ
);
CREATE INDEX idx_auth_sessions_principal ON auth_sessions (principal_id);
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_pending, auth_sessions TO scr_auth;
GRANT SELECT ON principals, external_identities, identity_providers, groups, group_memberships,
    principal_roles, capabilities, capability_bundles, capability_grants TO scr_auth;

-- Key of each stored object, encrypted with the instance key (FR-32). Without its row,
-- an object is unreadable, wherever copies of it remain.
CREATE TABLE blob_keys (
    sha256     TEXT PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    wrapped    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON blob_keys TO scr_maintenance;

-- Agents' runs and exports are written through functions of the server, never freely.
GRANT SELECT, INSERT, UPDATE ON external_exports TO scr_maintenance;
GRANT SELECT ON principals, slices TO scr_maintenance;
GRANT DELETE ON external_bindings TO scr_runtime;
GRANT USAGE ON SEQUENCE iam_audit_log_id_seq TO scr_maintenance;

-- Shares and unshares are recorded beside other sensitive actions.
ALTER TABLE data_audit_log DROP CONSTRAINT data_audit_log_action_check;
ALTER TABLE data_audit_log ADD CONSTRAINT data_audit_log_action_check CHECK (action IN
    ('slice_mount', 'sensitive_read', 'doc_export', 'connector_export', 'hard_purge', 'trust_attestation', 'share', 'unshare', 'link_opened', 'transfer_import', 'legal_hold'));

-- Tool patterns for external MCP gateways, for example `github:get_*`.
ALTER TABLE principals ADD COLUMN tools TEXT[] NOT NULL DEFAULT '{}';
-- An identity from the configuration has `linked_by = 'identities'`. Others were linked
-- by an administrator and are left alone when the configuration is applied.
GRANT SELECT ON events TO scr_admin;
CREATE POLICY admin_events ON events FOR SELECT TO scr_admin USING (event_type = 'policy_refresh');

-- The read rule of step 5 with one more condition.
DO $outer$
DECLARE rule TEXT := $rule$(
    (SELECT CASE WHEN app.txt('is_dreaming') = 'true' THEN app.has_cap('dream:read_coextent') ELSE app.has_cap('doc:read') END)
    AND ((SELECT '*' = ANY (app.list('domains'))) OR {d}.domain = ANY ((SELECT app.list('domains'))::TEXT[]))
    AND ((SELECT '*' = ANY (app.list('projects'))) OR {d}.project IS NULL OR {d}.project = ANY ((SELECT app.list('projects'))::TEXT[]))
    AND app.policy_rank({d}.model_policy) >= (SELECT app.floor_rank())
    AND NOT ((SELECT app.txt('is_dreaming') = 'true') AND ({d}.no_dream OR {d}.visibility = 'private'))
    AND ({d}.visibility = 'shared'
        OR {d}.owner_id = (SELECT app.txt('principal_id'))
        OR ({d}.owner_agents_allowed AND {d}.owner_id = (SELECT app.txt('owner_agents_allowed_for')))
        OR ({d}.visibility = 'scoped' AND EXISTS (SELECT 1 FROM public.document_grants g WHERE g.uri = {d}.uri
            AND ((g.grantee_kind = 'principal' AND g.grantee_id = (SELECT app.txt('principal_id')))
                OR (g.grantee_kind = 'group' AND g.grantee_id = ANY ((SELECT app.list('groups'))::TEXT[]))))))
    -- Imported documents keep the limits of the system that they came from (FR-35).
    AND ({d}.upstream_acl_json IS NULL
        OR {d}.owner_id IN ((SELECT app.txt('principal_id')), (SELECT app.txt('root_id')))
        OR (jsonb_typeof({d}.upstream_acl_json->'principals') = 'array' AND {d}.upstream_acl_json->'principals' ? (SELECT app.txt('root_id')))
        OR (jsonb_typeof({d}.upstream_acl_json->'groups') = 'array' AND {d}.upstream_acl_json->'groups' ?| (SELECT app.list('groups'))::TEXT[]))
)$rule$;
BEGIN
    EXECUTE 'DROP POLICY docs_read ON documents; CREATE POLICY docs_read ON documents FOR SELECT TO scr_runtime USING ' || replace(rule, '{d}', 'documents');
    EXECUTE 'CREATE OR REPLACE FUNCTION app.can_read_uri(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $f$
        SELECT EXISTS (SELECT 1 FROM documents d WHERE d.uri = u AND ' || replace(rule, '{d}', 'd') || ') $f$';
    -- Row security would keep search from using its index, since word matching is not
    -- "leakproof". This returns only what the caller may read.
    EXECUTE 'CREATE OR REPLACE FUNCTION app.readable_matches(q TSQUERY) RETURNS SETOF TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $f$
        SELECT d.uri FROM documents d WHERE d.search_tsv @@ q AND d.deleted_at IS NULL AND ' || replace(rule, '{d}', 'd') || ' $f$';
END $outer$;

-- Whoever loses access to a document cannot be told about it by name. Clients of the
-- domain learn only that something changed, and look again (section 6.2).
CREATE FUNCTION app.tell_refresh(d TEXT) RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    INSERT INTO events (event_id, event_type, domain, visibility, owner_id, emitted_at)
    VALUES ('refresh-' || gen_random_uuid(), 'policy_refresh', d, 'shared', 'system', now()) $$;
CREATE FUNCTION visibility_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM app.tell_refresh(OLD.domain);
    RETURN NULL;
END $$;
CREATE TRIGGER tell_visibility AFTER UPDATE ON documents FOR EACH ROW
    WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility OR OLD.owner_id IS DISTINCT FROM NEW.owner_id) EXECUTE FUNCTION visibility_changed();
CREATE FUNCTION grant_removed() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    PERFORM app.tell_refresh(d.domain) FROM documents d WHERE d.uri = OLD.uri;
    RETURN NULL;
END $$;
CREATE TRIGGER tell_grants AFTER DELETE ON document_grants FOR EACH ROW EXECUTE FUNCTION grant_removed();
GRANT CREATE ON SCHEMA app, public TO scr_maintenance;
ALTER FUNCTION app.tell_refresh(TEXT) OWNER TO scr_maintenance;
ALTER FUNCTION grant_removed() OWNER TO scr_maintenance;
REVOKE CREATE ON SCHEMA app, public FROM scr_maintenance;
REVOKE EXECUTE ON FUNCTION app.tell_refresh(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.tell_refresh(TEXT) TO scr_runtime, scr_maintenance;
