-- Two database roles (INV-05) and row security for every table that holds documents.
--
-- Each request sets its caller with SET LOCAL inside its own transaction. The settings
-- end with the transaction, so a pooled connection carries nothing over to the next
-- caller, and without settings nothing is visible. The rules are those of
-- ordinatio-policy::access; the shared contract suite runs against both.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scr_runtime') THEN CREATE ROLE scr_runtime NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scr_admin') THEN CREATE ROLE scr_admin NOLOGIN; END IF;
    -- Runs the reaper, garbage collection and imports, and owns the helper functions
    -- that must look past row security. No request ever uses this role.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'scr_maintenance') THEN CREATE ROLE scr_maintenance NOLOGIN; END IF;
END $$;
ALTER ROLE scr_runtime NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
ALTER ROLE scr_admin NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
ALTER ROLE scr_maintenance NOSUPERUSER BYPASSRLS NOCREATEROLE NOCREATEDB;

CREATE SCHEMA app;
GRANT USAGE ON SCHEMA app, public TO scr_runtime, scr_admin, scr_maintenance;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE FUNCTION app.txt(name TEXT) RETURNS TEXT LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT coalesce(current_setting('app.' || name, TRUE), '') $$;
-- Lists travel as PostgreSQL array literals. An unset list is empty.
CREATE FUNCTION app.list(name TEXT) RETURNS TEXT[] LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT coalesce(nullif(current_setting('app.' || name, TRUE), ''), '{}')::TEXT[] $$;
CREATE FUNCTION app.has_cap(cap TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT cap = ANY (app.list('capabilities'))
       AND NOT (app.txt('kind') = 'agent' AND (cap LIKE 'admin:%' OR cap = 'doc:promote_canonical')) $$;
CREATE FUNCTION app.policy_rank(p TEXT) RETURNS INT LANGUAGE sql IMMUTABLE PARALLEL SAFE
    AS $$ SELECT CASE p WHEN 'none' THEN 0 WHEN 'local_only' THEN 1 WHEN 'approved_cloud' THEN 2 END $$;
-- An agent is always a model, so it needs at least local_only. An unset floor admits nothing.
CREATE FUNCTION app.floor_rank() RETURNS INT LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT coalesce(greatest(app.policy_rank(app.txt('model_policy_floor')), CASE WHEN app.txt('kind') = 'agent' THEN 1 ELSE 0 END), 99) $$;

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
ALTER TABLE document_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE document_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE rdf_quads ENABLE ROW LEVEL SECURITY;
ALTER TABLE rdf_quads FORCE ROW LEVEL SECURITY;
ALTER TABLE doc_link_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE doc_link_targets FORCE ROW LEVEL SECURITY;
ALTER TABLE uri_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE uri_aliases FORCE ROW LEVEL SECURITY;
ALTER TABLE document_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_tombstones FORCE ROW LEVEL SECURITY;
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE events FORCE ROW LEVEL SECURITY;
ALTER TABLE external_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_bindings FORCE ROW LEVEL SECURITY;

-- Grants that name the caller. This refers to no other table, which keeps the policy
-- on documents free of recursion.
CREATE POLICY grants_read ON document_grants FOR SELECT TO scr_runtime USING (
    (grantee_kind = 'principal' AND grantee_id = (SELECT app.txt('principal_id')))
    OR (grantee_kind = 'group' AND grantee_id = ANY ((SELECT app.list('groups'))::TEXT[]))
);

CREATE FUNCTION app.is_owner(owner TEXT, agents BOOLEAN) RETURNS BOOLEAN LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT owner = app.txt('principal_id') OR (agents AND owner = app.txt('owner_agents_allowed_for')) $$;

-- The read rule, written once and used in three places: the policy itself, a check for
-- one address, and full-text search. The last two run as scr_maintenance, because they
-- must look past row security, so they apply the same rule themselves. `(SELECT ...)`
-- makes PostgreSQL evaluate a setting once per query instead of once per row.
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
)$rule$;
BEGIN
    EXECUTE 'CREATE POLICY docs_read ON documents FOR SELECT TO scr_runtime USING ' || replace(rule, '{d}', 'documents');
    EXECUTE 'CREATE FUNCTION app.can_read_uri(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $f$
        SELECT EXISTS (SELECT 1 FROM documents d WHERE d.uri = u AND ' || replace(rule, '{d}', 'd') || ') $f$';
    -- Row security would keep search from using its index, since word matching is not
    -- "leakproof". This returns only what the caller may read.
    EXECUTE 'CREATE FUNCTION app.readable_matches(q TSQUERY) RETURNS SETOF TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $f$
        SELECT d.uri FROM documents d WHERE d.search_tsv @@ q AND d.deleted_at IS NULL AND ' || replace(rule, '{d}', 'd') || ' $f$';
END $outer$;

CREATE FUNCTION app.may_write_tier(tier TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT CASE tier
        WHEN 'session' THEN app.has_cap('doc:write_session')
        WHEN 'working' THEN app.has_cap('doc:write_working') OR app.has_cap('doc:propose_canonical') OR app.has_cap('dream:write_proposal')
            OR app.has_cap('doc:promote_canonical')
        WHEN 'canonical' THEN app.has_cap('doc:promote_canonical')
        ELSE FALSE END $$;
-- The server checks each action in detail. This is the outer wall: which rows a
-- request can change at all, whatever a faulty query says.
CREATE POLICY docs_insert ON documents FOR INSERT TO scr_runtime WITH CHECK (
    app.may_write_tier(tier)
    AND ('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains')))
    AND ('*' = ANY (app.list('projects')) OR project = ANY (app.list('projects')))
    -- A new document belongs to the caller or to the person the caller works for.
    AND owner_id IN (app.txt('principal_id'), app.txt('root_id'))
);
CREATE POLICY docs_update ON documents FOR UPDATE TO scr_runtime
    USING (
        (app.may_write_tier(tier) OR app.has_cap('doc:delete_soft') OR app.has_cap('doc:restore'))
        AND ('*' = ANY (app.list('projects')) OR project = ANY (app.list('projects')))
        AND (visibility <> 'private' OR app.is_owner(owner_id, owner_agents_allowed))
        AND (visibility <> 'scoped' OR app.is_owner(owner_id, owner_agents_allowed)
             OR EXISTS (SELECT 1 FROM document_grants g WHERE g.uri = documents.uri AND g.can_write))
    )
    WITH CHECK (
        (app.may_write_tier(tier) OR app.has_cap('doc:delete_soft'))
        AND ('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains')))
    );

-- Columns that decide access change only with the matching right (INV-07).
CREATE FUNCTION guard_document_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user <> 'scr_runtime' THEN RETURN NEW; END IF;
    IF (NEW.owner_id, NEW.visibility) IS DISTINCT FROM (OLD.owner_id, OLD.visibility) AND NOT app.has_cap('doc:change_visibility') THEN
        RAISE EXCEPTION 'changing owner or visibility needs doc:change_visibility' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.model_policy, NEW.no_dream, NEW.owner_agents_allowed) IS DISTINCT FROM (OLD.model_policy, OLD.no_dream, OLD.owner_agents_allowed)
       AND NOT (app.has_cap('doc:change_visibility') OR (app.txt('kind') = 'human' AND OLD.owner_id = app.txt('principal_id'))) THEN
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
CREATE TRIGGER guard_update BEFORE UPDATE ON documents FOR EACH ROW EXECUTE FUNCTION guard_document_update();

-- Everything that hangs on a document follows the document's own policy.
CREATE POLICY versions_read ON document_versions FOR SELECT TO scr_runtime USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = document_versions.uri));
CREATE POLICY versions_add ON document_versions FOR INSERT TO scr_runtime WITH CHECK (
    author_id = app.txt('principal_id') AND EXISTS (SELECT 1 FROM documents d WHERE d.uri = document_versions.uri));
CREATE POLICY quads_all ON rdf_quads FOR ALL TO scr_runtime
    USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = rdf_quads.source_uri))
    WITH CHECK (EXISTS (SELECT 1 FROM documents d WHERE d.uri = rdf_quads.source_uri));
CREATE POLICY links_all ON doc_link_targets FOR ALL TO scr_runtime
    USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = doc_link_targets.uri))
    WITH CHECK (EXISTS (SELECT 1 FROM documents d WHERE d.uri = doc_link_targets.uri));
CREATE POLICY bindings_all ON external_bindings FOR ALL TO scr_runtime
    USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = external_bindings.uri))
    WITH CHECK (EXISTS (SELECT 1 FROM documents d WHERE d.uri = external_bindings.uri) AND app.has_cap('connector:export'));
CREATE POLICY tombstones_read ON document_tombstones FOR SELECT TO scr_runtime USING (
    app.has_cap('doc:read') AND ('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains'))));
CREATE POLICY aliases_read ON uri_aliases FOR SELECT TO scr_runtime USING (
    EXISTS (SELECT 1 FROM documents d WHERE d.uri = canonical_uri) OR EXISTS (SELECT 1 FROM document_tombstones t WHERE t.uri = canonical_uri));

-- The functions below run as scr_maintenance and therefore decide access themselves.
-- "Hidden" must differ from "gone" when events are filtered. Addresses contain 80
-- random bits, so asking about one reveals nothing to someone who does not know it.
CREATE FUNCTION app.is_live(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
    AS $$ SELECT EXISTS (SELECT 1 FROM documents d WHERE d.uri = u AND d.deleted_at IS NULL) $$;
CREATE FUNCTION app.address_used(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM documents WHERE uri = u) OR EXISTS (SELECT 1 FROM uri_aliases WHERE alias_uri = u)
        OR EXISTS (SELECT 1 FROM document_tombstones WHERE uri = u) $$;
CREATE FUNCTION app.grants_of(u TEXT) RETURNS SETOF document_grants LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
    AS $$ SELECT * FROM document_grants WHERE uri = u AND app.can_read_uri(u) $$;
-- Replaces all grants of a document.
CREATE FUNCTION app.set_grants(u TEXT, kinds TEXT[], ids TEXT[], writes BOOLEAN[]) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT app.can_read_uri(u) OR NOT EXISTS (SELECT 1 FROM documents d WHERE d.uri = u
           AND (app.has_cap('doc:change_visibility') OR (app.txt('kind') = 'human' AND d.owner_id = app.txt('principal_id')))) THEN
        RAISE EXCEPTION 'changing grants needs doc:change_visibility' USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM document_grants WHERE uri = u;
    INSERT INTO document_grants SELECT u, k, i, w FROM unnest(kinds, ids, writes) x (k, i, w);
END $$;
-- Records an address change made in this transaction (T1-02): the document must already
-- have its new address, keep its identifier, and be one that the caller may read.
CREATE FUNCTION app.add_alias(old TEXT, new TEXT, why TEXT, at TIMESTAMPTZ) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT app.can_read_uri(new) OR app.is_live(old) OR split_part(old, '/', 5) <> split_part(new, '/', 5)
       OR NOT (app.has_cap('doc:write_working') OR app.has_cap('doc:promote_canonical')) THEN
        RAISE EXCEPTION 'no such address change' USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM uri_aliases WHERE alias_uri = new;
    UPDATE uri_aliases SET canonical_uri = new WHERE canonical_uri = old;
    INSERT INTO uri_aliases VALUES (old, new, why, at, app.txt('principal_id')) ON CONFLICT (alias_uri) DO UPDATE
        SET canonical_uri = excluded.canonical_uri, reason = excluded.reason, created_at = excluded.created_at, created_by = excluded.created_by;
END $$;
DO $$ DECLARE f TEXT; BEGIN
    FOREACH f IN ARRAY ARRAY['can_read_uri(TEXT)', 'readable_matches(TSQUERY)', 'is_live(TEXT)', 'address_used(TEXT)', 'grants_of(TEXT)', 'set_grants(TEXT, TEXT[], TEXT[], BOOLEAN[])',
                             'add_alias(TEXT, TEXT, TEXT, TIMESTAMPTZ)'] LOOP
        EXECUTE 'GRANT CREATE ON SCHEMA app TO scr_maintenance';
        EXECUTE 'ALTER FUNCTION app.' || f || ' OWNER TO scr_maintenance';
        EXECUTE 'REVOKE CREATE ON SCHEMA app FROM scr_maintenance';
    END LOOP;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA app TO scr_runtime, scr_maintenance;

-- Only the caller's own shared, owned or readable activity.
CREATE POLICY events_read ON events FOR SELECT TO scr_runtime USING (
    domain = '*'
    OR (('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains')))
        AND (project IS NULL OR '*' = ANY (app.list('projects')) OR project = ANY (app.list('projects')))
        AND (visibility = 'shared' OR owner_id = app.txt('principal_id') OR EXISTS (SELECT 1 FROM documents d WHERE d.uri = events.uri))
        AND (uri IS NULL OR NOT app.is_live(uri) OR app.can_read_uri(uri))));

CREATE POLICY events_add ON events FOR INSERT TO scr_runtime WITH CHECK (
    domain <> '*' AND ('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains'))) AND event_type <> 'expire'
    AND EXISTS (SELECT 1 FROM documents d WHERE d.uri = events.uri));

GRANT SELECT, INSERT, UPDATE ON documents TO scr_runtime;
GRANT SELECT, INSERT ON document_versions, events TO scr_runtime;
GRANT SELECT ON document_grants TO scr_runtime;
GRANT SELECT, INSERT, DELETE ON rdf_quads, doc_link_targets TO scr_runtime;
GRANT SELECT, INSERT, UPDATE ON external_bindings TO scr_runtime;
GRANT SELECT ON uri_aliases, document_tombstones, slices, validation_rules TO scr_runtime;
GRANT SELECT, INSERT ON external_exports, proposal_feedback TO scr_runtime;
GRANT INSERT ON data_audit_log TO scr_runtime;
GRANT USAGE ON SEQUENCE events_seq_seq, data_audit_log_id_seq TO scr_runtime;

REVOKE ALL ON principals, external_identities, identity_providers, groups, group_memberships,
    principal_roles, capabilities, capability_bundles, capability_grants, iam_audit_log FROM scr_runtime;
GRANT SELECT ON principals, external_identities, identity_providers, groups, group_memberships,
    principal_roles, capabilities, capability_bundles, capability_grants TO scr_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON principals, external_identities, identity_providers, groups,
    group_memberships, principal_roles, capabilities, capability_bundles, capability_grants TO scr_admin;
GRANT INSERT, SELECT ON iam_audit_log TO scr_admin;
GRANT SELECT ON data_audit_log TO scr_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON slices, validation_rules, cron_leases, runs TO scr_admin;
GRANT USAGE ON SEQUENCE iam_audit_log_id_seq, events_seq_seq TO scr_admin;
GRANT INSERT ON events TO scr_admin;
CREATE POLICY admin_refresh ON events FOR INSERT TO scr_admin WITH CHECK (event_type = 'policy_refresh');
GRANT SELECT, INSERT, UPDATE, DELETE ON documents, document_grants, document_versions, rdf_quads, doc_link_targets, uri_aliases,
    document_tombstones, events, external_bindings, external_exports, proposal_feedback, cron_leases, runs TO scr_maintenance;
GRANT SELECT, INSERT ON data_audit_log TO scr_maintenance;
GRANT USAGE ON SEQUENCE events_seq_seq, data_audit_log_id_seq TO scr_maintenance;
