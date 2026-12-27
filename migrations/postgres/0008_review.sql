-- Changes after the Steward and Auditor review.

-- PostgreSQL refuses an index entry of more than 1 MB. A longer text is still stored,
-- and found by the words near its beginning.
CREATE FUNCTION app.words(x TEXT) RETURNS TSVECTOR LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
    RETURN to_tsvector('simple', x);
EXCEPTION WHEN program_limit_exceeded THEN
    RETURN to_tsvector('simple', left(x, 200000));
END $$;

-- A deleted document keeps its row, and with it the rules about who may know of it. The
-- old address of a moved document follows the new one.
CREATE FUNCTION app.event_hidden(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM documents d WHERE d.uri = x.at) AND NOT app.can_read_uri(x.at)
    FROM (SELECT coalesce((SELECT canonical_uri FROM uri_aliases WHERE alias_uri = u), u) AS at) x $$;

-- Whether the caller may change what hangs on a document. Reading it is not enough. The
-- conditions are those for changing the document itself.
CREATE FUNCTION app.can_change_uri(u TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT app.can_read_uri(u) AND EXISTS (SELECT 1 FROM documents d WHERE d.uri = u
        AND (app.may_write_tier(d.tier) OR app.has_cap('doc:delete_soft') OR app.has_cap('doc:restore'))
        AND ('*' = ANY (app.list('projects')) OR d.project = ANY (app.list('projects')))
        AND (d.visibility <> 'scoped' OR app.is_owner(d.owner_id, d.owner_agents_allowed)
             OR EXISTS (SELECT 1 FROM document_grants g WHERE g.uri = u AND g.can_write
                 AND ((g.grantee_kind = 'principal' AND g.grantee_id = app.txt('principal_id'))
                     OR (g.grantee_kind = 'group' AND g.grantee_id = ANY (app.list('groups'))))))) $$;

-- Signing in another device needs a click by the person whose rights it gets.
ALTER TABLE auth_pending DROP CONSTRAINT auth_pending_step_check;
ALTER TABLE auth_pending ADD CONSTRAINT auth_pending_step_check CHECK (step IN ('redirect', 'code', 'device', 'user_code', 'confirm'));

-- The best hits of a search. Ranking all hits outside this function meant finding every
-- one again by its address, which is slow in databases that sort by the rules of a
-- language. The read rule is taken from `readable_matches`, so it is still written once.
DO $outer$
DECLARE
    old TEXT := (SELECT prosrc FROM pg_proc WHERE oid = 'app.readable_matches(tsquery)'::regprocedure);
    new TEXT := replace(old, 'SELECT d.uri FROM', 'SELECT d.uri, ts_rank(d.search_tsv, q) FROM');
BEGIN
    IF new = old THEN
        RAISE EXCEPTION 'app.readable_matches has an unexpected form';
    END IF;
    EXECUTE 'CREATE FUNCTION app.best_matches(q TSQUERY, in_domain TEXT, in_project TEXT, of_type TEXT, in_tier TEXT, most BIGINT)
        RETURNS TABLE (hit TEXT, rank REAL) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $f$' || new || '
        AND (in_domain IS NULL OR d.domain = in_domain) AND (in_project IS NULL OR d.project = in_project)
        AND (of_type IS NULL OR d.doc_type = of_type) AND (in_tier IS NULL OR d.tier = in_tier)
        ORDER BY 2 DESC, d.uri COLLATE "C" LIMIT most $f$';
END $outer$;

GRANT CREATE ON SCHEMA app TO scr_maintenance;
ALTER FUNCTION app.best_matches(TSQUERY, TEXT, TEXT, TEXT, TEXT, BIGINT) OWNER TO scr_maintenance;
REVOKE EXECUTE ON FUNCTION app.best_matches(TSQUERY, TEXT, TEXT, TEXT, TEXT, BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.best_matches(TSQUERY, TEXT, TEXT, TEXT, TEXT, BIGINT) TO scr_runtime, scr_maintenance;
ALTER FUNCTION app.event_hidden(TEXT) OWNER TO scr_maintenance;
ALTER FUNCTION app.can_change_uri(TEXT) OWNER TO scr_maintenance;
REVOKE CREATE ON SCHEMA app FROM scr_maintenance;
REVOKE EXECUTE ON FUNCTION app.words(TEXT), app.event_hidden(TEXT), app.can_change_uri(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.words(TEXT), app.event_hidden(TEXT), app.can_change_uri(TEXT) TO scr_runtime, scr_maintenance;

DROP POLICY events_read ON events;
CREATE POLICY events_read ON events FOR SELECT TO scr_runtime USING (
    domain = '*'
    OR (('*' = ANY (app.list('domains')) OR domain = ANY (app.list('domains')))
        AND (project IS NULL OR '*' = ANY (app.list('projects')) OR project = ANY (app.list('projects')))
        AND (visibility = 'shared' OR owner_id = app.txt('principal_id') OR EXISTS (SELECT 1 FROM documents d WHERE d.uri = events.uri))
        AND (uri IS NULL OR NOT app.event_hidden(uri))));

DROP POLICY quads_all ON rdf_quads;
CREATE POLICY quads_read ON rdf_quads FOR SELECT TO scr_runtime USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = rdf_quads.source_uri));
CREATE POLICY quads_add ON rdf_quads FOR INSERT TO scr_runtime WITH CHECK (app.can_change_uri(source_uri));
CREATE POLICY quads_remove ON rdf_quads FOR DELETE TO scr_runtime USING (app.can_change_uri(source_uri));
DROP POLICY links_all ON doc_link_targets;
CREATE POLICY links_read ON doc_link_targets FOR SELECT TO scr_runtime USING (EXISTS (SELECT 1 FROM documents d WHERE d.uri = doc_link_targets.uri));
CREATE POLICY links_add ON doc_link_targets FOR INSERT TO scr_runtime WITH CHECK (app.can_change_uri(uri));
CREATE POLICY links_remove ON doc_link_targets FOR DELETE TO scr_runtime USING (app.can_change_uri(uri));
