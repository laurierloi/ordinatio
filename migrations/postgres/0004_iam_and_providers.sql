CREATE TABLE identity_providers (
    provider_id TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('oidc', 'oauth2', 'workload_jwt')),
    issuer      TEXT NOT NULL,
    settings    JSONB NOT NULL DEFAULT '{}',
    managed_by  TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative'))
);
-- INV-06: a login is found by provider and immutable subject. An e-mail address can
-- change hands, so it can never be a subject.
CREATE TABLE external_identities (
    provider_id  TEXT NOT NULL REFERENCES identity_providers (provider_id) ON DELETE CASCADE,
    external_sub TEXT NOT NULL CHECK (external_sub <> '' AND position('@' IN external_sub) = 0),
    principal_id TEXT NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    linked_by    TEXT NOT NULL,
    linked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider_id, external_sub)
);

CREATE TABLE capabilities (cap_id TEXT PRIMARY KEY);
INSERT INTO capabilities (cap_id) VALUES
    ('doc:read'), ('doc:read_raw'), ('doc:write_session'), ('doc:write_working'), ('doc:propose_canonical'),
    ('doc:promote_canonical'), ('doc:delete_soft'), ('doc:delete_hard'), ('doc:restore'), ('doc:change_visibility'),
    ('doc:export'), ('graph:read'), ('graph:write_derived'), ('dream:read_coextent'), ('dream:write_proposal'),
    ('connector:read'), ('connector:export'), ('admin:slices'), ('admin:iam'), ('admin:providers'), ('admin:audit');

CREATE TABLE capability_bundles (
    bundle_id  TEXT NOT NULL,
    cap_id     TEXT NOT NULL REFERENCES capabilities (cap_id),
    managed_by TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    PRIMARY KEY (bundle_id, cap_id)
);
CREATE TABLE capability_grants (
    principal_id    TEXT NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    cap_id          TEXT NOT NULL REFERENCES capabilities (cap_id),
    resource_filter JSONB,
    managed_by      TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    source_key      TEXT,
    expires_at      TIMESTAMPTZ,
    PRIMARY KEY (principal_id, cap_id, managed_by),
    -- A grant made by hand must end by itself.
    CHECK (managed_by = 'declarative' OR expires_at IS NOT NULL)
);
CREATE TABLE principal_roles (
    principal_id TEXT NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    role_id      TEXT NOT NULL,
    domain       TEXT NOT NULL DEFAULT '*',
    managed_by   TEXT NOT NULL DEFAULT 'declarative' CHECK (managed_by IN ('declarative', 'imperative')),
    PRIMARY KEY (principal_id, role_id, domain)
);

-- INV-08 inside the database: no path can give an agent these rights.
CREATE FUNCTION check_agent_ceiling() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.cap_id LIKE 'admin:%' OR NEW.cap_id = 'doc:promote_canonical')
       AND EXISTS (SELECT 1 FROM principals p WHERE p.principal_id = NEW.principal_id AND p.kind = 'agent') THEN
        RAISE EXCEPTION 'the agent % cannot hold %', NEW.principal_id, NEW.cap_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER agent_ceiling BEFORE INSERT OR UPDATE ON capability_grants FOR EACH ROW EXECUTE FUNCTION check_agent_ceiling();

CREATE FUNCTION check_kind_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.kind = 'agent' AND OLD.kind <> 'agent' THEN
        DELETE FROM capability_grants WHERE principal_id = NEW.principal_id AND (cap_id LIKE 'admin:%' OR cap_id = 'doc:promote_canonical');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER kind_change AFTER UPDATE OF kind ON principals FOR EACH ROW EXECUTE FUNCTION check_kind_change();

CREATE TABLE iam_audit_log (
    id         BIGSERIAL PRIMARY KEY,
    actor_id   TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT,
    details    JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE data_audit_log (
    id         BIGSERIAL PRIMARY KEY,
    actor_id   TEXT NOT NULL,
    act_as_id  TEXT,
    action     TEXT NOT NULL CHECK (action IN ('slice_mount', 'sensitive_read', 'doc_export', 'connector_export', 'hard_purge', 'trust_attestation')),
    target_uri TEXT,
    domain     TEXT,
    details    JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON iam_audit_log FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON data_audit_log FOR EACH STATEMENT EXECUTE FUNCTION refuse_change();
