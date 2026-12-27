-- Runs once, on an index whose log does not know the newer actions yet.
DROP TRIGGER data_audit_no_update;
DROP TRIGGER data_audit_no_delete;
ALTER TABLE data_audit_log RENAME TO data_audit_log_old;
CREATE TABLE data_audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id   TEXT NOT NULL,
    act_as_id  TEXT,
    action     TEXT NOT NULL CHECK (action IN ('slice_mount', 'sensitive_read', 'doc_export', 'connector_export', 'hard_purge',
        'trust_attestation', 'share', 'unshare', 'link_opened', 'transfer_import', 'legal_hold')),
    target_uri TEXT,
    domain     TEXT,
    details    TEXT,
    created_at TEXT NOT NULL
);
INSERT INTO data_audit_log SELECT * FROM data_audit_log_old;
DROP TABLE data_audit_log_old;
CREATE TRIGGER data_audit_no_update BEFORE UPDATE ON data_audit_log
BEGIN SELECT RAISE(ABORT, 'data_audit_log is append-only'); END;
CREATE TRIGGER data_audit_no_delete BEFORE DELETE ON data_audit_log
BEGIN SELECT RAISE(ABORT, 'data_audit_log is append-only'); END;
