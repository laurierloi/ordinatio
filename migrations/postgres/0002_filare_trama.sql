CREATE TABLE rdf_quads (
    quad_id      TEXT PRIMARY KEY,
    domain       TEXT NOT NULL,
    subject      TEXT NOT NULL,
    predicate    TEXT NOT NULL,
    object_value TEXT NOT NULL,
    object_kind  TEXT NOT NULL CHECK (object_kind IN ('uri', 'literal')),
    datatype     TEXT NOT NULL DEFAULT '',
    source_uri   TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE
);
-- Objects may be long literals, which a B-tree cannot hold, so they are not in this index.
CREATE INDEX idx_quads_gspo ON rdf_quads (domain, subject, predicate);
CREATE INDEX idx_quads_uri_obj ON rdf_quads (domain, object_value) WHERE object_kind = 'uri';
CREATE INDEX idx_quads_source ON rdf_quads (source_uri);

CREATE TABLE doc_link_targets (
    target_norm TEXT NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('stem', 'alias', 'heading')),
    uri         TEXT NOT NULL REFERENCES documents (uri) ON DELETE CASCADE ON UPDATE CASCADE,
    PRIMARY KEY (target_norm, target_kind, uri)
);
CREATE INDEX idx_link_targets_uri ON doc_link_targets (uri);
