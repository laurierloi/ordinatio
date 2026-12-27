-- Local bookkeeping for the synced-folder mode. Never migrated to PostgreSQL.
CREATE TABLE IF NOT EXISTS journal_records (
    key     TEXT PRIMARY KEY,           -- 'v:<version_id>', 'a:<event_id>' or 't:<event_id>'
    lineage TEXT NOT NULL,              -- ULID shared by every address of a document
    ts      INTEGER NOT NULL,
    json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_journal_lineage ON journal_records(lineage);
CREATE TABLE IF NOT EXISTS lineages (
    lineage  TEXT PRIMARY KEY,
    uri      TEXT NOT NULL,
    slot     TEXT NOT NULL              -- path uniqueness scope the document asks for
);
CREATE INDEX IF NOT EXISTS idx_lineages_slot ON lineages(slot);
CREATE TABLE IF NOT EXISTS forks (
    version_id  TEXT PRIMARY KEY,       -- a version that lost to a concurrent one
    lineage     TEXT NOT NULL,
    author_id   TEXT NOT NULL,
    blob_sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mirror (
    file    TEXT PRIMARY KEY,           -- '<domain>/<path>' as written on disk
    uri     TEXT NOT NULL,
    sha256  TEXT NOT NULL,              -- content last known to be on disk
    version TEXT NOT NULL,
    pending TEXT                        -- content being written when a crash happened
);
CREATE INDEX IF NOT EXISTS idx_mirror_uri ON mirror(uri);
