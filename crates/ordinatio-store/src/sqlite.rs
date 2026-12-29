//! SQLite metadata store: the disposable local index of the synced-folder mode.

use crate::fold::{Folded, fold, fold_aliases};
use crate::journal::Decided;
use crate::journal::{JournalRecord, UpsertRecord, displaced};
use crate::traits::*;
use ordinatio_core::json::JsonCodec;
use ordinatio_core::*;
use ordinatio_parser::glob_match;
use ordinatio_policy::{Action, authorize};
use ordinatio_sqlite::{Connection, Row, SqliteError, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

const MIGRATIONS: &[&str] = &[
    include_str!("../../../migrations/sqlite/0001_init.sql"),
    include_str!("../../../migrations/sqlite/0002_m3_m4_extensions.sql"),
    include_str!("../../../migrations/sqlite/0003_local_journal.sql"),
    include_str!("../../../migrations/sqlite/0004_shares.sql"),
];

const DOC_COLS: &str = "uri, domain, project, path, display_path, doc_type, mime_type, size_bytes, template_version, \
    tier, visibility, owner_id, owner_agents_allowed, model_policy, no_dream, source_trust, status, superseded_by, \
    review_by, last_verified_at, pinned, legal_hold, upstream_acl_json, current_version_id, blob_sha256, \
    has_conditionals, origin_pack, origin_sha256, expires_at, deleted_at, updated_at";

impl From<SqliteError> for StoreError {
    fn from(e: SqliteError) -> Self {
        if e.is_unique_violation() { StoreError::PathTaken } else { StoreError::Db(e.to_string()) }
    }
}

/// Re-creates derived data from stored bytes during replay.
pub struct Derive<'a> {
    pub blob: &'a dyn Fn(&str) -> Option<Vec<u8>>,
    pub derive: &'a dyn Fn(&UpsertRecord, &[u8]) -> Derived,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorEntry {
    pub uri: String,
    pub sha256: String,
    pub version: String,
    pub pending: Option<String>,
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

type Res<T> = StoreResult<T>;

struct Cur<'a>(std::slice::Iter<'a, Value>);

impl Cur<'_> {
    fn raw(&mut self) -> Res<&Value> {
        self.0.next().ok_or_else(|| StoreError::Corrupt("missing column".into()))
    }
    fn opt(&mut self) -> Res<Option<String>> {
        Ok(self.raw()?.text().map(str::to_owned))
    }
    fn text(&mut self) -> Res<String> {
        self.opt()?.ok_or_else(|| StoreError::Corrupt("unexpected empty column".into()))
    }
    fn int(&mut self) -> Res<Option<i64>> {
        Ok(self.raw()?.int())
    }
    fn flag(&mut self) -> Res<bool> {
        Ok(self.int()? == Some(1))
    }
    fn parse<T>(&mut self, f: impl Fn(&str) -> Option<T>) -> Res<T> {
        let s = self.text()?;
        f(&s).ok_or_else(|| StoreError::Corrupt(format!("invalid stored value `{s}`")))
    }
    fn parse_opt<T>(&mut self, f: impl Fn(&str) -> Option<T>) -> Res<Option<T>> {
        match self.opt()? {
            Some(s) => f(&s).map(Some).ok_or_else(|| StoreError::Corrupt(format!("invalid stored value `{s}`"))),
            None => Ok(None),
        }
    }
}

fn doc_from(row: &[Value]) -> Res<Document> {
    let mut c = Cur(row.iter());
    Ok(Document {
        uri: c.parse(Uri::parse)?,
        domain: c.text()?,
        project: c.opt()?,
        path: c.text()?,
        display_path: c.opt()?,
        doc_type: c.text()?,
        mime_type: c.opt()?,
        size_bytes: c.int()?,
        template_version: c.int()?.and_then(|v| v.try_into().ok()),
        tier: c.parse(Tier::parse)?,
        visibility: c.parse(Visibility::parse)?,
        owner_id: c.text()?,
        owner_agents_allowed: c.flag()?,
        model_policy: c.parse(ModelPolicy::parse)?,
        no_dream: c.flag()?,
        source_trust: c.parse(SourceTrust::parse)?,
        status: c.parse(DocStatus::parse)?,
        superseded_by: c.parse_opt(Uri::parse)?,
        review_by: c.opt()?,
        last_verified_at: c.opt()?,
        pinned: c.flag()?,
        legal_hold: c.flag()?,
        upstream_acl_json: c.opt()?,
        current_version_id: c.text()?,
        blob_sha256: c.text()?,
        has_conditionals: c.flag()?,
        origin_pack: c.opt()?,
        origin_sha256: c.opt()?,
        expires_at: c.parse_opt(Timestamp::parse)?,
        deleted_at: c.parse_opt(Timestamp::parse)?,
        updated_at: c.parse(Timestamp::parse)?,
    })
}

const STONE_COLS: &str = "uri, domain, doc_type, title, author_id, act_as_id, last_version_id, last_blob_sha256, summary_hint, reason, created_at, expired_at";

fn stone_from(r: &[Value]) -> Res<DocumentTombstone> {
    let mut k = Cur(r.iter());
    Ok(DocumentTombstone {
        uri: k.parse(Uri::parse)?,
        domain: k.text()?,
        doc_type: k.text()?,
        title: k.opt()?,
        author_id: k.opt()?,
        act_as_id: k.opt()?,
        last_version_id: k.opt()?,
        last_blob_sha256: k.opt()?,
        summary_hint: k.opt()?,
        reason: k.parse(TombstoneReason::parse)?,
        created_at: k.parse(Timestamp::parse)?,
        expired_at: k.parse(Timestamp::parse)?,
    })
}

fn s(t: impl ToString) -> Value {
    Value::Text(t.to_string())
}

fn put_document(c: &mut Connection, d: &Document) -> Res<()> {
    let cols: Vec<&str> = DOC_COLS.split(", ").map(str::trim).collect();
    let marks = vec!["?"; cols.len()].join(", ");
    let sets: Vec<String> = cols[1..].iter().map(|x| format!("{x} = excluded.{x}")).collect();
    let sql = format!("INSERT INTO documents ({}) VALUES ({marks}) ON CONFLICT(uri) DO UPDATE SET {}", cols.join(", "), sets.join(", "));
    let v: Vec<Value> = vec![
        s(&d.uri),
        s(&d.domain),
        d.project.clone().into(),
        s(&d.path),
        d.display_path.clone().into(),
        s(&d.doc_type),
        d.mime_type.clone().into(),
        d.size_bytes.into(),
        d.template_version.map(i64::from).into(),
        s(d.tier),
        s(d.visibility),
        s(&d.owner_id),
        d.owner_agents_allowed.into(),
        s(d.model_policy),
        d.no_dream.into(),
        s(d.source_trust),
        s(d.status),
        d.superseded_by.as_ref().map(ToString::to_string).into(),
        d.review_by.clone().into(),
        d.last_verified_at.clone().into(),
        d.pinned.into(),
        d.legal_hold.into(),
        d.upstream_acl_json.clone().into(),
        s(&d.current_version_id),
        s(&d.blob_sha256),
        d.has_conditionals.into(),
        d.origin_pack.clone().into(),
        d.origin_sha256.clone().into(),
        d.expires_at.map(|t| t.to_string()).into(),
        d.deleted_at.map(|t| t.to_string()).into(),
        s(d.updated_at),
    ];
    c.execute(&sql, &v)?;
    Ok(())
}

fn put_version(c: &mut Connection, uri: &Uri, v: &DocumentVersion) -> Res<()> {
    let chain = (!v.act_chain.is_empty()).then(|| v.act_chain.to_json().to_string());
    c.execute(
        "INSERT INTO document_versions (version_id, uri, parent_version_id, blob_sha256, author_id, act_as_id, \
         act_chain_json, delegation_depth, created_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(version_id) DO UPDATE SET uri = excluded.uri",
        &[
            s(&v.version_id),
            s(uri),
            v.parent_version_id.clone().into(),
            s(&v.blob_sha256),
            s(&v.author_id),
            v.act_as_id.clone().into(),
            chain.into(),
            i64::from(v.delegation_depth).into(),
            s(v.created_at),
        ],
    )?;
    Ok(())
}

fn clear_derived(c: &mut Connection, uri: &str) -> Res<()> {
    for sql in ["DELETE FROM rdf_quads WHERE source_uri = ?", "DELETE FROM doc_link_targets WHERE uri = ?", "DELETE FROM documents_fts WHERE uri = ?"] {
        c.execute(sql, &[uri.into()])?;
    }
    Ok(())
}

fn put_derived(c: &mut Connection, d: &Document, x: &Derived) -> Res<()> {
    clear_derived(c, &d.uri.to_string())?;
    for q in &x.quads {
        c.execute(
            "INSERT OR IGNORE INTO rdf_quads VALUES (?,?,?,?,?,?,?,?)",
            &[s(q.quad_id()), s(&q.domain), s(&q.subject), s(&q.predicate), s(&q.object_value), s(q.object_kind), s(&q.datatype), s(&d.uri)],
        )?;
    }
    for t in &x.link_targets {
        c.execute("INSERT OR IGNORE INTO doc_link_targets VALUES (?,?,?)", &[s(&t.target_norm), s(t.target_kind), s(&d.uri)])?;
    }
    if let Some(text) = &x.fts_unconditional_text {
        c.execute(
            "INSERT INTO documents_fts (uri, domain, title, body_text, tags) VALUES (?,?,?,?,?)",
            &[s(&d.uri), s(&d.domain), s(&x.title), s(text), s(&x.tags)],
        )?;
    }
    Ok(())
}

fn put_grants(c: &mut Connection, uri: &Uri, grants: &[DocumentGrant]) -> Res<()> {
    c.execute("DELETE FROM document_grants WHERE uri = ?", &[s(uri)])?;
    for g in grants {
        c.execute("INSERT INTO document_grants VALUES (?,?,?,?)", &[s(uri), s(g.grantee_kind), s(&g.grantee_id), g.can_write.into()])?;
    }
    Ok(())
}

fn put_shares(c: &mut Connection, uri: &Uri, shares: &[Share]) -> Res<()> {
    c.execute("DELETE FROM document_shares WHERE uri = ?", &[s(uri)])?;
    for x in shares {
        c.execute(
            "INSERT OR REPLACE INTO document_shares VALUES (?,?,?,?,?,?,?)",
            &[s(uri), s(x.with), s(&x.id), x.can_write.into(), s(&x.via), s(&x.shared_by), s(x.shared_at)],
        )?;
    }
    Ok(())
}

fn put_event(c: &mut Connection, e: &DomainEvent) -> Res<i64> {
    if !e.is_well_formed() {
        return Err(StoreError::Db("incomplete event".into()));
    }
    c.execute(
        "INSERT OR IGNORE INTO events (event_id, event_type, domain, project, visibility, owner_id, uri, version_id, path, emitted_at) \
         VALUES (?,?,?,?,?,?,?,?,?,?)",
        &[
            s(&e.event_id),
            s(e.event_type),
            s(&e.domain),
            e.project.clone().into(),
            s(e.visibility),
            s(&e.owner_id),
            e.uri.as_ref().map(ToString::to_string).into(),
            e.version_id.clone().into(),
            e.path.clone().into(),
            s(e.emitted_at),
        ],
    )?;
    Ok(c.last_insert_rowid())
}

fn put_tombstone(c: &mut Connection, t: &DocumentTombstone) -> Res<()> {
    c.execute(
        "INSERT OR REPLACE INTO document_tombstones (uri, domain, doc_type, title, author_id, act_as_id, last_version_id, \
         last_blob_sha256, summary_hint, reason, created_at, expired_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        &[
            s(&t.uri),
            s(&t.domain),
            s(&t.doc_type),
            t.title.clone().into(),
            t.author_id.clone().into(),
            t.act_as_id.clone().into(),
            t.last_version_id.clone().into(),
            t.last_blob_sha256.clone().into(),
            t.summary_hint.clone().into(),
            s(t.reason),
            s(t.created_at),
            s(t.expired_at),
        ],
    )?;
    Ok(())
}

fn remove_document(c: &mut Connection, uri: &str) -> Res<()> {
    clear_derived(c, uri)?;
    c.execute("DELETE FROM documents WHERE uri = ?", &[uri.into()])?;
    Ok(())
}

/// Gives a document a new address, together with everything that hangs on it.
fn rename_document(c: &mut Connection, old: &str, new: &str) -> Res<()> {
    c.exec("PRAGMA defer_foreign_keys = ON")?;
    c.execute("UPDATE documents SET uri = ? WHERE uri = ?", &[new.into(), old.into()])?;
    for (table, col) in [
        ("document_versions", "uri"),
        ("document_grants", "uri"),
        ("document_shares", "uri"),
        ("rdf_quads", "source_uri"),
        ("doc_link_targets", "uri"),
        ("external_bindings", "uri"),
        ("documents_fts", "uri"),
    ] {
        c.execute(&format!("UPDATE {table} SET {col} = ? WHERE {col} = ?"), &[new.into(), old.into()])?;
    }
    Ok(())
}

fn put_alias(c: &mut Connection, a: &UriAlias) -> Res<()> {
    let (old, new) = (s(&a.alias_uri), s(&a.canonical_uri));
    if old == new {
        return Err(StoreError::AliasCycle);
    }
    c.execute("DELETE FROM uri_aliases WHERE alias_uri = ?", std::slice::from_ref(&new))?;
    c.execute("UPDATE uri_aliases SET canonical_uri = ? WHERE canonical_uri = ?", &[new.clone(), old.clone()])?;
    c.execute("INSERT OR REPLACE INTO uri_aliases VALUES (?,?,?,?,?)", &[old, new, s(a.reason), s(a.created_at), s(&a.created_by)])?;
    Ok(())
}

fn one(c: &mut Connection, sql: &str, p: &[Value]) -> Res<Option<Row>> {
    Ok(c.query(sql, p)?.into_iter().next())
}

fn load(c: &mut Connection, uri: &str) -> Res<Option<Document>> {
    one(c, &format!("SELECT {DOC_COLS} FROM documents WHERE uri = ?"), &[uri.into()])?.map(|r| doc_from(&r)).transpose()
}

fn load_grants(c: &mut Connection, uri: &str) -> Res<Vec<DocumentGrant>> {
    c.query("SELECT grantee_kind, grantee_id, can_write FROM document_grants WHERE uri = ? ORDER BY 1, 2", &[uri.into()])?
        .iter()
        .map(|r| {
            let mut c = Cur(r.iter());
            Ok(DocumentGrant { grantee_kind: c.parse(GranteeKind::parse)?, grantee_id: c.text()?, can_write: c.flag()? })
        })
        .collect()
}

fn readable(c: &mut Connection, ctx: &CallerContext, d: &Document, now: Timestamp) -> Res<bool> {
    if d.deleted_at.is_some() {
        return Ok(false);
    }
    let g = if d.visibility == Visibility::Scoped { load_grants(c, &d.uri.to_string())? } else { Vec::new() };
    Ok(authorize(ctx, d, &g, Action::Read, now).is_ok())
}

fn check_current(c: &mut Connection, uri: &Uri, expected: &str) -> Res<Document> {
    match load(c, &uri.to_string())? {
        Some(d) if d.current_version_id == expected => Ok(d),
        Some(d) => Err(StoreError::Conflict { current: Some(d.current_version_id) }),
        None => Err(StoreError::Conflict { current: None }),
    }
}

fn commit(c: &mut Connection, a: &AtomicCommit<'_>) -> Res<i64> {
    let uri = &a.doc.uri;
    match (a.expected_version_id, a.alias) {
        (Some(v), Some(al)) => {
            if al.canonical_uri != *uri {
                return Err(StoreError::AliasCycle);
            }
            check_current(c, &al.alias_uri, v)?;
            if load(c, &uri.to_string())?.is_some() {
                return Err(StoreError::PathTaken);
            }
            rename_document(c, &al.alias_uri.to_string(), &uri.to_string())?;
            put_alias(c, al)?;
        }
        (Some(v), None) => {
            check_current(c, uri, v)?;
        }
        (None, _) => {
            if let Some(d) = load(c, &uri.to_string())? {
                return Err(StoreError::Conflict { current: Some(d.current_version_id) });
            }
            let used = one(c, "SELECT 1 FROM uri_aliases WHERE alias_uri = ?1 UNION SELECT 1 FROM document_tombstones WHERE uri = ?1", &[s(uri)])?;
            if used.is_some() {
                return Err(StoreError::PathTaken);
            }
        }
    }
    put_document(c, a.doc)?;
    put_version(c, uri, a.version)?;
    if let Some(g) = a.grants {
        put_grants(c, uri, g)?;
    }
    if let Some(x) = a.shares {
        put_shares(c, uri, x)?;
    }
    if a.doc.deleted_at.is_some() {
        clear_derived(c, &uri.to_string())?;
    } else {
        put_derived(c, a.doc, a.derived)?;
    }
    put_event(c, a.event)
}

fn event_from(r: &[Value]) -> Res<(i64, DomainEvent)> {
    let mut c = Cur(r.iter());
    let seq = c.int()?.unwrap_or(0);
    Ok((
        seq,
        DomainEvent {
            event_id: c.text()?,
            event_type: c.parse(EventType::parse)?,
            domain: c.text()?,
            project: c.opt()?,
            visibility: c.parse(Visibility::parse)?,
            owner_id: c.text()?,
            uri: c.parse_opt(Uri::parse)?,
            version_id: c.opt()?,
            path: c.opt()?,
            emitted_at: c.parse(Timestamp::parse)?,
        },
    ))
}

/// A safe FTS5 query: every word must occur, or any of them.
fn fts_query(q: &SearchQuery) -> Option<String> {
    let words: Vec<String> = q.words().into_iter().map(|w| format!("\"{w}\"")).collect();
    (!words.is_empty()).then(|| format!("{}*", words.join(if q.any_word { " OR " } else { " " })))
}

impl SqliteStore {
    pub fn open(path: &Path) -> Res<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> Res<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut c: Connection) -> Res<Self> {
        for m in MIGRATIONS {
            c.exec(m)?;
        }
        // Several programs may open an old index at once; one of them does this.
        c.transaction(|c| -> Res<()> {
            let log = one(c, "SELECT sql FROM sqlite_master WHERE name = 'data_audit_log'", &[])?;
            if !log.is_some_and(|r| r[0].text().is_some_and(|t| t.contains("transfer_import"))) {
                c.exec(include_str!("../../../migrations/sqlite/0005_audit_actions.sql"))?;
            }
            Ok(())
        })?;
        // The index can be rebuilt from the journal, so it need not survive power loss.
        c.exec("PRAGMA synchronous = NORMAL")?;
        Ok(Self { conn: Mutex::new(c) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic cannot leave a half-done transaction: SQLite rolls it back.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tx<T>(&self, f: impl FnOnce(&mut Connection) -> Res<T>) -> Res<T> {
        self.lock().transaction(f)
    }

    /// Looks a document up without an access check, for maintenance code only.
    pub fn get_unchecked(&self, uri: &str) -> Res<Option<Document>> {
        load(&mut self.lock(), uri)
    }

    /// All documents without an access check, for maintenance code only.
    pub fn all_documents(&self) -> Res<Vec<Document>> {
        let sql = format!("SELECT {DOC_COLS} FROM documents ORDER BY uri");
        self.lock().query(&sql, &[])?.iter().map(|r| doc_from(r)).collect()
    }

    /// The live document on a path, whoever owns it.
    pub fn path_holder(&self, domain: &str, path: &str) -> Res<Option<Document>> {
        let sql = format!("SELECT {DOC_COLS} FROM documents WHERE domain = ? AND path = ? AND deleted_at IS NULL LIMIT 1");
        one(&mut self.lock(), &sql, &[domain.into(), path.into()])?.map(|r| doc_from(&r)).transpose()
    }

    pub fn state(&self, key: &str) -> Res<Option<String>> {
        let r = one(&mut self.lock(), "SELECT value FROM sync_state WHERE key = ?", &[key.into()])?;
        Ok(r.and_then(|r| r[0].text().map(str::to_owned)))
    }

    pub fn set_state(&self, key: &str, value: &str) -> Res<()> {
        self.lock().execute("INSERT OR REPLACE INTO sync_state VALUES (?,?)", &[key.into(), value.into()])?;
        Ok(())
    }

    /// Newest record time seen from any machine. New records must be later.
    pub fn last_ts(&self) -> Res<i64> {
        let r = one(&mut self.lock(), "SELECT max(ts) FROM journal_records", &[])?;
        Ok(r.and_then(|r| r[0].int()).unwrap_or(0))
    }

    /// Stores a local commit with its journal records, in one transaction.
    pub fn commit_local(&self, a: &AtomicCommit<'_>, records: &[JournalRecord], machine: &str, end: u64, d: &Derive<'_>) -> Res<i64> {
        self.tx(|c| {
            let lineage = a.doc.uri.ulid().to_string();
            let old = one(c, "SELECT slot FROM lineages WHERE lineage = ?", &[s(&lineage)])?;
            let old = old.and_then(|r| r[0].text().map(str::to_owned)).unwrap_or_default();
            let new = slot(a.doc);
            let seq = commit(c, a)?;
            for r in records {
                insert_record(c, r)?;
            }
            c.execute("INSERT OR REPLACE INTO lineages VALUES (?,?,?)", &[s(&lineage), s(&a.doc.uri), s(&new)])?;
            // A document that wanted the same path may move up now, as in a replay.
            let mut dirty = BTreeSet::new();
            for r in c.query("SELECT lineage FROM lineages WHERE slot IN (?, ?) AND slot <> '' AND lineage <> ?", &[s(&old), s(&new), s(&lineage)])? {
                dirty.insert(r[0].text().unwrap_or("").to_owned());
            }
            if dirty.is_empty() {
                // The new version may settle forks.
                let (v, t) = records_of(c, &lineage)?;
                put_forks(c, &lineage, &fold(v, &t))?;
            } else {
                dirty.insert(lineage);
                rebuild(c, dirty, d)?;
            }
            set_offset(c, machine, end)?;
            Ok(seq)
        })
    }

    pub fn journal_offset(&self, machine: &str) -> Res<u64> {
        Ok(self.state(&format!("journal:{machine}"))?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// Applies journal records from any machine, in any order, as often as needed.
    /// Returns the addresses of the documents that were affected.
    pub fn apply(&self, records: &[JournalRecord], offsets: &[(String, u64)], d: &Derive<'_>) -> Res<Vec<String>> {
        self.tx(|c| {
            let mut dirty = BTreeSet::new();
            let mut aliases = false;
            for r in records {
                if insert_record(c, r)? {
                    match r {
                        JournalRecord::Alias(_) => aliases = true,
                        JournalRecord::Feedback(f) => put_feedback(c, f)?,
                        _ => {
                            dirty.insert(r.lineage().to_string());
                        }
                    }
                }
            }
            let touched = rebuild(c, dirty, d)?;
            if aliases {
                rebuild_aliases(c)?;
            }
            for (m, end) in offsets {
                set_offset(c, m, *end)?;
            }
            Ok(touched)
        })
    }

    /// Derives quads, link targets and search text again, after a configuration change.
    pub fn rederive(&self, d: &Derive<'_>) -> Res<()> {
        self.tx(|c| {
            let all = c.query("SELECT lineage FROM lineages", &[])?;
            let all = all.iter().filter_map(|r| r[0].text().map(str::to_owned)).collect();
            rebuild(c, all, d)?;
            Ok(())
        })
    }

    /// Drops everything that can be rebuilt from the journal.
    pub fn reset(&self) -> Res<()> {
        self.tx(|c| {
            for t in [
                "documents_fts",
                "rdf_quads",
                "doc_link_targets",
                "document_grants",
                "document_versions",
                "documents",
                "uri_aliases",
                "document_tombstones",
                "events",
                "sync_state",
                "journal_records",
                "lineages",
                "document_shares",
                "stale_access",
                "forks",
                "mirror",
                "proposal_feedback",
            ] {
                c.execute(&format!("DELETE FROM {t}"), &[])?;
            }
            Ok(())
        })
    }

    pub fn forks(&self) -> Res<Vec<Fork>> {
        self.lock()
            .query(
                "SELECT f.version_id, l.uri, f.author_id, f.blob_sha256 FROM forks f JOIN lineages l USING (lineage) \
                 ORDER BY l.uri, f.version_id",
                &[],
            )?
            .iter()
            .map(|r| {
                let mut c = Cur(r.iter());
                Ok(Fork { version_id: c.text()?, uri: c.text()?, author_id: c.text()?, blob_sha256: c.text()? })
            })
            .collect()
    }

    pub fn all_shares(&self, uri: &Uri) -> Res<Vec<Share>> {
        self.lock()
            .query("SELECT grantee_kind, grantee_id, can_write, via, shared_by, shared_at FROM document_shares WHERE uri = ? ORDER BY 1, 2, 4", &[s(uri)])?
            .iter()
            .map(|r| {
                let mut c = Cur(r.iter());
                Ok(Share {
                    with: c.parse(ShareWith::parse)?,
                    id: c.text()?,
                    can_write: c.flag()?,
                    via: c.text()?,
                    shared_by: c.text()?,
                    shared_at: c.parse(Timestamp::parse)?,
                })
            })
            .collect()
    }

    /// When access to a document was last decided, in any version.
    pub fn access_at(&self, id: Ulid) -> Res<Option<Timestamp>> {
        let (v, _) = records_of(&mut self.lock(), &id.to_string())?;
        Ok(v.iter().filter_map(|r| r.access_at).max())
    }

    /// Whether everything between two versions changed only who may see the document.
    pub fn only_access_changed(&self, id: Ulid, from: &str, to: &str) -> Res<bool> {
        let (v, _) = records_of(&mut self.lock(), &id.to_string())?;
        let mut at = to;
        while at != from {
            match v.iter().find(|r| r.version_id == at) {
                Some(UpsertRecord { access_only: true, parent_version_id: Some(p), .. }) => at = p,
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Documents that were shared through one recursive share, deleted ones included.
    /// A document is named by its identifier, because promotion changes its address.
    pub fn shared_via(&self, origin: &str) -> Res<Vec<Document>> {
        let id = Uri::parse(origin).map(|u| u.ulid());
        let rows = self.lock().query("SELECT DISTINCT via, uri FROM document_shares WHERE via <> '' ORDER BY uri", &[])?;
        let mut out: Vec<Document> = Vec::new();
        for r in rows {
            let (via, uri) = (r[0].text().unwrap_or(""), r[1].text().unwrap_or(""));
            let hit = via == origin || (id.is_some() && Uri::parse(via).map(|u| u.ulid()) == id);
            if hit
                && out.last().is_none_or(|d| d.uri.to_string() != uri)
                && let Some(d) = self.get_unchecked(uri)?
            {
                out.push(d);
            }
        }
        Ok(out)
    }

    /// Addresses of documents whose text must be brought in line with their access.
    pub fn stale_access(&self) -> Res<Vec<String>> {
        let r = self.lock().query("SELECT uri FROM lineages JOIN stale_access USING (lineage) ORDER BY uri", &[])?;
        Ok(r.iter().filter_map(|r| r[0].text().map(str::to_owned)).collect())
    }

    pub fn mirror(&self) -> Res<BTreeMap<String, MirrorEntry>> {
        self.lock()
            .query("SELECT file, uri, sha256, version, pending FROM mirror", &[])?
            .iter()
            .map(|r| {
                let mut c = Cur(r.iter());
                let f = c.text()?;
                Ok((f, MirrorEntry { uri: c.text()?, sha256: c.text()?, version: c.text()?, pending: c.opt()? }))
            })
            .collect()
    }

    pub fn mirror_of(&self, uri: &str) -> Res<Option<(String, MirrorEntry)>> {
        let r = one(&mut self.lock(), "SELECT file, uri, sha256, version, pending FROM mirror WHERE uri = ?", &[uri.into()])?;
        r.map(|r| {
            let mut c = Cur(r.iter());
            let f = c.text()?;
            Ok((f, MirrorEntry { uri: c.text()?, sha256: c.text()?, version: c.text()?, pending: c.opt()? }))
        })
        .transpose()
    }

    pub fn set_mirror(&self, file: &str, e: Option<&MirrorEntry>) -> Res<()> {
        match e {
            Some(e) => self.lock().execute(
                "INSERT OR REPLACE INTO mirror VALUES (?,?,?,?,?)",
                &[file.into(), s(&e.uri), s(&e.sha256), s(&e.version), e.pending.clone().into()],
            )?,
            None => self.lock().execute("DELETE FROM mirror WHERE file = ?", &[file.into()])?,
        };
        Ok(())
    }

    pub fn audit(&self, e: &AuditEntry<'_>) -> Res<()> {
        self.lock().execute(
            "INSERT INTO data_audit_log (actor_id, act_as_id, action, target_uri, domain, details, created_at) VALUES (?,?,?,?,?,?,?)",
            &[
                e.actor.into(),
                e.act_as.map(str::to_owned).into(),
                e.action.into(),
                e.target.map(str::to_owned).into(),
                e.domain.map(str::to_owned).into(),
                e.details.into(),
                s(e.at),
            ],
        )?;
        Ok(())
    }

    /// Whether canonical text or a derivation record points at a document (FR-05).
    pub fn is_cited(&self, uri: &str, derived_predicate: &str) -> Res<bool> {
        let r = one(
            &mut self.lock(),
            "SELECT 1 FROM rdf_quads q JOIN documents d ON d.uri = q.source_uri WHERE q.object_kind = 'uri' \
             AND q.object_value = ?1 AND q.source_uri <> ?1 AND d.deleted_at IS NULL AND (q.predicate = ?2 OR d.tier = 'canonical') LIMIT 1",
            &[uri.into(), derived_predicate.into()],
        )?;
        Ok(r.is_some())
    }

    /// Documents a link title may mean, limited to what the caller can read.
    pub fn link_candidates(&self, ctx: &CallerContext, target_norm: &str, now: Timestamp) -> Res<Vec<Document>> {
        let mut c = self.lock();
        let uris = c.query(
            "SELECT DISTINCT uri FROM doc_link_targets WHERE target_norm = ? AND target_kind IN ('stem', 'alias') ORDER BY uri",
            &[target_norm.into()],
        )?;
        let mut out = Vec::new();
        for r in uris {
            if let Some(d) = load(&mut c, r[0].text().unwrap_or(""))?
                && readable(&mut c, ctx, &d, now)?
            {
                out.push(d);
            }
        }
        Ok(out)
    }

    pub fn aliases(&self) -> Res<Vec<UriAlias>> {
        self.lock()
            .query("SELECT alias_uri, canonical_uri, reason, created_at, created_by FROM uri_aliases ORDER BY alias_uri", &[])?
            .iter()
            .map(|r| {
                let mut c = Cur(r.iter());
                Ok(UriAlias {
                    alias_uri: c.parse(Uri::parse)?,
                    canonical_uri: c.parse(Uri::parse)?,
                    reason: c.parse(AliasReason::parse)?,
                    created_at: c.parse(Timestamp::parse)?,
                    created_by: c.text()?,
                })
            })
            .collect()
    }

    pub fn tombstones(&self) -> Res<Vec<DocumentTombstone>> {
        self.lock().query(&format!("SELECT {STONE_COLS} FROM document_tombstones ORDER BY uri"), &[])?.iter().map(|r| stone_from(r)).collect()
    }

    /// The rejection that still blocks a proposal with this fingerprint.
    pub fn active_rejection(&self, fingerprint: &str, now: Timestamp) -> Res<Option<(String, Timestamp)>> {
        let rows = self.lock().query(
            "SELECT decision, reason, cooldown_until FROM proposal_feedback WHERE fingerprint_sha256 = ? ORDER BY decided_at DESC, feedback_id DESC LIMIT 1",
            &[fingerprint.into()],
        )?;
        let Some(r) = rows.first() else { return Ok(None) };
        let until = r[2].text().and_then(Timestamp::parse);
        Ok(until.filter(|u| *u > now && r[0].text() == Some("rejected")).map(|u| (r[1].text().unwrap_or("no reason given").to_owned(), u)))
    }

    /// Runs a read-only maintenance query.
    pub fn raw(&self, sql: &str, p: &[Value]) -> Res<Vec<Row>> {
        Ok(self.lock().query(sql, p)?)
    }

    /// Runs a maintenance statement on the section 5.3 tables.
    pub fn raw_execute(&self, sql: &str, p: &[Value]) -> Res<usize> {
        Ok(self.lock().execute(sql, p)?)
    }

    /// Copies the index to a file that no process has open (T4-09).
    pub fn snapshot_to(&self, file: &Path) -> Res<()> {
        let f = file.to_str().ok_or_else(|| StoreError::Io("the snapshot path is not valid Unicode".into()))?;
        self.lock().query("VACUUM INTO ?", &[f.into()])?;
        Ok(())
    }

    /// Every synchronized table as text, for comparing two stores.
    pub fn dump(&self) -> Res<String> {
        let mut out = String::new();
        for (t, cols) in [
            ("documents", DOC_COLS),
            ("document_grants", "*"),
            ("document_versions", "*"),
            ("uri_aliases", "*"),
            ("document_tombstones", "*"),
            ("rdf_quads", "*"),
            ("doc_link_targets", "*"),
            ("documents_fts", "uri, domain, title, body_text, tags"),
            ("journal_records", "*"),
            ("lineages", "*"),
            ("forks", "*"),
            ("document_shares", "*"),
            ("stale_access", "*"),
            ("proposal_feedback", "*"),
        ] {
            let mut rows: Vec<String> = self.lock().query(&format!("SELECT {cols} FROM {t}"), &[])?.iter().map(|r| format!("{t} {r:?}\n")).collect();
            rows.sort();
            out.extend(rows);
        }
        Ok(out)
    }
}

fn set_offset(c: &mut Connection, machine: &str, end: u64) -> Res<()> {
    c.execute("INSERT OR REPLACE INTO sync_state VALUES (?,?)", &[s(format!("journal:{machine}")), s(end)])?;
    Ok(())
}

/// The file a live document wants. In a synced folder all documents share one tree,
/// so this ignores visibility and is stricter than the unique indexes.
fn slot(d: &Document) -> String {
    if d.deleted_at.is_some() { String::new() } else { format!("{}/{}", d.domain, d.path) }
}

fn put_feedback(c: &mut Connection, f: &crate::journal::FeedbackRecord) -> Res<()> {
    c.execute(
        "INSERT OR IGNORE INTO proposal_feedback VALUES (?,?,?,?,?,?,?,?)",
        &[
            s(&f.event_id),
            s(&f.proposal_uri),
            s(&f.fingerprint_sha256),
            s(f.decision),
            s(&f.decided_by),
            f.reason.clone().into(),
            f.cooldown_until.map(|t| t.to_string()).into(),
            s(f.ts),
        ],
    )?;
    Ok(())
}

fn insert_record(c: &mut Connection, r: &JournalRecord) -> Res<bool> {
    let n = c.execute("INSERT OR IGNORE INTO journal_records VALUES (?,?,?,?)", &[s(r.key()), s(r.lineage()), r.ts().0.into(), s(r.to_line(0))])?;
    Ok(n > 0)
}

type Records = (Vec<UpsertRecord>, Vec<crate::journal::TombstoneRecord>);

fn records_of(c: &mut Connection, lineage: &str) -> Res<Records> {
    let mut out: Records = Default::default();
    for r in c.query("SELECT json FROM journal_records WHERE lineage = ?", &[lineage.into()])? {
        match JournalRecord::from_line(r[0].text().unwrap_or(""))? {
            JournalRecord::Upsert(u) => out.0.push(*u),
            JournalRecord::Tombstone(t) => out.1.push(t),
            JournalRecord::Alias(_) | JournalRecord::Feedback(_) => {}
        }
    }
    Ok(out)
}

fn put_forks(c: &mut Connection, lineage: &str, f: &Folded) -> Res<()> {
    c.execute("DELETE FROM forks WHERE lineage = ?", &[lineage.into()])?;
    c.execute("DELETE FROM stale_access WHERE lineage = ?", &[lineage.into()])?;
    if f.stale_access {
        c.execute("INSERT INTO stale_access VALUES (?)", &[lineage.into()])?;
    }
    for v in &f.forks {
        c.execute("INSERT INTO forks VALUES (?,?,?,?)", &[s(&v.version_id), lineage.into(), s(&v.author_id), s(&v.sha256)])?;
    }
    Ok(())
}

fn rebuild(c: &mut Connection, mut dirty: BTreeSet<String>, d: &Derive<'_>) -> Res<Vec<String>> {
    // Documents that want the same file affect each other.
    let mut folded: BTreeMap<String, Folded> = BTreeMap::new();
    let mut slots: BTreeSet<String> = BTreeSet::new();
    let changed = dirty.clone();
    for l in &changed {
        if let Some(r) = one(c, "SELECT slot FROM lineages WHERE lineage = ?", &[s(l)])? {
            slots.insert(r[0].text().unwrap_or("").to_owned());
        }
        let (v, t) = records_of(c, l)?;
        let f = fold(v, &t);
        if let Some(h) = &f.head {
            slots.insert(slot(&h.document()));
        }
        folded.insert(l.clone(), f);
    }
    slots.remove("");
    for x in &slots {
        for r in c.query("SELECT lineage FROM lineages WHERE slot = ?", &[s(x)])? {
            dirty.insert(r[0].text().unwrap_or("").to_owned());
        }
    }
    for l in &dirty {
        if !folded.contains_key(l) {
            let (v, t) = records_of(c, l)?;
            folded.insert(l.clone(), fold(v, &t));
        }
    }
    let mut claims: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut touched = BTreeSet::new();
    let mut before: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (l, f) in &folded {
        let old = one(c, "SELECT uri FROM lineages WHERE lineage = ?", &[s(l)])?;
        let old = old.and_then(|r| r[0].text().map(str::to_owned));
        let old_doc = match &old {
            Some(u) => load(c, u)?,
            None => None,
        };
        before.insert(l.clone(), old_doc.as_ref().map(|x| x.current_version_id.clone()));
        touched.extend(old.clone());
        c.execute("DELETE FROM document_tombstones WHERE uri LIKE ?", &[s(format!("%/{l}"))])?;
        match &f.head {
            Some(h) => {
                let new = h.uri.to_string();
                if let (Some(o), Some(_)) = (&old, &old_doc) {
                    // Step aside, so that paths can be swapped freely.
                    c.execute("UPDATE documents SET path = '~' || uri WHERE uri = ?", &[s(o)])?;
                    if *o != new {
                        rename_document(c, o, &new)?;
                    }
                }
                let sl = slot(&h.document());
                if !sl.is_empty() {
                    claims.entry(sl.clone()).or_default().push(l.clone());
                }
                c.execute("INSERT OR REPLACE INTO lineages VALUES (?,?,?)", &[s(l), s(&new), s(&sl)])?;
                touched.insert(new);
            }
            None => {
                if let Some(o) = &old {
                    remove_document(c, o)?;
                }
                if let (Some(x), Some(t)) = (&old_doc, &f.tombstone) {
                    put_event(c, &expire_event(x, &t.event_id, t.ts))?;
                }
                c.execute("DELETE FROM lineages WHERE lineage = ?", &[s(l)])?;
                if let Some(t) = &f.tombstone
                    && t.keep_stub
                {
                    put_tombstone(c, &t.tombstone())?;
                }
            }
        }
        put_forks(c, l, f)?;
    }
    for (l, f) in &folded {
        let Some(h) = &f.head else { continue };
        let mut doc = h.document();
        let rank = claims.get(&slot(&doc)).and_then(|v| v.iter().position(|x| x == l));
        if rank.is_some_and(|r| r > 0) {
            doc.path = displaced(&doc.path, h.uri.ulid());
            doc.display_path = doc.display_path.map(|p| displaced(&p, h.uri.ulid()));
        }
        put_document(c, &doc)?;
        c.execute("DELETE FROM document_versions WHERE uri = ?", &[s(&doc.uri)])?;
        for v in &f.versions {
            put_version(c, &doc.uri, &v.version())?;
        }
        put_grants(c, &doc.uri, &h.grants)?;
        put_shares(c, &doc.uri, &h.shares)?;
        if doc.deleted_at.is_some() {
            clear_derived(c, &doc.uri.to_string())?;
        } else {
            let derived = (d.blob)(&h.sha256).map(|b| (d.derive)(h, &b)).unwrap_or_default();
            put_derived(c, &doc, &derived)?;
        }
        if before[l].as_ref() != Some(&h.version_id) {
            put_event(c, &h.event())?;
        }
    }
    Ok(touched.into_iter().collect())
}

pub fn expire_event(d: &Document, event_id: &str, at: Timestamp) -> DomainEvent {
    DomainEvent {
        event_id: event_id.to_owned(),
        event_type: EventType::Expire,
        domain: d.domain.clone(),
        project: d.project.clone(),
        visibility: d.visibility,
        owner_id: d.owner_id.clone(),
        uri: Some(d.uri.clone()),
        version_id: Some(d.current_version_id.clone()),
        path: Some(d.path.clone()),
        emitted_at: at,
    }
}

fn rebuild_aliases(c: &mut Connection) -> Res<()> {
    let mut all = Vec::new();
    for r in c.query("SELECT json FROM journal_records WHERE key LIKE 'a:%'", &[])? {
        if let JournalRecord::Alias(a) = JournalRecord::from_line(r[0].text().unwrap_or(""))? {
            all.push(a);
        }
    }
    c.execute("DELETE FROM uri_aliases", &[])?;
    for (old, (new, r)) in fold_aliases(all) {
        c.execute("INSERT INTO uri_aliases VALUES (?,?,?,?,?)", &[s(old), s(new), s(r.reason), s(r.ts), s(&r.created_by)])?;
    }
    Ok(())
}

impl MetadataStore for SqliteStore {
    fn get_by_uri(&self, ctx: &CallerContext, uri: &Uri, now: Timestamp) -> Res<UriLookup> {
        let mut c = self.lock();
        let mut cur = uri.to_string();
        for hop in 0..=uri::MAX_ALIAS_HOPS {
            if let Some(d) = load(&mut c, &cur)? {
                if !readable(&mut c, ctx, &d, now)? {
                    return Ok(UriLookup::NotFound);
                }
                let d = Box::new(d);
                return Ok(if hop == 0 { UriLookup::Live(d) } else { UriLookup::Aliased(d) });
            }
            match one(&mut c, "SELECT canonical_uri FROM uri_aliases WHERE alias_uri = ?", &[s(&cur)])? {
                Some(r) => cur = r[0].text().unwrap_or("").to_owned(),
                None => break,
            }
        }
        let r = one(&mut c, &format!("SELECT {STONE_COLS} FROM document_tombstones WHERE uri = ?"), &[s(&cur)])?;
        let Some(r) = r else { return Ok(UriLookup::NotFound) };
        let t = stone_from(&r)?;
        let visible = ctx.domains.contains(&t.domain) && ctx.capabilities.contains(&Capability::DocRead);
        Ok(if visible { UriLookup::Tombstoned(Box::new(t)) } else { UriLookup::NotFound })
    }

    fn get_by_path(&self, ctx: &CallerContext, domain: &str, path: &str, now: Timestamp) -> Res<Option<Document>> {
        let mut c = self.lock();
        // The caller's own document comes first, then anything shared with them.
        let sql = format!("SELECT {DOC_COLS} FROM documents WHERE domain = ? AND path = ? AND deleted_at IS NULL ORDER BY owner_id <> ?, uri");
        for r in c.query(&sql, &[domain.into(), path.into(), s(&ctx.principal_id)])? {
            let d = doc_from(&r)?;
            if readable(&mut c, ctx, &d, now)? {
                return Ok(Some(d));
            }
        }
        Ok(None)
    }

    fn query_slice(&self, ctx: &CallerContext, f: &SliceFilter, now: Timestamp) -> Res<Vec<Document>> {
        let mut c = self.lock();
        let rows = c.query(&format!("SELECT {DOC_COLS} FROM documents WHERE deleted_at IS NULL ORDER BY domain, path, uri"), &[])?;
        let mut out = Vec::new();
        for r in rows {
            let d = doc_from(&r)?;
            if f.matches(&d) && readable(&mut c, ctx, &d, now)? {
                out.push(d);
            }
        }
        Ok(out)
    }

    fn query_quads(&self, ctx: &CallerContext, f: &QuadFilter, now: Timestamp) -> Res<Vec<RdfQuad>> {
        let mut c = self.lock();
        let mut sql = "SELECT domain, subject, predicate, object_value, object_kind, datatype, source_uri FROM rdf_quads WHERE 1".to_owned();
        let mut p = Vec::new();
        for (col, v) in [("domain", &f.domain), ("subject", &f.subject), ("predicate", &f.predicate), ("object_value", &f.object_value)] {
            if let Some(v) = v {
                sql.push_str(&format!(" AND {col} = ?"));
                p.push(s(v));
            }
        }
        sql.push_str(" ORDER BY source_uri, predicate, object_value, quad_id");
        let rows = c.query(&sql, &p)?;
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        let mut out = Vec::new();
        for r in rows {
            let src = r[6].text().unwrap_or("").to_owned();
            if f.sources.as_ref().is_some_and(|x| !x.contains(&src)) {
                continue;
            }
            let ok = match seen.get(&src) {
                Some(b) => *b,
                None => {
                    let b = match load(&mut c, &src)? {
                        Some(d) => readable(&mut c, ctx, &d, now)?,
                        None => false,
                    };
                    seen.insert(src.clone(), b);
                    b
                }
            };
            if ok {
                let mut k = Cur(r.iter());
                out.push(RdfQuad {
                    domain: k.text()?,
                    subject: k.text()?,
                    predicate: k.text()?,
                    object_value: k.text()?,
                    object_kind: k.parse(ObjectKind::parse)?,
                    datatype: k.text()?,
                    source_uri: k.parse(Uri::parse)?,
                });
            }
        }
        Ok(out)
    }

    fn search(&self, ctx: &CallerContext, q: &SearchQuery, now: Timestamp) -> Res<Vec<StoredHit>> {
        let Some(m) = fts_query(q) else {
            return Ok(Vec::new());
        };
        let mut c = self.lock();
        let rows = c.query(
            "SELECT uri, title, snippet(documents_fts, 3, '', '', ' … ', 24) FROM documents_fts WHERE documents_fts MATCH ? \
             ORDER BY bm25(documents_fts, 0, 0, 5, 1, 3), uri",
            &[s(m)],
        )?;
        let mut out = Vec::new();
        for r in rows {
            if out.len() >= q.limit {
                break;
            }
            let Some(d) = load(&mut c, r[0].text().unwrap_or(""))? else {
                continue;
            };
            if q.matches(&d) && readable(&mut c, ctx, &d, now)? {
                out.push(StoredHit { doc: d, title: r[1].text().unwrap_or("").to_owned(), snippet: r[2].text().unwrap_or("").to_owned() });
            }
        }
        Ok(out)
    }

    fn openings(&self, ctx: &CallerContext, uris: &BTreeSet<String>, now: Timestamp) -> Res<BTreeMap<String, Opening>> {
        let mut c = self.lock();
        let mut out = BTreeMap::new();
        for r in c.query("SELECT uri, title, substr(body_text, 1, ?) FROM documents_fts", &[OPENING.into()])? {
            let text = |i: usize| r[i].text().unwrap_or("").to_owned();
            if uris.contains(&text(0))
                && let Some(d) = load(&mut c, &text(0))?
                && readable(&mut c, ctx, &d, now)?
            {
                out.insert(text(0), Opening { title: text(1), text: text(2) });
            }
        }
        Ok(out)
    }

    fn exists_scoped(&self, ctx: &CallerContext, sha: &str, now: Timestamp) -> Res<bool> {
        let mut c = self.lock();
        for r in c.query(&format!("SELECT {DOC_COLS} FROM documents WHERE blob_sha256 = ?"), &[sha.into()])? {
            if readable(&mut c, ctx, &doc_from(&r)?, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn grants(&self, _: &CallerContext, uri: &Uri) -> Res<Vec<DocumentGrant>> {
        load_grants(&mut self.lock(), &uri.to_string())
    }

    fn shares(&self, ctx: &CallerContext, uri: &Uri) -> Res<Vec<Share>> {
        match self.get_unchecked(&uri.to_string())? {
            Some(d) if ordinatio_policy::may_share(ctx, &d.owner_id).is_ok() => self.all_shares(uri),
            _ => Ok(vec![]),
        }
    }

    fn versions(&self, _: &CallerContext, uri: &Uri) -> Res<Vec<DocumentVersion>> {
        let mut all: Vec<DocumentVersion> = self
            .lock()
            .query(
                "SELECT version_id, uri, parent_version_id, blob_sha256, author_id, act_as_id, act_chain_json, \
                 delegation_depth, created_at FROM document_versions WHERE uri = ?",
                &[s(uri)],
            )?
            .iter()
            .map(|r| {
                let mut c = Cur(r.iter());
                Ok(DocumentVersion {
                    version_id: c.text()?,
                    uri: c.parse(Uri::parse)?,
                    parent_version_id: c.opt()?,
                    blob_sha256: c.text()?,
                    author_id: c.text()?,
                    act_as_id: c.opt()?,
                    act_chain: match c.opt()? {
                        Some(j) => Vec::from_json(&json::Json::parse(&j)?)?,
                        None => Vec::new(),
                    },
                    delegation_depth: c.int()?.and_then(|v| v.try_into().ok()).unwrap_or(0),
                    created_at: c.parse(Timestamp::parse)?,
                })
            })
            .collect::<Res<_>>()?;
        // Not sorted by the database, since a time on a full second is written without its fraction.
        all.sort_by(|a, b| (a.created_at, &a.version_id).cmp(&(b.created_at, &b.version_id)));
        Ok(all)
    }

    fn commit_atomic(&self, _: &CallerContext, a: &AtomicCommit<'_>) -> Res<i64> {
        self.tx(|c| commit(c, a))
    }

    fn soft_delete(&self, _: &CallerContext, uri: &Uri, expected: &str, v: &DocumentVersion, e: &DomainEvent) -> Res<i64> {
        self.tx(|c| {
            let mut d = check_current(c, uri, expected)?;
            d.current_version_id.clone_from(&v.version_id);
            d.deleted_at = Some(v.created_at);
            d.updated_at = v.created_at;
            put_document(c, &d)?;
            put_version(c, uri, v)?;
            clear_derived(c, &uri.to_string())?;
            put_event(c, e)
        })
    }

    fn expire_cas(&self, uri: &Uri, expected: &str, now: Timestamp, t: Option<&DocumentTombstone>, e: &DomainEvent) -> Res<bool> {
        self.tx(|c| {
            let Ok(d) = check_current(c, uri, expected) else {
                return Ok(false);
            };
            if !d.is_expired(now) {
                return Ok(false);
            }
            remove_document(c, &uri.to_string())?;
            if let Some(t) = t {
                put_tombstone(c, &t.clone().sanitized())?;
            }
            put_event(c, e)?;
            Ok(true)
        })
    }

    fn list_events_since(&self, ctx: &CallerContext, domains: &[String], since: i64, now: Timestamp) -> Res<Vec<(i64, DomainEvent)>> {
        let mut c = self.lock();
        let rows = c.query(
            "SELECT seq, event_id, event_type, domain, project, visibility, owner_id, uri, version_id, path, emitted_at \
             FROM events WHERE seq > ? ORDER BY seq",
            &[since.into()],
        )?;
        let mut out = Vec::new();
        for r in rows {
            let (seq, e) = event_from(&r)?;
            let wanted = domains.is_empty() || e.domain == "*" || domains.contains(&e.domain);
            if wanted && event_visible(&mut c, ctx, &e, now)? {
                out.push((seq, e));
            }
        }
        Ok(out)
    }
}

/// Events outlive documents, so the scope stored in the event decides, together with
/// the document's own rule while it exists.
fn event_visible(c: &mut Connection, ctx: &CallerContext, e: &DomainEvent, now: Timestamp) -> Res<bool> {
    if e.domain == "*" {
        return Ok(true);
    }
    let project_ok = e.project.as_ref().is_none_or(|p| ctx.projects.contains(p));
    if !ctx.domains.contains(&e.domain) || !project_ok {
        return Ok(false);
    }
    // A moved document is judged where it is now.
    let doc = match &e.uri {
        Some(u) => {
            let u = u.to_string();
            let to = one(c, "SELECT canonical_uri FROM uri_aliases WHERE alias_uri = ?", &[u.as_str().into()])?;
            let at = to.map(|r| Cur(r.iter()).text()).transpose()?.unwrap_or(u);
            load(c, &at)?
        }
        None => None,
    };
    let gone = doc.as_ref().is_some_and(|d| d.deleted_at.is_some());
    let may = doc.map(|d| readable(c, ctx, &Document { deleted_at: None, ..d }, now)).transpose()?;
    if may == Some(false) {
        return Ok(false);
    }
    Ok(e.visibility == Visibility::Shared || e.owner_id == ctx.principal_id || (may == Some(true) && !gone))
}

impl SliceFilter {
    pub fn matches(&self, d: &Document) -> bool {
        let any = |v: &[String], x: &str| v.is_empty() || v.iter().any(|y| y == x);
        any(&self.domains, &d.domain)
            && any(&self.doc_types, &d.doc_type)
            && (self.projects.is_empty() || d.project.as_ref().is_some_and(|p| self.projects.contains(p)))
            && (self.tiers.is_empty() || self.tiers.contains(&d.tier))
            && self.takes_path(&d.path)
    }

    pub fn takes_path(&self, path: &str) -> bool {
        (self.include.is_empty() || self.include.iter().any(|g| glob_match(g, path))) && !self.exclude.iter().any(|g| glob_match(g, path))
    }

    /// Whether only the domain decides.
    pub fn is_whole(&self) -> bool {
        self.projects.is_empty() && self.doc_types.is_empty() && self.tiers.is_empty() && self.include.is_empty() && self.exclude.is_empty()
    }
}

impl SearchQuery {
    pub fn matches(&self, d: &Document) -> bool {
        self.domain.as_ref().is_none_or(|x| *x == d.domain)
            && self.project.as_ref().is_none_or(|x| Some(x) == d.project.as_ref())
            && self.doc_type.as_ref().is_none_or(|x| *x == d.doc_type)
            && self.tier.is_none_or(|x| x == d.tier)
    }
}

impl SharedStore for SqliteStore {
    fn any(&self, _: &CallerContext, uri: &str) -> Res<Option<Document>> {
        self.get_unchecked(uri)
    }
    fn holder(&self, _: &CallerContext, domain: &str, path: &str) -> Res<Option<Document>> {
        self.path_holder(domain, path)
    }
    fn held_by(&self, _: &CallerContext, domain: &str, path: &str, owner: &str) -> Res<Option<Document>> {
        Ok(self.path_holder(domain, path)?.filter(|d| d.owner_id == owner))
    }
    fn documents(&self, _: &CallerContext) -> Res<Vec<Document>> {
        self.all_documents()
    }
    fn deleted(&self, _: &CallerContext, at: &Gone<'_>) -> Res<Vec<Document>> {
        let (filter, p) = match at {
            Gone::Id(id) => ("uri LIKE ?", vec![s(format!("%/{id}"))]),
            Gone::Path { domain, path } => ("domain = ? AND path = ?", vec![s(domain), s(path)]),
        };
        let sql = format!("SELECT {DOC_COLS} FROM documents WHERE deleted_at IS NOT NULL AND {filter}");
        let mut all: Vec<Document> = self.lock().query(&sql, &p)?.iter().map(|r| doc_from(r)).collect::<Res<_>>()?;
        all.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at).then_with(|| a.uri.cmp(&b.uri)));
        Ok(all)
    }
    fn share_state(&self, _: &CallerContext, uri: &Uri) -> Res<Vec<Share>> {
        self.all_shares(uri)
    }
    fn shared_through(&self, _: &CallerContext, origin: &str) -> Res<Vec<Document>> {
        self.shared_via(origin)
    }
    fn decided_at(&self, id: Ulid) -> Res<Option<Timestamp>> {
        self.access_at(id)
    }
    fn access_only_between(&self, id: Ulid, from: &str, to: &str) -> Res<bool> {
        self.only_access_changed(id, from, to)
    }
    fn latest_seq(&self) -> Res<i64> {
        let r = self.raw("SELECT coalesce(max(seq), 0) FROM events", &[])?;
        Ok(r.first().and_then(|r| r[0].int()).unwrap_or(0))
    }
    fn record_audit(&self, _: &CallerContext, e: &AuditEntry<'_>) -> Res<()> {
        self.audit(e)
    }
    fn candidates(&self, ctx: &CallerContext, target_norm: &str, now: Timestamp) -> Res<Vec<Document>> {
        self.link_candidates(ctx, target_norm, now)
    }
    fn rejection(&self, _: &CallerContext, fingerprint: &str, now: Timestamp) -> Res<Option<(String, Timestamp)>> {
        self.active_rejection(fingerprint, now)
    }
    fn decided(&self, _: &CallerContext, uri: &Uri, _: Timestamp) -> Res<Option<Decided>> {
        let rows = self.lock().query(
            "SELECT decision, decided_by, decided_at, reason FROM proposal_feedback WHERE proposal_uri = ? ORDER BY decided_at DESC, feedback_id DESC LIMIT 1",
            &[s(uri)],
        )?;
        let Some(r) = rows.first() else { return Ok(None) };
        let own = |i: usize| r[i].text().map(str::to_owned);
        Ok(own(2).as_deref().and_then(Timestamp::parse).map(|at| Decided {
            decision: own(0).unwrap_or_default(),
            by: own(1).unwrap_or_default(),
            at,
            reason: own(3),
        }))
    }
    fn concurrent(&self) -> Res<Vec<Fork>> {
        self.forks()
    }
}
