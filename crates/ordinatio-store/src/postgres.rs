//! PostgreSQL metadata store. Requests run as `scr_runtime`, so row security applies to
//! every statement, whatever this code asks for (section 5.4).

use crate::journal::Decided;
use crate::traits::*;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_pg::{Connection, Param, PgError, Row, array};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

const MIGRATIONS: [&str; 8] = [
    include_str!("../../../migrations/postgres/0001_core_tables.sql"),
    include_str!("../../../migrations/postgres/0002_filare_trama.sql"),
    include_str!("../../../migrations/postgres/0003_slices_and_rules.sql"),
    include_str!("../../../migrations/postgres/0004_iam_and_providers.sql"),
    include_str!("../../../migrations/postgres/0005_abac_rls.sql"),
    include_str!("../../../migrations/postgres/0006_shares.sql"),
    include_str!("../../../migrations/postgres/0007_server.sql"),
    include_str!("../../../migrations/postgres/0008_review.sql"),
];

type Res<T> = StoreResult<T>;

impl From<PgError> for StoreError {
    fn from(e: PgError) -> Self {
        match e.state.as_str() {
            "23505" => StoreError::PathTaken,
            "42501" => StoreError::Denied(e.message),
            // Another transaction won; the caller starts again from the new version.
            "40001" | "40P01" => StoreError::Conflict { current: None },
            _ => StoreError::Db(e.to_string()),
        }
    }
}

fn put_share(c: &mut Connection, uri: &Uri, x: &Share) -> Res<()> {
    let row = [t(uri), t(x.with), t(&x.id), t(x.can_write), t(&x.via), t(&x.shared_by), t(x.shared_at)];
    c.execute("INSERT INTO document_shares VALUES ($1,$2,$3,$4,$5,$6,$7)", &row)?;
    Ok(())
}

fn shares_of(c: &mut Connection, uri: &Uri) -> Res<Vec<Share>> {
    shares_from(c, "document_shares WHERE uri = $1", uri)
}

fn shares_from(c: &mut Connection, from: &str, uri: &Uri) -> Res<Vec<Share>> {
    let at = ts("shared_at");
    let sql = format!("SELECT grantee_kind, grantee_id, can_write, via, shared_by, {at} FROM {from} ORDER BY 1, 2, 4");
    c.query(&sql, &[t(uri)])?
        .into_iter()
        .map(|r| {
            let mut k = Cur::new(r);
            Ok(Share {
                with: k.parse(ShareWith::parse)?,
                id: k.text()?,
                can_write: k.flag(),
                via: k.text()?,
                shared_by: k.text()?,
                shared_at: k.parse(Timestamp::parse)?,
            })
        })
        .collect()
}

/// Creates or updates the schema. Each step runs once, and all missing steps succeed or
/// fail together. Needs a superuser connection, because the maintenance role is allowed
/// to bypass row security. Returns the steps that were new.
pub fn migrate_schema(info: &str) -> Res<usize> {
    migrate_schema_to(info, MIGRATIONS.len())
}

/// Stops after step `last`. Only tests need that, to start from an older database.
#[doc(hidden)]
pub fn migrate_schema_to(info: &str, last: usize) -> Res<usize> {
    let mut c = Connection::connect(info)?;
    c.transaction(|c| {
        c.query("SELECT pg_advisory_xact_lock(hashtext('ordinatio:schema'))", &[])?;
        let known = !c.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'schema_steps'", &[])?.is_empty();
        if !known {
            c.exec("CREATE TABLE public.schema_steps (step INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")?;
            // Databases from before this table was introduced have the first five steps.
            let old = !c.query("SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'documents'", &[])?.is_empty();
            if old {
                c.exec("INSERT INTO public.schema_steps (step) SELECT generate_series(1, 5)")?;
            }
        }
        let done = c.query("SELECT coalesce(max(step), 0) FROM public.schema_steps", &[])?;
        let done: usize = done[0][0].as_deref().and_then(|v| v.parse().ok()).unwrap_or(0);
        for (i, m) in MIGRATIONS.iter().enumerate().take(last).skip(done) {
            c.exec(m)?;
            c.execute("INSERT INTO public.schema_steps (step) VALUES ($1)", &[t(i + 1)])?;
        }
        Ok(last.saturating_sub(done))
    })
}

/// Connections for one database role. Every transaction names the role again, since a
/// pooler such as PgBouncer may hand each one to a different server connection.
pub struct Pool {
    info: String,
    settings: String,
    max: usize,
    state: Mutex<(Vec<Connection>, usize)>,
    free: Condvar,
}

impl Pool {
    /// Connects once, so that a wrong address is noticed at the start.
    pub fn connect(info: &str, role: &str, max: usize) -> Res<Self> {
        let p = Pool {
            info: info.to_owned(),
            settings: format!("SET LOCAL ROLE {role}; SET LOCAL search_path = public, pg_temp; SET LOCAL client_min_messages = warning"),
            max: max.max(1),
            state: Mutex::default(),
            free: Condvar::new(),
        };
        p.run(|c| Ok(c.exec("SELECT 1")?))?;
        Ok(p)
    }

    fn take(&self) -> Res<Connection> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            while let Some(c) = s.0.pop() {
                if c.is_alive() {
                    return Ok(c);
                }
                s.1 -= 1;
            }
            if s.1 < self.max {
                s.1 += 1;
                drop(s);
                return self.open().inspect_err(|_| self.gone());
            }
            s = self.free.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn open(&self) -> Res<Connection> {
        Ok(Connection::connect(&self.info)?)
    }

    fn gone(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 -= 1;
        self.free.notify_one();
    }

    /// Runs one transaction. A connection that broke while it was idle is replaced.
    pub fn run<T>(&self, f: impl FnOnce(&mut Connection) -> Res<T>) -> Res<T> {
        /// Gives the connection back, also when `f` panics.
        struct Lent<'a>(&'a Pool, Option<Connection>);
        impl Drop for Lent<'_> {
            fn drop(&mut self) {
                match self.1.take() {
                    Some(c) if c.is_alive() && !std::thread::panicking() => {
                        self.0.state.lock().unwrap_or_else(PoisonError::into_inner).0.push(c);
                        self.0.free.notify_one();
                    }
                    _ => self.0.gone(),
                }
            }
        }
        let mut lent = Lent(self, Some(self.take()?));
        if let Some(c) = &mut lent.1
            && c.exec("SELECT 1").is_err()
        {
            *c = self.open()?;
        }
        match &mut lent.1 {
            Some(c) => c.transaction_with(&self.settings, f),
            None => Err(StoreError::Db("no connection".into())),
        }
    }
}

/// Clones share their connections.
#[derive(Clone)]
pub struct PostgresStore {
    runtime: Arc<Pool>,
    maintenance: Arc<Pool>,
}

fn t(s: impl ToString) -> Param {
    Some(s.to_string())
}

const TS: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'";

fn ts(col: &str) -> String {
    format!("to_char({col} AT TIME ZONE 'UTC', {TS})")
}

fn doc_cols() -> String {
    format!(
        "uri, domain, project, path, display_path, doc_type, mime_type, size_bytes, template_version, tier, visibility, owner_id, \
         owner_agents_allowed, model_policy, no_dream, source_trust, status, superseded_by, review_by, last_verified_at, pinned, legal_hold, \
         upstream_acl_json, current_version_id, blob_sha256, has_conditionals, origin_pack, origin_sha256, {}, {}, {}",
        ts("expires_at"),
        ts("deleted_at"),
        ts("updated_at")
    )
}

struct Cur(std::vec::IntoIter<Option<String>>);
impl Cur {
    fn new(r: Row) -> Self {
        Self(r.into_iter())
    }
    fn opt(&mut self) -> Option<String> {
        self.0.next().flatten()
    }
    fn text(&mut self) -> Res<String> {
        self.opt().ok_or_else(|| StoreError::Corrupt("unexpected empty column".into()))
    }
    fn flag(&mut self) -> bool {
        self.opt().as_deref() == Some("t")
    }
    fn parse<T>(&mut self, f: impl Fn(&str) -> Option<T>) -> Res<T> {
        let s = self.text()?;
        f(&s).ok_or_else(|| StoreError::Corrupt(format!("invalid stored value `{s}`")))
    }
    fn parse_opt<T>(&mut self, f: impl Fn(&str) -> Option<T>) -> Res<Option<T>> {
        self.opt().map(|s| f(&s).ok_or_else(|| StoreError::Corrupt(format!("invalid stored value `{s}`")))).transpose()
    }
}

fn doc_from(r: Row) -> Res<Document> {
    let mut c = Cur::new(r);
    Ok(Document {
        uri: c.parse(Uri::parse)?,
        domain: c.text()?,
        project: c.opt(),
        path: c.text()?,
        display_path: c.opt(),
        doc_type: c.text()?,
        mime_type: c.opt(),
        size_bytes: c.parse_opt(|s| s.parse().ok())?,
        template_version: c.parse_opt(|s| s.parse().ok())?,
        tier: c.parse(Tier::parse)?,
        visibility: c.parse(Visibility::parse)?,
        owner_id: c.text()?,
        owner_agents_allowed: c.flag(),
        model_policy: c.parse(ModelPolicy::parse)?,
        no_dream: c.flag(),
        source_trust: c.parse(SourceTrust::parse)?,
        status: c.parse(DocStatus::parse)?,
        superseded_by: c.parse_opt(Uri::parse)?,
        review_by: c.opt(),
        last_verified_at: c.opt(),
        pinned: c.flag(),
        legal_hold: c.flag(),
        // jsonb prints with spaces; use one form everywhere.
        upstream_acl_json: c.parse_opt(|s| Json::parse(s).ok().map(|j| j.to_string()))?,
        current_version_id: c.text()?,
        blob_sha256: c.text()?,
        has_conditionals: c.flag(),
        origin_pack: c.opt(),
        origin_sha256: c.opt(),
        expires_at: c.parse_opt(Timestamp::parse)?,
        deleted_at: c.parse_opt(Timestamp::parse)?,
        updated_at: c.parse(Timestamp::parse)?,
    })
}

const WRITE_COLS: &str = "uri, domain, project, path, display_path, doc_type, mime_type, size_bytes, template_version, tier, visibility, owner_id, \
    owner_agents_allowed, model_policy, no_dream, source_trust, status, superseded_by, review_by, last_verified_at, pinned, legal_hold, \
    upstream_acl_json, current_version_id, blob_sha256, has_conditionals, origin_pack, origin_sha256, expires_at, deleted_at, updated_at, title, search_text";
/// Number of columns in [`WRITE_COLS`].
const N: usize = 33;

fn values(d: &Document, x: &Derived) -> Vec<Param> {
    let opt = |o: &Option<String>| o.clone();
    let search = x.fts_unconditional_text.as_ref().filter(|_| d.deleted_at.is_none()).map(|b| format!("{b}\n{}", x.tags));
    vec![
        t(&d.uri),
        t(&d.domain),
        opt(&d.project),
        t(&d.path),
        opt(&d.display_path),
        t(&d.doc_type),
        opt(&d.mime_type),
        d.size_bytes.map(|v| v.to_string()),
        d.template_version.map(|v| v.to_string()),
        t(d.tier),
        t(d.visibility),
        t(&d.owner_id),
        t(d.owner_agents_allowed),
        t(d.model_policy),
        t(d.no_dream),
        t(d.source_trust),
        t(d.status),
        d.superseded_by.as_ref().map(ToString::to_string),
        opt(&d.review_by),
        opt(&d.last_verified_at),
        t(d.pinned),
        t(d.legal_hold),
        opt(&d.upstream_acl_json),
        t(&d.current_version_id),
        t(&d.blob_sha256),
        t(d.has_conditionals),
        opt(&d.origin_pack),
        opt(&d.origin_sha256),
        d.expires_at.map(|v| v.to_string()),
        d.deleted_at.map(|v| v.to_string()),
        t(d.updated_at),
        t(&x.title),
        search,
    ]
}

/// The last word may be the beginning of a longer one.
fn prefix_last(mut words: Vec<String>) -> Vec<String> {
    if let Some(w) = words.last_mut() {
        w.push_str(":*");
    }
    words
}

/// The search index, from the title and text in the last two parameters.
fn tsv() -> String {
    format!("setweight(app.words(${}), 'A') || app.words(coalesce(${}, ''))", N - 1, N)
}

fn put_children(c: &mut Connection, d: &Document, x: &Derived) -> Res<()> {
    let uri = t(&d.uri);
    c.execute("DELETE FROM rdf_quads WHERE source_uri = $1", std::slice::from_ref(&uri))?;
    c.execute("DELETE FROM doc_link_targets WHERE uri = $1", std::slice::from_ref(&uri))?;
    if d.deleted_at.is_some() {
        return Ok(());
    }
    for q in &x.quads {
        c.execute(
            "INSERT INTO rdf_quads VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING",
            &[t(q.quad_id()), t(&q.domain), t(&q.subject), t(&q.predicate), t(&q.object_value), t(q.object_kind), t(&q.datatype), uri.clone()],
        )?;
    }
    for l in &x.link_targets {
        c.execute("INSERT INTO doc_link_targets VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", &[t(&l.target_norm), t(l.target_kind), uri.clone()])?;
    }
    Ok(())
}

fn put_version(c: &mut Connection, uri: &Uri, v: &DocumentVersion) -> Res<()> {
    let chain = (!v.act_chain.is_empty()).then(|| v.act_chain.to_json().to_string());
    c.execute(
        "INSERT INTO document_versions (version_id, uri, parent_version_id, blob_sha256, author_id, act_as_id, act_chain_json, delegation_depth, created_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        &[
            t(&v.version_id),
            t(uri),
            v.parent_version_id.clone(),
            t(&v.blob_sha256),
            t(&v.author_id),
            v.act_as_id.clone(),
            chain,
            t(v.delegation_depth),
            t(v.created_at),
        ],
    )?;
    Ok(())
}

fn put_event(c: &mut Connection, e: &DomainEvent) -> Res<i64> {
    let r = c.query(
        "INSERT INTO events (event_id, event_type, domain, project, visibility, owner_id, uri, version_id, path, emitted_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING seq",
        &[
            t(&e.event_id),
            t(e.event_type),
            t(&e.domain),
            e.project.clone(),
            t(e.visibility),
            t(&e.owner_id),
            e.uri.as_ref().map(ToString::to_string),
            e.version_id.clone(),
            e.path.clone(),
            t(e.emitted_at),
        ],
    )?;
    Ok(r.first().and_then(|r| r[0].as_ref()?.parse().ok()).unwrap_or(0))
}

fn put_tombstone(c: &mut Connection, x: &DocumentTombstone) -> Res<()> {
    c.execute(
        "INSERT INTO document_tombstones (uri, domain, doc_type, title, author_id, act_as_id, last_version_id, last_blob_sha256, summary_hint, reason, \
         created_at, expired_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (uri) DO NOTHING",
        &[
            t(&x.uri),
            t(&x.domain),
            t(&x.doc_type),
            x.title.clone(),
            x.author_id.clone(),
            x.act_as_id.clone(),
            x.last_version_id.clone(),
            x.last_blob_sha256.clone(),
            x.summary_hint.clone(),
            t(x.reason),
            t(x.created_at),
            t(x.expired_at),
        ],
    )?;
    Ok(())
}

fn insert_document(c: &mut Connection, d: &Document, x: &Derived) -> Res<()> {
    let marks: Vec<String> = (1..=N).map(|i| format!("${i}")).collect();
    c.execute(&format!("INSERT INTO documents ({WRITE_COLS}, search_tsv) VALUES ({}, {})", marks.join(","), tsv()), &values(d, x))?;
    Ok(())
}

fn current(c: &mut Connection, uri: &Uri) -> Res<Option<String>> {
    let r = c.query("SELECT current_version_id FROM documents WHERE uri = $1", &[t(uri)])?;
    Ok(r.into_iter().next().and_then(|mut r| r.remove(0)))
}

/// Sets the caller for this transaction only.
fn set_caller(c: &mut Connection, x: &CallerContext) -> Res<()> {
    let scope = |s: &Scope| match s {
        Scope::All => array(["*"]),
        Scope::Only(v) => array(v),
    };
    let root = x.act_chain.last();
    let list = [
        ("principal_id", x.principal_id.clone()),
        ("kind", x.kind.to_string()),
        ("root_id", root.unwrap_or(&x.principal_id).clone()),
        ("owner_agents_allowed_for", root.cloned().unwrap_or_default()),
        ("roles", array(&x.roles)),
        ("groups", array(&x.groups)),
        ("capabilities", array(x.capabilities.iter().map(|c| c.as_str()))),
        ("domains", scope(&x.domains)),
        ("projects", scope(&x.projects)),
        ("model_policy_floor", x.model_policy_floor.to_string()),
        ("is_dreaming", x.is_dreaming.to_string()),
    ];
    let calls: Vec<String> = (0..list.len()).map(|i| format!("set_config('app.' || ${}, ${}, TRUE)", 2 * i + 1, 2 * i + 2)).collect();
    let params: Vec<Param> = list.into_iter().flat_map(|(k, v)| [t(k), Some(v)]).collect();
    c.query(&format!("SELECT {}", calls.join(", ")), &params)?;
    Ok(())
}

impl PostgresStore {
    /// Connects twice: as a member of `scr_runtime` for requests, and as a member of
    /// `scr_maintenance` for the reaper and imports.
    pub fn connect(runtime: &str, maintenance: &str) -> Res<Self> {
        Self::connect_with(runtime, maintenance, 4)
    }

    /// `max` limits the connections for requests.
    pub fn connect_with(runtime: &str, maintenance: &str, max: usize) -> Res<Self> {
        Ok(Self { runtime: Arc::new(Pool::connect(runtime, "scr_runtime", max)?), maintenance: Arc::new(Pool::connect(maintenance, "scr_maintenance", 4)?) })
    }

    /// Runs as `scr_maintenance`, which looks past row security. Only for work that no
    /// caller asked for, and for links, which have no caller.
    pub fn maintain<T>(&self, f: impl FnOnce(&mut Connection) -> Res<T>) -> Res<T> {
        self.maintenance.run(f)
    }

    fn with<T>(&self, ctx: &CallerContext, now: Timestamp, f: impl FnOnce(&mut Connection) -> Res<T>) -> Res<T> {
        if ctx.expires_at.is_some_and(|e| e <= now) {
            return Err(StoreError::Denied("the session has expired".into()));
        }
        self.runtime.run(|c| {
            set_caller(c, ctx)?;
            f(c)
        })
    }

    /// Runs one statement as a caller. For tests and diagnostics.
    pub fn raw_as(&self, ctx: &CallerContext, sql: &str, p: &[Param]) -> Res<(Vec<Row>, u64)> {
        self.with(ctx, Timestamp(0), |c| Ok(c.run(sql, p)?))
    }

    /// Runs a statement on the request connection without any caller set.
    pub fn raw_without_caller(&self, sql: &str) -> Res<Vec<Row>> {
        self.runtime.run(|c| Ok(c.query(sql, &[])?))
    }

    /// Copies one document with its whole history, for `ord migrate`. Running it again
    /// changes nothing.
    pub fn import(&self, d: &Document, versions: &[DocumentVersion], grants: &[DocumentGrant], shares: &[Share], x: &Derived) -> Res<bool> {
        self.maintain(|c| {
            if current(c, &d.uri)?.is_some() {
                return Ok(false);
            }
            insert_document(c, d, x)?;
            for v in versions {
                put_version(c, &d.uri, v)?;
            }
            for g in grants {
                c.execute("INSERT INTO document_grants VALUES ($1,$2,$3,$4)", &[t(&d.uri), t(g.grantee_kind), t(&g.grantee_id), t(g.can_write)])?;
            }
            for x in shares {
                put_share(c, &d.uri, x)?;
            }
            put_children(c, d, x)?;
            Ok(true)
        })
    }

    pub fn import_alias(&self, a: &UriAlias) -> Res<()> {
        self.maintain(|c| {
            c.execute(
                "INSERT INTO uri_aliases VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                &[t(&a.alias_uri), t(&a.canonical_uri), t(a.reason), t(a.created_at), t(&a.created_by)],
            )?;
            Ok(())
        })
    }

    pub fn import_tombstone(&self, x: &DocumentTombstone) -> Res<()> {
        self.maintain(|c| put_tombstone(c, x))
    }
}

impl MetadataStore for PostgresStore {
    fn get_by_uri(&self, ctx: &CallerContext, uri: &Uri, now: Timestamp) -> Res<UriLookup> {
        self.with(ctx, now, |c| {
            let mut cur = uri.to_string();
            for hop in 0..=uri::MAX_ALIAS_HOPS {
                let r = c.query(&format!("SELECT {} FROM documents WHERE uri = $1", doc_cols()), &[t(&cur)])?;
                if let Some(r) = r.into_iter().next() {
                    let d = Box::new(doc_from(r)?);
                    return Ok(match (d.deleted_at, hop) {
                        (Some(_), _) => UriLookup::NotFound,
                        (None, 0) => UriLookup::Live(d),
                        _ => UriLookup::Aliased(d),
                    });
                }
                let next = c.query("SELECT canonical_uri FROM uri_aliases WHERE alias_uri = $1", &[t(&cur)])?;
                match next.into_iter().next().and_then(|mut r| r.remove(0)) {
                    Some(n) => cur = n,
                    None => break,
                }
            }
            let sql = format!(
                "SELECT uri, domain, doc_type, title, author_id, act_as_id, last_version_id, last_blob_sha256, summary_hint, reason, {}, {} FROM document_tombstones WHERE uri = $1",
                ts("created_at"),
                ts("expired_at")
            );
            let Some(r) = c.query(&sql, &[t(&cur)])?.into_iter().next() else { return Ok(UriLookup::NotFound) };
            let mut k = Cur::new(r);
            Ok(UriLookup::Tombstoned(Box::new(DocumentTombstone {
                uri: k.parse(Uri::parse)?,
                domain: k.text()?,
                doc_type: k.text()?,
                title: k.opt(),
                author_id: k.opt(),
                act_as_id: k.opt(),
                last_version_id: k.opt(),
                last_blob_sha256: k.opt(),
                summary_hint: k.opt(),
                reason: k.parse(TombstoneReason::parse)?,
                created_at: k.parse(Timestamp::parse)?,
                expired_at: k.parse(Timestamp::parse)?,
            })))
        })
    }

    fn get_by_path(&self, ctx: &CallerContext, domain: &str, path: &str, now: Timestamp) -> Res<Option<Document>> {
        self.with(ctx, now, |c| {
            let sql =
                format!("SELECT {} FROM documents WHERE domain = $1 AND path = $2 AND deleted_at IS NULL ORDER BY owner_id <> $3, uri LIMIT 1", doc_cols());
            c.query(&sql, &[t(domain), t(path), t(&ctx.principal_id)])?.into_iter().next().map(doc_from).transpose()
        })
    }

    fn query_slice(&self, ctx: &CallerContext, f: &SliceFilter, now: Timestamp) -> Res<Vec<Document>> {
        self.with(ctx, now, |c| {
            // Plain equality goes to the database; path patterns are matched here. Unused
            // conditions are left out, so that the others can use an index.
            let mut sql = format!("SELECT {} FROM documents WHERE deleted_at IS NULL", doc_cols());
            let mut p = Vec::new();
            let tiers: Vec<String> = f.tiers.iter().map(ToString::to_string).collect();
            for (col, v) in [("domain", &f.domains), ("project", &f.projects), ("doc_type", &f.doc_types), ("tier", &tiers)] {
                if !v.is_empty() {
                    p.push(Some(array(v)));
                    sql.push_str(&format!(" AND {col} = ANY (${}::TEXT[])", p.len()));
                }
            }
            sql.push_str(" ORDER BY domain COLLATE \"C\", path COLLATE \"C\", uri COLLATE \"C\"");
            let docs = c.query(&sql, &p)?.into_iter().map(doc_from).collect::<Res<Vec<_>>>()?;
            Ok(docs.into_iter().filter(|d| f.matches(d)).collect())
        })
    }

    fn query_quads(&self, ctx: &CallerContext, f: &QuadFilter, now: Timestamp) -> Res<Vec<RdfQuad>> {
        self.with(ctx, now, |c| {
            // As a condition, the list would be searched again for each document, so the time
            // would grow with the square of their number. As a table, it is joined once.
            let listed = if f.sources.is_some() { "JOIN (SELECT DISTINCT u FROM unnest($1::TEXT[]) u) l ON l.u = q.source_uri" } else { "" };
            let rows = c.query(
                &format!(
                    "SELECT q.domain, subject, predicate, object_value, object_kind, datatype, source_uri FROM rdf_quads q {listed} \
                     JOIN documents d ON d.uri = q.source_uri WHERE d.deleted_at IS NULL AND ($1::TEXT[] IS NOT NULL OR TRUE) AND ($2::TEXT IS NULL OR q.domain = $2) \
                     AND ($3::TEXT IS NULL OR subject = $3) AND ($4::TEXT IS NULL OR predicate = $4) AND ($5::TEXT IS NULL OR object_value = $5) \
                     ORDER BY source_uri COLLATE \"C\", predicate COLLATE \"C\", object_value COLLATE \"C\", quad_id COLLATE \"C\""
                ),
                &[f.sources.as_ref().map(array), f.domain.clone(), f.subject.clone(), f.predicate.clone(), f.object_value.clone()],
            )?;
            rows.into_iter()
                .map(|r| {
                    let mut k = Cur::new(r);
                    Ok(RdfQuad {
                        domain: k.text()?,
                        subject: k.text()?,
                        predicate: k.text()?,
                        object_value: k.text()?,
                        object_kind: k.parse(ObjectKind::parse)?,
                        datatype: k.text()?,
                        source_uri: k.parse(Uri::parse)?,
                    })
                })
                .collect()
        })
    }

    fn search(&self, ctx: &CallerContext, q: &SearchQuery, now: Timestamp) -> Res<Vec<StoredHit>> {
        let words: Vec<String> = q.words().into_iter().map(|w| format!("'{w}'")).collect();
        if words.is_empty() {
            return Ok(Vec::new());
        }
        self.with(ctx, now, |c| {
            // Every word must occur. Or each word counts the more the fewer documents have it,
            // as in SQLite. Those in more than half of them all count the same, next to nothing,
            // so one search finds them together. No list may be cut before the ranks are added.
            let (terms, best, query) = if q.any_word {
                let best = "(WITH total AS MATERIALIZED (SELECT count(*) AS n FROM documents WHERE deleted_at IS NULL),
                     words AS MATERIALIZED (SELECT word, (SELECT count(*) FROM app.readable_matches(to_tsquery('simple', word))) AS df
                         FROM unnest($1::TEXT[]) word),
                     weighed AS MATERIALIZED (SELECT to_tsquery('simple', string_agg(word, ' | ')) AS q, 0.000001 AS weight
                             FROM words, total WHERE df * 2 > n HAVING count(*) > 0
                         UNION ALL SELECT to_tsquery('simple', word), greatest(ln((n - df + 0.5) / (df + 0.5)), 0.000001) FROM words, total WHERE df > 0 AND df * 2 <= n)
                     SELECT hit, sum(b.rank * weight) AS rank FROM weighed CROSS JOIN LATERAL app.best_matches(weighed.q, $2, $3, $4, $5, NULL) b
                     GROUP BY hit ORDER BY 2 DESC, hit COLLATE \"C\" LIMIT $6::BIGINT)";
                (array(prefix_last(words)), best, "to_tsquery('simple', array_to_string($1::TEXT[], ' | '))")
            } else {
                let best = "app.best_matches(to_tsquery('simple', $1), $2, $3, $4, $5, $6::BIGINT)";
                (format!("{}:*", words.join(" & ")), best, "to_tsquery('simple', $1)")
            };
            // Excerpts are slow to make, so only the best hits get one.
            let sql = format!(
                "SELECT {}, title, ts_headline('simple', coalesce(search_text, ''), {query}, 'StartSel=\"\", StopSel=\"\", MaxWords=24, MinWords=8') \
                 FROM {best} best JOIN documents ON documents.uri = best.hit ORDER BY best.rank DESC, uri COLLATE \"C\"",
                doc_cols()
            );
            let p = [Some(terms), q.domain.clone(), q.project.clone(), q.doc_type.clone(), q.tier.map(|x| x.to_string()), t(q.limit)];
            c.query(&sql, &p)?
                .into_iter()
                .map(|mut r| {
                    let snippet = r.pop().flatten().unwrap_or_default();
                    let title = r.pop().flatten().unwrap_or_default();
                    Ok(StoredHit { doc: doc_from(r)?, title, snippet })
                })
                .collect()
        })
    }

    fn openings(&self, ctx: &CallerContext, uris: &BTreeSet<String>, now: Timestamp) -> Res<BTreeMap<String, Opening>> {
        self.with(ctx, now, |c| {
            let sql = format!("SELECT uri, title, left(search_text, {OPENING}) FROM documents WHERE uri = ANY ($1::TEXT[]) AND deleted_at IS NULL");
            c.query(&sql, &[Some(array(uris))])?
                .into_iter()
                .map(|r| {
                    let mut k = Cur::new(r);
                    Ok((k.text()?, Opening { title: k.opt().unwrap_or_default(), text: k.opt().unwrap_or_default() }))
                })
                .collect()
        })
    }

    fn exists_scoped(&self, ctx: &CallerContext, sha: &str, now: Timestamp) -> Res<bool> {
        self.with(ctx, now, |c| Ok(!c.query("SELECT 1 FROM documents WHERE blob_sha256 = $1 AND deleted_at IS NULL LIMIT 1", &[t(sha)])?.is_empty()))
    }

    fn grants(&self, ctx: &CallerContext, uri: &Uri) -> Res<Vec<DocumentGrant>> {
        self.with(ctx, Timestamp(0), |c| {
            c.query("SELECT grantee_kind, grantee_id, can_write FROM app.grants_of($1) ORDER BY 1, 2", &[t(uri)])?
                .into_iter()
                .map(|r| {
                    let mut k = Cur::new(r);
                    Ok(DocumentGrant { grantee_kind: k.parse(GranteeKind::parse)?, grantee_id: k.text()?, can_write: k.flag() })
                })
                .collect()
        })
    }

    fn shares(&self, ctx: &CallerContext, uri: &Uri) -> Res<Vec<Share>> {
        self.with(ctx, Timestamp(0), |c| shares_of(c, uri))
    }

    fn versions(&self, ctx: &CallerContext, uri: &Uri) -> Res<Vec<DocumentVersion>> {
        self.with(ctx, Timestamp(0), |c| {
            let sql = format!(
                "SELECT version_id, uri, parent_version_id, blob_sha256, author_id, act_as_id, act_chain_json, delegation_depth, {} \
                 FROM document_versions WHERE uri = $1 ORDER BY created_at, version_id COLLATE \"C\"",
                ts("created_at")
            );
            c.query(&sql, &[t(uri)])?
                .into_iter()
                .map(|r| {
                    let mut k = Cur::new(r);
                    Ok(DocumentVersion {
                        version_id: k.text()?,
                        uri: k.parse(Uri::parse)?,
                        parent_version_id: k.opt(),
                        blob_sha256: k.text()?,
                        author_id: k.text()?,
                        act_as_id: k.opt(),
                        act_chain: match k.opt() {
                            Some(j) => Vec::from_json(&Json::parse(&j)?)?,
                            None => Vec::new(),
                        },
                        delegation_depth: k.parse(|s| s.parse().ok())?,
                        created_at: k.parse(Timestamp::parse)?,
                    })
                })
                .collect()
        })
    }

    fn commit_atomic(&self, ctx: &CallerContext, a: &AtomicCommit<'_>) -> Res<i64> {
        self.commit_together(ctx, std::slice::from_ref(a))
    }

    fn soft_delete(&self, ctx: &CallerContext, uri: &Uri, expected: &str, v: &DocumentVersion, e: &DomainEvent) -> Res<i64> {
        self.with(ctx, v.created_at, |c| {
            let n = c.execute(
                "UPDATE documents SET deleted_at = $1, updated_at = $1, current_version_id = $2, search_text = NULL, search_tsv = NULL \
                 WHERE uri = $3 AND current_version_id = $4",
                &[t(v.created_at), t(&v.version_id), t(uri), t(expected)],
            )?;
            if n == 0 {
                return Err(match current(c, uri)? {
                    Some(now) if now == expected => StoreError::Denied("the document is read-only for this caller".into()),
                    other => StoreError::Conflict { current: other },
                });
            }
            put_version(c, uri, v)?;
            c.execute("DELETE FROM rdf_quads WHERE source_uri = $1", &[t(uri)])?;
            c.execute("DELETE FROM doc_link_targets WHERE uri = $1", &[t(uri)])?;
            put_event(c, e)
        })
    }

    fn expire_cas(&self, uri: &Uri, expected: &str, now: Timestamp, stone: Option<&DocumentTombstone>, e: &DomainEvent) -> Res<bool> {
        self.maintain(|c| {
            let n = c.execute(
                "DELETE FROM documents WHERE uri = $1 AND current_version_id = $2 AND expires_at <= $3 AND NOT pinned AND NOT legal_hold AND deleted_at IS NULL",
                &[t(uri), t(expected), t(now)],
            )?;
            if n == 0 {
                return Ok(false);
            }
            if let Some(x) = stone {
                put_tombstone(c, &x.clone().sanitized())?;
            }
            put_event(c, e)?;
            Ok(true)
        })
    }

    fn list_events_since(&self, ctx: &CallerContext, domains: &[String], since: i64, now: Timestamp) -> Res<Vec<(i64, DomainEvent)>> {
        self.with(ctx, now, |c| {
            let sql = format!(
                "SELECT seq, event_id, event_type, domain, project, visibility, owner_id, uri, version_id, path, {} FROM events \
                 WHERE seq > $1 AND ($2::TEXT[] = '{{}}' OR domain = '*' OR domain = ANY ($2::TEXT[])) ORDER BY seq",
                ts("emitted_at")
            );
            c.query(&sql, &[t(since), Some(array(domains))])?
                .into_iter()
                .map(|r| {
                    let mut k = Cur::new(r);
                    let seq = k.parse(|s| s.parse().ok())?;
                    Ok((
                        seq,
                        DomainEvent {
                            event_id: k.text()?,
                            event_type: k.parse(EventType::parse)?,
                            domain: k.text()?,
                            project: k.opt(),
                            visibility: k.parse(Visibility::parse)?,
                            owner_id: k.text()?,
                            uri: k.parse_opt(Uri::parse)?,
                            version_id: k.opt(),
                            path: k.opt(),
                            emitted_at: k.parse(Timestamp::parse)?,
                        },
                    ))
                })
                .collect()
        })
    }
}

/// Writes one document inside a transaction.
fn commit_one(c: &mut Connection, a: &AtomicCommit<'_>) -> Res<i64> {
    let d = a.doc;
    c.query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 7))", &[t(&d.blob_sha256)])?;
    match a.expected_version_id {
        None => {
            if let Some(v) = current(c, &d.uri)? {
                return Err(StoreError::Conflict { current: Some(v) });
            }
            if c.query("SELECT app.address_used($1)", &[t(&d.uri)])?[0][0].as_deref() == Some("t") {
                return Err(StoreError::PathTaken);
            }
            insert_document(c, d, a.derived)?;
        }
        Some(v) => {
            let from = a.alias.map_or(&d.uri, |x| &x.alias_uri);
            if a.alias.is_some_and(|x| x.canonical_uri != d.uri) {
                return Err(StoreError::AliasCycle);
            }
            match current(c, from)? {
                Some(now) if now == v => {}
                other => return Err(StoreError::Conflict { current: other }),
            }
            let cols: Vec<&str> = WRITE_COLS.split(", ").map(str::trim).collect();
            let sets: Vec<String> = cols.iter().enumerate().map(|(i, n)| format!("{n} = ${}", i + 1)).collect();
            let sql = format!("UPDATE documents SET {}, search_tsv = {} WHERE uri = ${} AND current_version_id = ${}", sets.join(", "), tsv(), N + 1, N + 2);
            let mut p = values(d, a.derived);
            p.extend([t(from), t(v)]);
            if c.execute(&sql, &p)? == 0 {
                // Either someone was faster while this waited for the row, or the
                // caller may read the document but not change it.
                return Err(match current(c, from)? {
                    Some(now) if now == v => StoreError::Denied("the document is read-only for this caller".into()),
                    other => StoreError::Conflict { current: other },
                });
            }
            if let Some(x) = a.alias {
                c.query("SELECT app.add_alias($1, $2, $3, $4)", &[t(&x.alias_uri), t(&x.canonical_uri), t(x.reason), t(x.created_at)])?;
            }
        }
    }
    put_version(c, &d.uri, a.version)?;
    if let Some(g) = a.grants {
        let now: Vec<(String, String, bool)> = c
            .query("SELECT grantee_kind, grantee_id, can_write FROM app.grants_of($1)", &[t(&d.uri)])?
            .into_iter()
            .map(|r| {
                let mut k = Cur::new(r);
                Ok((k.text()?, k.text()?, k.flag()))
            })
            .collect::<Res<_>>()?;
        let want: Vec<(String, String, bool)> = g.iter().map(|g| (g.grantee_kind.to_string(), g.grantee_id.clone(), g.can_write)).collect();
        // Saving unchanged grants needs no right to change them.
        if now.len() != want.len() || !want.iter().all(|w| now.contains(w)) {
            let col = |f: &dyn Fn(&(String, String, bool)) -> String| Some(array(want.iter().map(f)));
            c.query("SELECT app.set_grants($1, $2, $3, $4)", &[t(&d.uri), col(&|w| w.0.clone()), col(&|w| w.1.clone()), col(&|w| w.2.to_string())])?;
        }
    }
    if let Some(want) = a.shares {
        let now = shares_of(c, &d.uri)?;
        for x in now.iter().filter(|x| !want.contains(x)) {
            let key = [t(&d.uri), t(x.with), t(&x.id), t(&x.via)];
            c.execute("DELETE FROM document_shares WHERE (uri, grantee_kind, grantee_id, via) = ($1, $2, $3, $4)", &key)?;
        }
        for x in want.iter().filter(|x| !now.contains(x)) {
            put_share(c, &d.uri, x)?;
        }
    }
    put_children(c, d, a.derived)?;
    put_event(c, a.event)
}

impl SharedStore for PostgresStore {
    fn any(&self, ctx: &CallerContext, uri: &str) -> Res<Option<Document>> {
        self.with(ctx, Timestamp(0), |c| {
            c.query(&format!("SELECT {} FROM documents WHERE uri = $1", doc_cols()), &[t(uri)])?.into_iter().next().map(doc_from).transpose()
        })
    }

    fn holder(&self, ctx: &CallerContext, domain: &str, path: &str) -> Res<Option<Document>> {
        self.get_by_path(ctx, domain, path, Timestamp(0))
    }

    fn held_by(&self, ctx: &CallerContext, domain: &str, path: &str, owner: &str) -> Res<Option<Document>> {
        self.with(ctx, Timestamp(0), |c| {
            let sql =
                format!("SELECT {} FROM documents WHERE domain = $1 AND path = $2 AND owner_id = $3 AND deleted_at IS NULL ORDER BY uri LIMIT 1", doc_cols());
            c.query(&sql, &[t(domain), t(path), t(owner)])?.into_iter().next().map(doc_from).transpose()
        })
    }

    fn documents(&self, ctx: &CallerContext) -> Res<Vec<Document>> {
        self.with(ctx, Timestamp(0), |c| {
            c.query(&format!("SELECT {} FROM documents ORDER BY uri COLLATE \"C\"", doc_cols()), &[])?.into_iter().map(doc_from).collect()
        })
    }

    fn deleted(&self, ctx: &CallerContext, at: &Gone<'_>) -> Res<Vec<Document>> {
        let (filter, p) = match at {
            Gone::Id(id) => ("uri LIKE $1", vec![Some(format!("%/{id}"))]),
            Gone::Path { domain, path } => ("domain = $1 AND path = $2", vec![t(domain), t(path)]),
        };
        self.with(ctx, Timestamp(0), |c| {
            let sql = format!("SELECT {} FROM documents WHERE deleted_at IS NOT NULL AND {filter} ORDER BY deleted_at DESC, uri COLLATE \"C\"", doc_cols());
            c.query(&sql, &p)?.into_iter().map(doc_from).collect()
        })
    }

    fn share_state(&self, ctx: &CallerContext, uri: &Uri) -> Res<Vec<Share>> {
        self.with(ctx, Timestamp(0), |c| shares_from(c, "app.share_state($1)", uri))
    }

    fn shared_through(&self, ctx: &CallerContext, origin: &str) -> Res<Vec<Document>> {
        self.with(ctx, Timestamp(0), |c| {
            let rows = c.query("SELECT DISTINCT via, uri FROM document_shares WHERE via <> '' ORDER BY uri", &[])?;
            let mut hits: Vec<String> = rows
                .into_iter()
                .filter_map(|mut r| {
                    let uri = r.pop().flatten()?;
                    came_through(r.pop().flatten()?.as_str(), origin).then_some(uri)
                })
                .collect();
            hits.dedup();
            let sql = format!("SELECT {} FROM documents WHERE uri = ANY ($1::TEXT[]) ORDER BY uri COLLATE \"C\"", doc_cols());
            c.query(&sql, &[Some(array(hits))])?.into_iter().map(doc_from).collect()
        })
    }

    /// One database decides in one order, so nobody can act on an older decision.
    fn decided_at(&self, _: Ulid) -> Res<Option<Timestamp>> {
        Ok(None)
    }
    fn access_only_between(&self, _: Ulid, _: &str, _: &str) -> Res<bool> {
        Ok(false)
    }

    fn latest_seq(&self) -> Res<i64> {
        let r = self.runtime.run(|c| Ok(c.query("SELECT app.latest_seq()", &[])?))?;
        Ok(r.first().and_then(|r| r[0].as_ref()?.parse().ok()).unwrap_or(0))
    }

    fn record_audit(&self, ctx: &CallerContext, e: &AuditEntry<'_>) -> Res<()> {
        self.with(ctx, Timestamp(0), |c| put_audit(c, e))
    }

    fn candidates(&self, ctx: &CallerContext, target_norm: &str, now: Timestamp) -> Res<Vec<Document>> {
        self.with(ctx, now, |c| {
            let sql = format!(
                "SELECT {} FROM documents WHERE deleted_at IS NULL AND uri IN (SELECT uri FROM doc_link_targets WHERE target_norm = $1 \
                 AND target_kind IN ('stem', 'alias')) ORDER BY uri COLLATE \"C\"",
                doc_cols()
            );
            c.query(&sql, &[t(target_norm)])?.into_iter().map(doc_from).collect()
        })
    }

    fn rejection(&self, ctx: &CallerContext, fingerprint: &str, now: Timestamp) -> Res<Option<(String, Timestamp)>> {
        self.with(ctx, now, |c| {
            let sql = format!(
                "SELECT decision, reason, {}, cooldown_until > $2 FROM proposal_feedback WHERE fingerprint_sha256 = $1 ORDER BY decided_at DESC, feedback_id DESC LIMIT 1",
                ts("cooldown_until")
            );
            let Some(r) = c.query(&sql, &[t(fingerprint), t(now)])?.into_iter().next() else { return Ok(None) };
            let mut k = Cur::new(r);
            let (decision, why, until, active) = (k.text()?, k.opt(), k.parse_opt(Timestamp::parse)?, k.flag());
            Ok(until.filter(|_| active && decision == "rejected").map(|u| (why.unwrap_or_default(), u)))
        })
    }

    fn decided(&self, ctx: &CallerContext, uri: &Uri, now: Timestamp) -> Res<Option<Decided>> {
        self.with(ctx, now, |c| {
            let sql = format!(
                "SELECT decision, decided_by, {}, reason FROM proposal_feedback WHERE proposal_uri = $1 ORDER BY decided_at DESC, feedback_id DESC LIMIT 1",
                ts("decided_at")
            );
            let Some(r) = c.query(&sql, &[t(uri)])?.into_iter().next() else { return Ok(None) };
            let mut k = Cur::new(r);
            let (decision, by, at, reason) = (k.text()?, k.text()?, k.parse_opt(Timestamp::parse)?, k.opt());
            Ok(at.map(|at| Decided { decision, by, at, reason }))
        })
    }

    fn concurrent(&self) -> Res<Vec<Fork>> {
        Ok(Vec::new())
    }
}

fn put_audit(c: &mut Connection, e: &AuditEntry<'_>) -> Res<()> {
    let own = |s: Option<&str>| s.map(str::to_owned);
    c.execute(
        "INSERT INTO data_audit_log (actor_id, act_as_id, action, target_uri, domain, details, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)",
        &[t(e.actor), own(e.act_as), t(e.action), own(e.target), own(e.domain), t(e.details), t(e.at)],
    )?;
    Ok(())
}

/// Work without a caller: expiry, clean-up, links and object keys.
impl PostgresStore {
    pub fn put_feedback(&self, ctx: &CallerContext, f: &crate::FeedbackRecord) -> Res<()> {
        self.with(ctx, f.ts, |c| {
            c.execute(
                "INSERT INTO proposal_feedback VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                &[
                    t(&f.event_id),
                    t(&f.proposal_uri),
                    t(&f.fingerprint_sha256),
                    t(f.decision),
                    t(&f.decided_by),
                    f.reason.clone(),
                    f.cooldown_until.map(|x| x.to_string()),
                    t(f.ts),
                ],
            )?;
            Ok(())
        })
    }

    pub fn expired(&self, now: Timestamp) -> Res<Vec<Document>> {
        self.maintain(|c| {
            let sql = format!(
                "SELECT {} FROM documents WHERE deleted_at IS NULL AND expires_at <= $1 AND NOT pinned AND NOT legal_hold ORDER BY expires_at LIMIT 1000",
                doc_cols()
            );
            c.query(&sql, &[t(now)])?.into_iter().map(doc_from).collect()
        })
    }

    pub fn is_cited(&self, uri: &Uri, derived_predicate: &str) -> Res<bool> {
        self.maintain(|c| {
            let sql = "SELECT 1 FROM rdf_quads q JOIN documents d ON d.uri = q.source_uri WHERE q.object_kind = 'uri' AND q.object_value = $1 \
                       AND q.source_uri <> $1 AND d.deleted_at IS NULL AND (q.predicate = $2 OR d.tier = 'canonical') LIMIT 1";
            Ok(!c.query(sql, &[t(uri), t(derived_predicate)])?.is_empty())
        })
    }

    /// Writes several documents, or none of them if one is stale. Returns the last event.
    pub fn commit_together(&self, ctx: &CallerContext, all: &[AtomicCommit<'_>]) -> Res<i64> {
        let Some(first) = all.first() else { return Ok(0) };
        // Always in the same order, so that two callers never wait for each other.
        let mut sorted: Vec<_> = all.iter().collect();
        sorted.sort_by_key(|a| a.alias.map_or(&a.doc.uri, |x| &x.alias_uri).to_string());
        self.with(ctx, first.version.created_at, |c| sorted.iter().try_fold(0, |_, a| commit_one(c, a)))
    }

    /// Erases a document with all its versions. Only the fact that it existed remains.
    /// `version` is the newest one that the caller knows of, so that nothing newer goes with it.
    pub fn purge(&self, uri: &Uri, version: &str, now: Timestamp, audit: &AuditEntry<'_>) -> Res<bool> {
        self.maintain(|c| {
            let sql = format!("SELECT {} FROM documents WHERE uri = $1 FOR UPDATE", doc_cols());
            let Some(d) = c.query(&sql, &[t(uri)])?.into_iter().next().map(doc_from).transpose()? else { return Ok(false) };
            if d.legal_hold {
                return Err(StoreError::Denied("the document is on legal hold".into()));
            }
            if d.current_version_id != version {
                return Err(StoreError::Conflict { current: Some(d.current_version_id) });
            }
            c.execute("DELETE FROM documents WHERE uri = $1", &[t(uri)])?;
            c.execute("UPDATE events SET path = '' WHERE uri = $1", &[t(uri)])?;
            c.execute("DELETE FROM document_tombstones WHERE uri = $1", &[t(uri)])?;
            let stone = DocumentTombstone {
                uri: d.uri.clone(),
                domain: d.domain.clone(),
                doc_type: d.doc_type.clone(),
                title: None,
                author_id: None,
                act_as_id: None,
                last_version_id: None,
                last_blob_sha256: None,
                summary_hint: None,
                reason: TombstoneReason::HardPurged,
                created_at: now,
                expired_at: now,
            };
            put_tombstone(c, &stone)?;
            put_audit(c, audit)?;
            Ok(true)
        })
    }

    pub fn set_legal_hold(&self, uri: &Uri, on: bool, audit: &AuditEntry<'_>) -> Res<bool> {
        self.maintain(|c| {
            let n = c.execute("UPDATE documents SET legal_hold = $2 WHERE uri = $1", &[t(uri), t(on)])?;
            put_audit(c, audit)?;
            Ok(n > 0)
        })
    }

    /// Objects that a document, a version or a marker still refers to.
    pub fn used_blobs(&self) -> Res<std::collections::BTreeSet<String>> {
        self.maintain(|c| {
            let sql = "SELECT blob_sha256 FROM documents UNION SELECT blob_sha256 FROM document_versions \
                       UNION SELECT last_blob_sha256 FROM document_tombstones WHERE last_blob_sha256 IS NOT NULL";
            Ok(c.query(sql, &[])?.into_iter().filter_map(|mut r| r.pop().flatten()).collect())
        })
    }

    /// A log line about a link, which has no caller.
    pub fn audit_link(&self, e: &AuditEntry<'_>) -> Res<()> {
        self.maintain(|c| put_audit(c, e))
    }

    /// Runs `delete` if nothing refers to an object. A commit that needs it waits, and
    /// then notices that the object is gone.
    pub fn if_unused(&self, sha256: &str, delete: impl FnOnce() -> Res<()>) -> Res<bool> {
        self.maintain(|c| {
            c.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 7))", &[t(sha256)])?;
            let sql = "SELECT 1 FROM documents WHERE blob_sha256 = $1 UNION ALL SELECT 1 FROM document_versions WHERE blob_sha256 = $1 \
                       UNION ALL SELECT 1 FROM document_tombstones WHERE last_blob_sha256 = $1 LIMIT 1";
            if !c.query(sql, &[t(sha256)])?.is_empty() {
                return Ok(false);
            }
            delete()?;
            Ok(true)
        })
    }

    /// Documents that a link opens, the one it was made for first.
    pub fn linked(&self, link_sha256: &str) -> Res<Vec<Document>> {
        self.maintain(|c| {
            let sql = format!(
                "SELECT {} FROM documents JOIN document_shares s USING (uri) WHERE s.grantee_kind = 'link' AND s.grantee_id = $1 AND deleted_at IS NULL \
                 ORDER BY s.via <> '', path COLLATE \"C\"",
                doc_cols()
            );
            c.query(&sql, &[t(link_sha256)])?.into_iter().map(doc_from).collect()
        })
    }

    pub fn blob_key(&self, sha256: &str) -> Res<Option<String>> {
        self.maintain(|c| Ok(c.query("SELECT wrapped FROM blob_keys WHERE sha256 = $1", &[t(sha256)])?.pop().and_then(|mut r| r.pop().flatten())))
    }
    /// Stores a key unless there is one, and returns the one that counts.
    pub fn set_blob_key(&self, sha256: &str, wrapped: &str) -> Res<String> {
        self.maintain(|c| {
            c.execute("INSERT INTO blob_keys (sha256, wrapped) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[t(sha256), t(wrapped)])?;
            let r = c.query("SELECT wrapped FROM blob_keys WHERE sha256 = $1", &[t(sha256)])?;
            r.into_iter().next().and_then(|mut r| r.pop().flatten()).ok_or(StoreError::NotFound)
        })
    }
    pub fn drop_blob_key(&self, sha256: &str) -> Res<()> {
        self.maintain(|c| Ok(c.execute("DELETE FROM blob_keys WHERE sha256 = $1", &[t(sha256)]).map(|_| ())?))
    }

    /// Replaces wrapped keys, one transaction for each. `new` returns `None` to keep one.
    pub fn rewrap_blob_keys(&self, new: impl Fn(&str, &str) -> Res<Option<String>>) -> Res<usize> {
        let all = self.maintain(|c| Ok(c.query("SELECT sha256, wrapped FROM blob_keys ORDER BY 1", &[])?))?;
        let mut n = 0;
        for r in all {
            let [Some(sha), Some(old)] = &r[..] else { continue };
            if let Some(w) = new(sha, old)? {
                let sql = "UPDATE blob_keys SET wrapped = $3 WHERE sha256 = $1 AND wrapped = $2";
                n += self.maintain(|c| Ok(c.execute(sql, &[t(sha), t(old), t(w)])?))? as usize;
            }
        }
        Ok(n)
    }

    /// Contradictions inside the database (T4-07): kind, what.
    pub fn contradictions(&self) -> Res<Vec<(String, String)>> {
        self.maintain(|c| {
            let known = "SELECT uri FROM documents UNION SELECT uri FROM document_tombstones";
            let sql = format!(
                "SELECT 'DanglingAlias', alias_uri || ' -> ' || canonical_uri FROM uri_aliases WHERE canonical_uri NOT IN ({known}) \
                 UNION ALL SELECT 'BrokenLink', source_uri || ' -> ' || object_value FROM rdf_quads WHERE object_kind = 'uri' AND object_value LIKE 'scr://%' \
                   AND object_value NOT IN ({known} UNION SELECT alias_uri FROM uri_aliases) \
                 UNION ALL SELECT 'MissingVersion', uri FROM documents d WHERE NOT EXISTS \
                   (SELECT 1 FROM document_versions v WHERE v.uri = d.uri AND v.version_id = d.current_version_id) \
                 UNION ALL SELECT 'IncompleteTombstone', uri FROM document_tombstones WHERE reason = 'ttl_expired' AND (last_version_id IS NULL OR last_blob_sha256 IS NULL) \
                 ORDER BY 1, 2"
            );
            Ok(c.query(&sql, &[])?.into_iter().map(|mut r| (r.remove(0).unwrap_or_default(), r.remove(0).unwrap_or_default())).collect())
        })
    }
}
