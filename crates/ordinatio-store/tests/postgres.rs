//! Runs against a real server: `ORD_TEST_PG="host=... user=postgres"`, a superuser
//! connection to any database. Without it, the tests are skipped with a message.
#![cfg(feature = "postgres")]

use ordinatio_contract::*;
use ordinatio_core::*;
use ordinatio_pg::Connection;
use ordinatio_policy::{Action, authorize};
use ordinatio_store::postgres::{migrate_schema, migrate_schema_to};
use ordinatio_store::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static N: AtomicU32 = AtomicU32::new(0);
static SETUP: Mutex<()> = Mutex::new(());

fn admin() -> Option<String> {
    let v = std::env::var("ORD_TEST_PG").ok();
    if v.is_none() {
        eprintln!("skipped: set ORD_TEST_PG to run the PostgreSQL tests");
    }
    v
}

struct Db {
    info: String,
}

/// A new database with two login users that hold one role each.
fn fresh(admin: &str) -> Db {
    let _one = SETUP.lock().unwrap();
    let name = format!("ordtest_{}_{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
    let mut c = Connection::connect(admin).unwrap();
    c.exec(&format!("CREATE DATABASE {name}")).unwrap();
    migrate_schema(&format!("{admin} dbname={name}")).unwrap();
    c.exec("DO $$ BEGIN CREATE ROLE ord_app LOGIN IN ROLE scr_runtime; EXCEPTION WHEN duplicate_object THEN NULL; END $$").unwrap();
    c.exec("DO $$ BEGIN CREATE ROLE ord_maint LOGIN IN ROLE scr_maintenance; EXCEPTION WHEN duplicate_object THEN NULL; END $$").unwrap();
    c.exec("DO $$ BEGIN CREATE ROLE ord_admin LOGIN IN ROLE scr_admin; EXCEPTION WHEN duplicate_object THEN NULL; END $$").unwrap();
    let host = admin.split(' ').find(|p| p.starts_with("host=")).unwrap_or("");
    Db { info: format!("{host} dbname={name}") }
}
impl Db {
    fn store(&self) -> PostgresStore {
        PostgresStore::connect(&format!("{} user=ord_app", self.info), &format!("{} user=ord_maint", self.info)).unwrap()
    }
    fn root(&self) -> Connection {
        Connection::connect(&format!("{} user=postgres", self.info)).unwrap()
    }
}

/// A database from before sharing was recorded gets the new step and keeps its content.
#[test]
fn an_older_database_is_brought_up_to_date() {
    let Some(a) = admin() else { return };
    let name = format!("ordtest_old_{}", std::process::id());
    Connection::connect(&a).unwrap().exec(&format!("CREATE DATABASE {name}")).unwrap();
    let info = format!("{a} dbname={name}");
    let _one = SETUP.lock().unwrap();
    assert_eq!(migrate_schema_to(&info, 5).unwrap(), 5);
    let mut c = Connection::connect(&info).unwrap();
    c.exec("INSERT INTO principals (principal_id, kind) VALUES ('user:jf', 'human')").unwrap();
    // The first release did not record its steps.
    c.exec("DROP TABLE schema_steps").unwrap();
    assert_eq!(migrate_schema(&info).unwrap(), 3, "every later step");
    assert_eq!(migrate_schema(&info).unwrap(), 0, "running it again changes nothing");
    assert_eq!(c.query("SELECT count(*) FROM principals", &[]).unwrap()[0][0].as_deref(), Some("1"));
    c.query("SELECT count(*) FROM document_shares", &[]).unwrap();
}

#[test]
fn postgres_passes_the_store_contract() {
    let Some(a) = admin() else { return };
    store_contract(&|| Box::new(fresh(&a).store()));
}

fn grant(kind: GranteeKind, id: &str, can_write: bool) -> DocumentGrant {
    DocumentGrant { grantee_kind: kind, grantee_id: id.into(), can_write }
}

/// Callers that differ in every property that matters.
fn callers() -> Vec<CallerContext> {
    let mut out = Vec::new();
    let caps: [&[Capability]; 4] = [
        &[Capability::DocRead],
        Capability::ALL,
        &[Capability::DreamReadCoextent, Capability::DreamWriteProposal],
        &[Capability::DocRead, Capability::DocWriteWorking, Capability::DocWriteSession],
    ];
    for (i, cap) in caps.iter().enumerate() {
        for kind in [PrincipalKind::Human, PrincipalKind::Agent] {
            for chain in [&[][..], &["user:jf"], &["user:al"]] {
                for floor in ModelPolicy::ALL {
                    for dreaming in [false, true] {
                        let mut c = person(if chain.is_empty() && kind == PrincipalKind::Human { ["user:jf", "user:al"][i % 2] } else { "agent:x" });
                        c.kind = kind;
                        c.act_chain = chain.iter().map(|s| s.to_string()).collect();
                        c.capabilities = cap.iter().copied().collect();
                        c.model_policy_floor = *floor;
                        c.is_dreaming = dreaming;
                        if i % 2 == 0 {
                            c.groups.insert("eng".into());
                        }
                        match i {
                            0 => c.projects = Scope::only(["alpha"]),
                            2 => c.domains = Scope::All,
                            3 => c.domains = Scope::only(["acme"]),
                            _ => {}
                        }
                        out.push(c);
                    }
                }
            }
        }
    }
    out
}

fn documents(s: &PostgresStore) -> Vec<(Document, Vec<DocumentGrant>)> {
    let mut out = Vec::new();
    let mut n = 0;
    for v in Visibility::ALL {
        for m in ModelPolicy::ALL {
            for (domain, project) in [("acme", None), ("acme", Some("alpha")), ("personal", Some("beta"))] {
                for flags in 0..4 {
                    for g in [vec![], vec![grant(GranteeKind::Principal, "user:al", false)], vec![grant(GranteeKind::Group, "eng", true)]] {
                        if *v != Visibility::Scoped && !g.is_empty() {
                            continue;
                        }
                        n += 1;
                        let mut i = item(domain, &format!("d{n}.md"), "user:jf", *v);
                        i.doc.project = project.map(str::to_owned);
                        i.doc.model_policy = *m;
                        i.doc.upstream_acl_json = match n % 7 {
                            0 => Some(r#"{"principals":["user:al"]}"#.into()),
                            1 => Some(r#"{"principals":[],"groups":["eng","ops"]}"#.into()),
                            2 => Some(r#"{"principals":"user:al"}"#.into()),
                            _ => None,
                        };
                        i.doc.no_dream = flags & 1 == 1;
                        i.doc.owner_agents_allowed = flags & 2 == 2;
                        i.doc.tier = Tier::ALL[n % 3];
                        i.derived.fts_unconditional_text = Some("findme".into());
                        s.import(&i.doc, &[i.version()], &g, &[], &i.derived).unwrap();
                        out.push((i.doc, g));
                    }
                }
            }
        }
    }
    out
}

/// INV-05 to INV-09: the database and the policy crate give the same answer for every
/// caller and document, and nothing that hangs on a hidden document is visible.
#[test]
fn row_security_matches_the_policy_crate() {
    let Some(a) = admin() else { return };
    let s = fresh(&a).store();
    let docs = documents(&s);
    let (mut seen, mut hidden) = (0, 0);
    for c in callers() {
        let q = |sql: &str| -> Vec<String> { s.raw_as(&c, sql, &[]).unwrap().0.into_iter().filter_map(|mut r| r.remove(0)).collect() };
        let mut want: Vec<String> = docs.iter().filter(|(d, g)| authorize(&c, d, g, Action::Read, T0).is_ok()).map(|(d, _)| d.uri.to_string()).collect();
        want.sort();
        assert_eq!(q("SELECT uri FROM documents ORDER BY uri COLLATE \"C\""), want, "{c:?}");
        assert_eq!(q("SELECT uri FROM document_versions ORDER BY uri COLLATE \"C\""), want, "versions follow documents");
        // The helper that runs with more rights decides exactly alike.
        let all: Vec<Option<String>> = vec![Some(ordinatio_pg::array(docs.iter().map(|d| d.0.uri.to_string())))];
        let mut helper: Vec<String> =
            s.raw_as(&c, "SELECT u FROM unnest($1::TEXT[]) u WHERE app.can_read_uri(u)", &all).unwrap().0.into_iter().filter_map(|mut r| r.remove(0)).collect();
        helper.sort();
        assert_eq!(helper, want, "{c:?}");
        assert_eq!(q("SELECT u FROM app.readable_matches(to_tsquery('simple', 'findme')) u ORDER BY u COLLATE \"C\""), want, "search follows documents");
        let best = "SELECT hit FROM app.best_matches(to_tsquery('simple', 'findme'), NULL, NULL, NULL, NULL, 1000) ORDER BY hit COLLATE \"C\"";
        assert_eq!(q(best), want, "and so do its best hits");
        seen += want.len();
        hidden += docs.len() - want.len();
    }
    println!("{} callers, {} documents: {seen} visible and {hidden} hidden pairs agree", callers().len(), docs.len());
    assert!(seen > 1000 && hidden > 1000);
}

/// What the policy crate forbids to write, the database refuses as well, for any query.
#[test]
fn row_security_refuses_forbidden_writes() {
    let Some(a) = admin() else { return };
    let s = fresh(&a).store();
    let docs = documents(&s);
    let (mut allowed, mut refused) = (0, 0);
    for c in callers().into_iter().step_by(5) {
        for (d, g) in docs.iter().step_by(3) {
            let ok = [Action::Write, Action::Propose, Action::DreamPropose, Action::SoftDelete, Action::Restore, Action::Promote]
                .iter()
                .any(|x| authorize(&c, d, g, *x, T0).is_ok());
            let r = s.raw_as(&c, "UPDATE documents SET updated_at = updated_at WHERE uri = $1", &[Some(d.uri.to_string())]);
            let changed = matches!(r, Ok((_, 1)));
            assert!(ok || !changed, "{c:?}\n{d:?}\n{g:?}");
            if changed { allowed += 1 } else { refused += 1 }
        }
    }
    println!("{allowed} writes allowed, {refused} refused");
    assert!(allowed > 50 && refused > 500);

    // Fields that decide access, one by one.
    let mut mine = item("acme", "mine.md", "user:jf", Visibility::Shared);
    mine.doc.has_conditionals = true;
    s.import(&mine.doc, &[mine.version()], &[], &[], &mine.derived).unwrap();
    let mut c = person("user:jf");
    c.capabilities = [Capability::DocRead, Capability::DocWriteWorking].into();
    let set = |c: &CallerContext, what: &str| s.raw_as(c, &format!("UPDATE documents SET {what} WHERE uri = $1"), &[Some(mine.doc.uri.to_string())]);
    for what in ["owner_id = 'user:al'", "tier = 'canonical'", "legal_hold = TRUE", "blob_sha256 = repeat('0', 64)"] {
        assert!(matches!(set(&c, what), Err(StoreError::Denied(_))), "{what}");
    }
    assert_eq!(set(&c, "no_dream = TRUE").unwrap().1, 1, "the owner may restrict AI access");
    assert_eq!(set(&c, "visibility = 'private'").unwrap().1, 1, "people share and unshare what is theirs");
    set(&c, "visibility = 'shared'").unwrap();
    c.principal_id = "user:al".into();
    assert!(matches!(set(&c, "visibility = 'private'"), Err(StoreError::Denied(_))), "but nothing else");
    let mut agent = person("agent:x");
    agent.kind = PrincipalKind::Agent;
    agent.act_chain = vec!["user:jf".into()];
    agent.capabilities.remove(&Capability::DocChangeVisibility);
    assert!(matches!(set(&agent, "visibility = 'private'"), Err(StoreError::Denied(_))), "and not through an agent");
    assert!(set(&c, "model_policy = 'approved_cloud'").is_err());
    assert!(set(&person("user:al"), "legal_hold = TRUE").is_err(), "not even with every capability");
    for sql in [
        "DELETE FROM documents",
        "TRUNCATE documents",
        "INSERT INTO document_grants VALUES ('x', 'principal', 'user:al', TRUE)",
        "INSERT INTO document_shares SELECT uri, 'everyone', '*', FALSE, '', 'user:al', now() FROM documents",
        "UPDATE document_shares SET can_write = TRUE",
        "DELETE FROM schema_steps",
        "UPDATE uri_aliases SET canonical_uri = 'x'",
        "DELETE FROM events",
        "UPDATE document_versions SET blob_sha256 = repeat('0', 64)",
        "SET ROLE scr_maintenance",
        "ALTER TABLE documents DISABLE ROW LEVEL SECURITY",
    ] {
        assert!(matches!(s.raw_as(&person("user:jf"), sql, &[]), Err(StoreError::Denied(_))), "{sql}");
    }
    // Links and statements belong to their document: whoever only reads it changes neither.
    let quad = "INSERT INTO rdf_quads (quad_id, domain, subject, predicate, object_value, object_kind, source_uri) VALUES (repeat('q', 26), 'acme', 'a', 'b', 'c', 'literal', $1)";
    let link = "INSERT INTO doc_link_targets (target_norm, target_kind, uri) VALUES ('planted', 'stem', $1)";
    let uri = [Some(mine.doc.uri.to_string())];
    let mut reader = person("user:al");
    reader.capabilities = [Capability::DocRead].into();
    let mut writer = person("user:jf");
    writer.capabilities = [Capability::DocRead, Capability::DocWriteWorking].into();
    for sql in [quad, link] {
        assert!(matches!(s.raw_as(&reader, sql, &uri), Err(StoreError::Denied(_))), "{sql}");
        assert_eq!(s.raw_as(&writer, sql, &uri).unwrap().1, 1, "{sql}");
    }
    for (table, col) in [("rdf_quads", "source_uri"), ("doc_link_targets", "uri")] {
        let count = |c: &CallerContext| s.raw_as(c, &format!("SELECT * FROM {table} WHERE {col} = $1"), &uri).unwrap().0.len();
        let there = count(&writer);
        assert!(there > 0 && count(&reader) == there);
        assert_eq!(s.raw_as(&reader, &format!("DELETE FROM {table} WHERE {col} = $1"), &uri).unwrap().1, 0);
        assert_eq!(count(&writer), there);
    }
    // A new document cannot be planted in someone else's name.
    let other = item("acme", "planted.md", "user:jf", Visibility::Private);
    let r = s.commit_atomic(
        &person("user:al"),
        &AtomicCommit {
            doc: &other.doc,
            version: &other.version(),
            derived: &other.derived,
            alias: None,
            expected_version_id: None,
            grants: None,
            shares: None,
            event: &other.event(EventType::Upsert),
        },
    );
    assert!(matches!(r, Err(StoreError::Denied(_))), "{r:?}");
}

/// T4-08: one pooled connection serves different callers without carrying anything over.
#[test]
fn pooled_connections_forget_the_last_caller() {
    let Some(a) = admin() else { return };
    let s = fresh(&a).store();
    let p = item("acme", "p.md", "user:jf", Visibility::Private);
    p.save(&s).unwrap();
    let count = |c: &CallerContext| s.raw_as(c, "SELECT count(*) FROM documents", &[]).unwrap().0[0][0].clone().unwrap();
    let none = || s.raw_without_caller("SELECT count(*) FROM documents").unwrap()[0][0].clone().unwrap();
    assert_eq!(none(), "0", "without a caller nothing is visible");
    for _ in 0..3 {
        assert_eq!(count(&person("user:jf")), "1");
        assert_eq!(none(), "0");
        assert_eq!(count(&person("user:al")), "0");
        // Also after a failed statement.
        assert!(s.raw_as(&person("user:jf"), "SELECT 1/0", &[]).is_err());
        assert_eq!(none(), "0");
    }
}

/// INV-05, INV-06 and INV-08 in the identity tables.
#[test]
fn identity_tables_are_guarded() {
    let Some(a) = admin() else { return };
    let db = fresh(&a);
    let s = db.store();
    let mut adm = Connection::connect(&format!("{} user=ord_admin", db.info)).unwrap();
    adm.exec("SET ROLE scr_admin").unwrap();
    adm.exec("INSERT INTO principals (principal_id, kind) VALUES ('user:jf', 'human'), ('agent:x', 'agent')").unwrap();
    adm.exec("INSERT INTO identity_providers VALUES ('google', 'oidc', 'https://accounts.google.com')").unwrap();
    let state = |r: Result<(), ordinatio_pg::PgError>| r.map_err(|e| e.state).unwrap_err();
    let me = person("user:jf");
    for t in [
        "principals",
        "external_identities",
        "identity_providers",
        "groups",
        "group_memberships",
        "principal_roles",
        "capabilities",
        "capability_bundles",
        "capability_grants",
    ] {
        assert!(s.raw_as(&me, &format!("SELECT * FROM {t}"), &[]).is_ok(), "{t}");
        assert!(matches!(s.raw_as(&me, &format!("DELETE FROM {t}"), &[]), Err(StoreError::Denied(_))), "{t}");
    }
    assert!(matches!(s.raw_as(&me, "SELECT * FROM iam_audit_log", &[]), Err(StoreError::Denied(_))));
    assert_eq!(state(adm.exec("INSERT INTO external_identities VALUES ('google', 'jf@example.com', 'user:jf', 'x')")), "23514");
    adm.exec("INSERT INTO external_identities VALUES ('google', '1181', 'user:jf', 'x')").unwrap();
    for c in ["admin:iam", "doc:promote_canonical"] {
        assert_eq!(state(adm.exec(&format!("INSERT INTO capability_grants (principal_id, cap_id) VALUES ('agent:x', '{c}')"))), "23514");
        adm.exec(&format!("INSERT INTO capability_grants (principal_id, cap_id) VALUES ('user:jf', '{c}')")).unwrap();
    }
    assert_eq!(state(adm.exec("INSERT INTO capability_grants (principal_id, cap_id, managed_by) VALUES ('user:jf', 'doc:read', 'imperative')")), "23514");
    adm.exec("UPDATE principals SET kind = 'agent' WHERE principal_id = 'user:jf'").unwrap();
    assert_eq!(adm.query("SELECT count(*) FROM capability_grants", &[]).unwrap()[0][0].as_deref(), Some("0"), "becoming an agent drops them");
    assert_eq!(state(adm.exec("SELECT * FROM documents")), "42501", "administrators do not read documents");
    adm.exec("INSERT INTO iam_audit_log (actor_id, action) VALUES ('user:jf', 'test')").unwrap();
    assert_eq!(state(adm.exec("DELETE FROM iam_audit_log")), "42501");
    let mut root = db.root();
    assert_eq!(state(root.exec("UPDATE iam_audit_log SET actor_id = 'x'")), "42501", "not even the superuser by accident");
    assert_eq!(state(root.exec("TRUNCATE data_audit_log")), "42501");
    let mut caps: Vec<String> = root.query("SELECT cap_id FROM capabilities", &[]).unwrap().into_iter().filter_map(|mut r| r.remove(0)).collect();
    let mut want: Vec<String> = Capability::ALL.iter().map(|c| c.to_string()).collect();
    caps.sort();
    want.sort();
    assert_eq!(caps, want);
}

/// Two writers from the same version: exactly one wins, whatever the timing.
#[test]
fn concurrent_writers() {
    let Some(a) = admin() else { return };
    let db = fresh(&a);
    let (x, y) = (db.store(), db.store());
    let mut head = item("acme", "a.md", "user:jf", Visibility::Shared);
    head.save(&x).unwrap();
    for _ in 0..200 {
        let (p, q) = (head.next(), head.next());
        let (a, b) = std::thread::scope(|s| {
            let t = s.spawn(|| p.save(&x));
            (q.save(&y), t.join().unwrap())
        });
        assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
        assert!(matches!(a.as_ref().err().or(b.as_ref().err()), Some(StoreError::Conflict { .. })));
        head = if b.is_ok() { p } else { q };
    }
    assert_eq!(x.versions(&person("user:jf"), &head.doc.uri).unwrap().len(), 201);
    // Two new documents on one path.
    for i in 0..50 {
        let (p, q) = (item("acme", &format!("n{i}.md"), "user:jf", Visibility::Shared), item("acme", &format!("n{i}.md"), "user:al", Visibility::Shared));
        let (a, b) = std::thread::scope(|s| {
            let t = s.spawn(|| p.save(&x));
            (q.save(&y), t.join().unwrap())
        });
        assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    }
}

/// T4-08: reading a slice stays fast with 100,000 documents.
#[test]
fn large_tables_stay_fast() {
    let Some(a) = admin() else { return };
    let db = fresh(&a);
    let s = db.store();
    let mut root = db.root();
    root.exec(
        "INSERT INTO documents (uri, domain, project, path, doc_type, tier, visibility, owner_id, current_version_id, blob_sha256, updated_at, title, search_text, search_tsv)
         SELECT 'scr://acme/note/01' || lpad(n::TEXT, 24, '0'), 'acme', 'p' || (n % 100), 'n' || n || '.md', 'note', 'working',
                CASE n % 10 WHEN 0 THEN 'private' WHEN 1 THEN 'scoped' ELSE 'shared' END, 'user:u' || (n % 50), 'v' || n, repeat('0', 64), now(), 'Note ' || n,
                'text ' || n, to_tsvector('simple', 'text word' || (n % 1000))
         FROM generate_series(1, 100000) n;
         INSERT INTO document_grants SELECT uri, 'group', 'eng', FALSE FROM documents WHERE visibility = 'scoped';
         ANALYZE",
    )
    .unwrap();
    let mut c = person("user:u1");
    c.groups.insert("eng".into());
    let time = |f: &dyn Fn() -> usize| {
        let mut best = Duration::MAX;
        let mut n = 0;
        for _ in 0..3 {
            let t = Instant::now();
            n = f();
            best = best.min(t.elapsed());
        }
        (n, best)
    };
    let slice = time(&|| s.query_slice(&c, &SliceFilter { projects: vec!["p7".into()], ..Default::default() }, T0).unwrap().len());
    let q = SearchQuery { text: "word7".into(), domain: None, project: None, doc_type: None, tier: None, limit: 20, any_word: false };
    let search = time(&|| s.search(&c, &q, T0).unwrap().len());
    // Unlucky words: `text` and `wor` are in every document, `word7` in a hundred.
    let q = SearchQuery { text: "which word7 text wor".into(), any_word: true, ..q };
    let question = time(&|| s.search(&c, &q, T0).unwrap().len());
    assert!(question.0 == 20 && question.1 < Duration::from_secs(4), "a question took {:?}", question.1);
    let best = s.search(&c, &SearchQuery { limit: 60, ..q }, T0).unwrap();
    assert!(best.iter().all(|h| h.doc.path[1..].trim_end_matches(".md").parse::<u32>().unwrap() % 1000 == 7), "the telling word decides");
    println!("100k documents: question in {:?}", question.1);
    let uri = Uri::parse("scr://acme/note/01000000000000000000000002").unwrap();
    let one = time(&|| usize::from(s.get_by_uri(&c, &uri, T0).unwrap().document().is_some()));
    println!("100k documents: slice of {} in {:?}, search in {:?}, one document in {:?}", slice.0, slice.1, search.1, one.1);
    assert_eq!((slice.0, one.0), (1000, 1));
    assert!(slice.1 < Duration::from_millis(250) && search.1 < Duration::from_millis(250) && one.1 < Duration::from_millis(20));
}
