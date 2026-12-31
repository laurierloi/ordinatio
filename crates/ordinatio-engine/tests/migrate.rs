//! `ORD_TEST_PG` as in the store tests.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_engine::*;
use ordinatio_protocol::*;
use ordinatio_store::iam::{Actor, Desired, DesiredPrincipal, DesiredProvider, IamAdmin};
use ordinatio_store::postgres::{PostgresStore, migrate_schema};
use ordinatio_store::*;
use std::collections::BTreeSet;
use std::process::Command;

/// Roles belong to the whole server, so databases are set up one at a time.
static SETUP: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn database(name: &str) -> Option<String> {
    let _one = SETUP.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Ok(admin) = std::env::var("ORD_TEST_PG") else {
        eprintln!("skipped: set ORD_TEST_PG");
        return None;
    };
    let host = admin.split(' ').find_map(|p| p.strip_prefix("host=")).unwrap().to_owned();
    let db = format!("ordtest_{name}_{}", std::process::id());
    let sql = |s: &str| {
        let ok = Command::new("psql").args(["-h", &host, "-U", "postgres", "-qc", s]).status().unwrap().success();
        assert!(ok, "{s}");
    };
    sql(&format!("CREATE DATABASE {db}"));
    migrate_schema(&format!("{admin} dbname={db}")).unwrap();
    for (u, r) in [("ord_app", "scr_runtime"), ("ord_maint", "scr_maintenance"), ("ord_admin", "scr_admin")] {
        sql(&format!("DO $$ BEGIN CREATE ROLE {u} LOGIN IN ROLE {r}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"));
    }
    Some(format!("host={host} dbname={db}"))
}

#[test]
fn a_folder_moves_with_its_whole_history() {
    let Some(db) = database("mig") else { return };
    let p = Pc::new("pc");
    let me = p.me();
    p.e.seed(&me).unwrap();
    p.write("work/a.md", "---\nvisibility: shared\n---\nwalrus\n");
    p.write("work/session/gone.md", "---\nvisibility: shared\n---\nx\n");
    p.write("work/inbox/proposals/s.md", "# S\n\n## When to use\nx\n\n## Steps\ny\n");
    p.write("work/bin.png", "\u{1}\u{2}");
    p.clean_sync();
    let gone = p.doc("work/session/gone.md").uri;
    p.write("work/b.md", &format!("---\nderived_from: [\"{gone}\"]\n---\nprivate\n"));
    p.write("work/a.md", &p.read("work/a.md").replace("walrus", "walrus two"));
    p.write("work/c.md", "deleted later\n");
    p.clean_sync();
    p.delete("work/c.md");
    p.clean_sync();
    let d = p.doc("work/inbox/proposals/s.md");
    p.tick(1000);
    let q = PromoteRequest {
        uri: d.uri.clone(),
        base_version_id: d.current_version_id,
        mode: PromoteMode::InPlace,
        to_tier: Tier::Canonical,
        to_domain: None,
        to_type: Some("skill".into()),
        to_path: None,
        attest_trust: false,
    };
    block_on(p.e.promote(&me, q)).unwrap();
    p.tick(20 * 86_400_000);
    p.clean_sync();

    let t = PostgresStore::connect(&format!("{db} user=ord_app"), &format!("{db} user=ord_maint")).unwrap();
    let blobs = LocalBlobs::new(&p.dir.join("objects"));
    let m = p.e.migrate_to(&t, &blobs).unwrap();
    assert_eq!((m.documents, m.aliases, m.tombstones), (p.e.store.all_documents().unwrap().len(), 1, 1));
    let again = p.e.migrate_to(&t, &blobs).unwrap();
    assert_eq!((again.documents, again.already_there), (0, m.documents));

    // Every question gets the same answer from both.
    let now = p.e.now();
    let f = SliceFilter::default();
    let (here, there) = (p.e.store.query_slice(&me, &f, now).unwrap(), t.query_slice(&me, &f, now).unwrap());
    assert_eq!(here, there);
    assert!(here.len() >= 8);
    for d in &here {
        assert_eq!(p.e.store.versions(&me, &d.uri).unwrap(), t.versions(&me, &d.uri).unwrap());
        for v in t.versions(&me, &d.uri).unwrap() {
            assert!(blobs.get(&v.blob_sha256).unwrap().is_some());
        }
    }
    assert_eq!(p.e.store.query_quads(&me, &QuadFilter::default(), now).unwrap(), t.query_quads(&me, &QuadFilter::default(), now).unwrap());
    for u in [&d.uri, &gone] {
        assert_eq!(p.e.store.get_by_uri(&me, u, now).unwrap(), t.get_by_uri(&me, u, now).unwrap());
    }
    assert!(matches!(t.get_by_uri(&me, &d.uri, now).unwrap(), UriLookup::Aliased(_)));
    assert!(matches!(t.get_by_uri(&me, &gone, now).unwrap(), UriLookup::Tombstoned(_)));
    let q = SearchQuery { text: "walrus".into(), domain: None, project: None, doc_type: None, tier: None, limit: 5, any_word: false };
    assert_eq!(t.search(&me, &q, now).unwrap().len(), 1);
    let guest = p.ctx(&["user:guest"]);
    assert_eq!(p.e.store.query_slice(&guest, &f, now).unwrap(), t.query_slice(&guest, &f, now).unwrap());
}

#[test]
fn identities_apply_as_a_whole() {
    let Some(db) = database("iam") else { return };
    let mut a = IamAdmin::connect(&format!("{db} user=ord_admin")).unwrap();
    let who = |id: &str, kind, caps: &[Capability]| DesiredPrincipal {
        id: id.into(),
        kind,
        floor: ModelPolicy::None,
        domains: vec!["*".into()],
        projects: vec!["alpha".into(), "beta".into()],
        roles: ["r".to_owned()].into(),
        groups: ["eng".to_owned()].into(),
        capabilities: caps.iter().copied().collect(),
        identities: BTreeSet::new(),
        tools: vec![],
        export_systems: vec![],
    };
    use Capability::*;
    let principals = vec![who("user:me", PrincipalKind::Human, &[AdminIam, DocRead]), who("agent:x", PrincipalKind::Agent, &[DocRead])];
    let mut want = Desired { principals, providers: vec![] };
    let now = Timestamp(T0);
    let mut n = 0;
    let mut apply = |a: &mut IamAdmin, w: &Desired| {
        n += 1;
        a.apply(w, &Actor { id: "user:me", event_id: &format!("e{n}"), now })
    };
    assert!(!a.diff(&want).unwrap().is_empty());
    apply(&mut a, &want).unwrap();
    assert!(a.diff(&want).unwrap().is_empty());
    assert!(apply(&mut a, &want).unwrap().is_empty(), "a second time changes nothing");

    let psql = |sql: &str| -> String {
        let info = format!("{db} user=postgres");
        String::from_utf8(Command::new("psql").args([&info, "-Atc", sql]).output().unwrap().stdout).unwrap().trim().to_owned()
    };
    psql(
        "INSERT INTO capability_grants (principal_id, cap_id, managed_by, expires_at) VALUES ('agent:x', 'doc:export', 'imperative', now() + interval '1 hour')",
    );
    want.principals[1].capabilities = [DocWriteSession].into();
    let d = apply(&mut a, &want).unwrap();
    assert_eq!(d.into_iter().collect::<BTreeSet<_>>(), ["- grant agent:x doc:read".to_owned(), "+ grant agent:x doc:write_session".to_owned()].into());
    assert_eq!(
        psql("SELECT string_agg(cap_id, ',' ORDER BY cap_id) FROM capability_grants WHERE principal_id = 'agent:x'"),
        "doc:export,doc:write_session",
        "a grant made by hand stays"
    );
    assert_eq!(psql("SELECT string_agg(token_epoch::TEXT, ',' ORDER BY principal_id) FROM principals"), "2,1", "only the affected sessions end");
    assert_eq!(psql("SELECT count(*) FROM iam_audit_log") + &psql("SELECT count(*) FROM events WHERE event_type = 'policy_refresh'"), "22");

    // Lockout, and a failure while writing the record, leave everything as it was.
    let mut locked = want.clone();
    locked.principals[0].capabilities.remove(&AdminIam);
    assert!(matches!(apply(&mut a, &locked), Err(StoreError::Denied(_))));
    psql("ALTER TABLE iam_audit_log ADD CONSTRAINT broken CHECK (action <> 'iam_apply') NOT VALID");
    want.principals.remove(1);
    assert!(apply(&mut a, &want).is_err());
    assert_eq!(psql("SELECT count(*) FROM principals"), "2");
    psql("ALTER TABLE iam_audit_log DROP CONSTRAINT broken");
    apply(&mut a, &want).unwrap();
    assert_eq!(psql("SELECT count(*) FROM principals") + &psql("SELECT count(*) FROM capability_grants"), "12");
}

/// Changes by hand, sign-in subjects and their limits (INV-06).
#[test]
fn identities_can_be_changed_by_hand() {
    let Some(db) = database("iamhand") else { return };
    let mut a = IamAdmin::connect(&format!("{db} user=ord_admin")).unwrap();
    let mut want = desired_identities(&config());
    want.principals.iter_mut().find(|p| p.id == "user:me").unwrap().capabilities.insert(Capability::AdminIam);
    let settings = [("client_id".to_owned(), vec!["c".to_owned()])].into();
    want.providers.push(DesiredProvider { id: "idp".into(), kind: "oidc".into(), issuer: "https://id.example".into(), settings });
    want.principals.iter_mut().find(|p| p.id == "user:me").unwrap().identities.insert(("idp".into(), "123".into()));
    let n = std::cell::Cell::new(0);
    let next = || {
        n.set(n.get() + 1);
        format!("e{}", n.get())
    };
    let now = Timestamp(T0);
    let ids: Vec<String> = (0..12).map(|_| next()).collect();
    let by = |i: usize| Actor { id: "user:me", event_id: &ids[i], now };
    a.apply(&want, &by(0)).unwrap();
    assert!(a.diff(&want).unwrap().is_empty());
    let no = |r: StoreResult<()>| assert!(matches!(r, Err(StoreError::Denied(_))), "{r:?}");
    no(a.link("idp", "me@example.com", "user:guest", &by(1)));
    no(a.link("idp", "123", "user:guest", &by(1)));
    no(a.link("other", "9", "user:guest", &by(1)));
    no(a.link("idp", "9", "user:nobody", &by(1)));
    a.link("idp", "456", "user:guest", &by(2)).unwrap();
    // An agent cannot get what is reserved for people, not even by hand.
    assert!(a.grant("agent:helper", Capability::AdminIam, &[], now.plus_days(1), &by(3)).is_err());
    no(a.grant("user:guest", Capability::DocExport, &[], now, &by(3)));
    a.grant("user:guest", Capability::DocExport, &[], now.plus_days(1), &by(4)).unwrap();
    no(a.suspend("user:me", true, &by(5)));
    a.suspend("user:guest", true, &by(6)).unwrap();
    // Applying the files again leaves all of that alone.
    assert!(a.apply(&want, &by(7)).unwrap().is_empty());
    let facts = a.export().unwrap().join("\n");
    for x in ["identity idp 123 user:me", "identity-by-hand idp 456 user:guest by user:me", "grant-by-hand user:guest doc:export until", "suspended user:guest"]
    {
        assert!(facts.contains(x), "{x}\n{facts}");
    }
    assert!(a.revoke("user:guest", Capability::DocExport, &by(8)).unwrap() && !a.revoke("user:guest", Capability::DocExport, &by(9)).unwrap());
    // Moving a subject in the files moves it here.
    let sub = ("idp".to_owned(), "123".to_owned());
    want.principals.iter_mut().find(|p| p.id == "user:me").unwrap().identities.remove(&sub);
    want.principals.iter_mut().find(|p| p.id == "user:guest").unwrap().identities.insert(sub);
    a.apply(&want, &by(10)).unwrap();
    assert!(a.export().unwrap().contains(&"identity idp 123 user:guest".to_owned()));
    let log = a.audit(50).unwrap();
    assert_eq!(log.iter().map(|r| r[3].as_str()).collect::<Vec<_>>(), ["iam_apply", "revoke", "suspend", "grant", "link_identity", "iam_apply"]);
}

/// The engine over a new team database, with objects in a folder.
struct Lab {
    e: TeamEngine,
    clock: std::sync::Arc<std::sync::atomic::AtomicI64>,
}

impl Lab {
    fn new(name: &str) -> Option<Lab> {
        let db = database(name)?;
        let store = PostgresStore::connect(&format!("{db} user=ord_app"), &format!("{db} user=ord_maint")).unwrap();
        let dir = std::env::temp_dir().join(format!("ord-team-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut e = Engine::new(config(), store, Box::new(LocalBlobs::new(&dir)) as Box<dyn BlobStore>, Team { machine: "server".into() });
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(T0));
        let c = clock.clone();
        e.clock = Box::new(move || Timestamp(c.load(std::sync::atomic::Ordering::Relaxed)));
        Some(Lab { e, clock })
    }
    fn tick(&self, ms: i64) {
        self.clock.fetch_add(ms, std::sync::atomic::Ordering::Relaxed);
    }
    fn ctx(&self, chain: &[&str]) -> CallerContext {
        self.tick(1000);
        self.e.cfg.context(chain, self.e.now()).unwrap()
    }
    fn save(&self, who: &[&str], path: &str, text: &str, base: Option<&str>) -> CpResult<CommitResponse> {
        let (d, p) = path.split_once('/').unwrap();
        self.e.save(&self.ctx(who), d, p, text.as_bytes(), base, SaveOptions::default()).map(|s| s.response)
    }
    fn text(&self, path: &str) -> String {
        let c = self.ctx(&["user:me"]);
        let d = self.e.find(&c, path).unwrap();
        String::from_utf8(self.e.text_for(&c, &d, &d.blob_sha256).unwrap().0).unwrap()
    }
}

impl ordinatio_contract::control_plane::Bench for Lab {
    type C = TeamEngine;
    fn plane(&self) -> &TeamEngine {
        self.tick(1000);
        &self.e
    }
    fn caller(&self, chain: &[&str]) -> CallerContext {
        self.ctx(chain)
    }
}

#[test]
fn the_team_engine_passes_the_control_plane_contract() {
    let Some(l) = Lab::new("cp") else { return };
    ordinatio_contract::control_plane::control_plane_contract(&l);
    assert!(l.e.fsck_team().unwrap().iter().all(|f| f.severity == Severity::Warning));
}

/// Expiry, clean-up of objects, erasing, and sharing on the server side.
#[test]
fn care_of_a_team_database() {
    let Some(l) = Lab::new("care") else { return };
    let (me, guest) = (["user:me"], ["user:guest"]);
    // Expiry leaves a marker only when someone cites the document.
    let cited = l.save(&me, "work/session/cited.md", "---\nvisibility: shared\n---\nx\n", None).unwrap();
    l.save(&me, "work/session/plain.md", "y\n", None).unwrap();
    let pinned = l.save(&me, "work/session/pinned.md", "z\n", None).unwrap();
    l.e.pin(&l.ctx(&me), &pinned.uri.to_string(), true).unwrap();
    l.save(&me, "work/b.md", &format!("---\nderived_from: [\"{}\"]\n---\nb\n", cited.uri), None).unwrap();
    assert!(l.e.reap().unwrap().is_empty());
    l.tick(15 * 86_400_000);
    let mut gone = l.e.reap().unwrap();
    gone.sort();
    assert_eq!(gone, ["work/session/cited.md", "work/session/plain.md"]);
    let look = |u: &Uri| l.e.store.get_by_uri(&l.ctx(&me), u, l.e.now()).unwrap();
    assert!(matches!(look(&cited.uri), UriLookup::Tombstoned(t) if t.title.as_deref() == Some("session/cited.md")));

    // Objects go after a grace period, and never while in use.
    let before = l.e.blobs.list().unwrap().len();
    let mut seen = Unused::new();
    assert_eq!(l.e.collect_garbage(&mut seen, 3_600_000).unwrap(), 0);
    l.tick(3_600_001);
    // The marker still holds on to the cited text; only the plain note's text goes.
    assert_eq!((l.e.collect_garbage(&mut seen, 3_600_000).unwrap(), l.e.blobs.list().unwrap().len()), (1, before - 1));

    // Erasing needs its own right, removes every version, and leaves no trace of the text.
    let c = l.save(&me, "work/c.md", "---\nvisibility: shared\n---\none\n", None).unwrap();
    l.save(&me, "work/c.md", &l.text("work/c.md").replace("one", "two"), Some(&c.version_id)).unwrap();
    assert_eq!(l.e.purge(&l.ctx(&me), "work/c.md", None).unwrap_err().status, 403);
    let mut admin = l.ctx(&me);
    admin.capabilities.insert(Capability::DocDeleteHard);
    let entry = |action| AuditEntry { actor: "user:me", act_as: None, action, target: None, domain: None, details: "{}", at: l.e.now() };
    l.e.store.set_legal_hold(&c.uri, true, &entry("legal_hold")).unwrap();
    assert!(l.e.purge(&admin, "work/c.md", None).is_err(), "a legal hold comes first");
    l.e.store.set_legal_hold(&c.uri, false, &entry("legal_hold")).unwrap();
    // Nothing newer goes with it, also if someone saved after the check.
    assert_eq!(l.e.purge(&admin, "work/c.md", Some(&c.version_id)).unwrap_err().status, 409);
    let late = l.e.store.purge(&c.uri, &c.version_id, l.e.now(), &entry("hard_purge"));
    assert!(matches!(late, Err(StoreError::Conflict { .. })) && l.text("work/c.md").contains("two"), "{late:?}");
    l.e.purge(&admin, "work/c.md", None).unwrap();
    assert!(matches!(look(&c.uri), UriLookup::Tombstoned(t) if t.title.is_none() && t.last_blob_sha256.is_none() && t.author_id.is_none()));
    let ev = l.e.store.list_events_since(&l.ctx(&me), &[], 0, l.e.now()).unwrap();
    assert!(ev.iter().filter(|e| e.1.uri.as_ref() == Some(&c.uri)).all(|e| e.1.path.as_deref() == Some("")));
    assert!(l.e.fsck_team().unwrap().iter().all(|f| f.severity == Severity::Warning));

    // Sharing works as in a folder. An editor cannot change it, and does not lose it.
    let n = l.save(&guest, "personal/n.md", "note\n", None).unwrap();
    let seen = |who: &[&str]| l.e.find(&l.ctx(who), "personal/n.md").is_ok();
    assert!(!seen(&me));
    let with = |n: &str| vec![l.e.grantee(n).unwrap()];
    l.e.share(&l.ctx(&guest), "personal/n.md", &with("user:me"), true, false, true).unwrap();
    assert!(seen(&me) && l.text("personal/n.md").contains("shared_with: [\"user:me (edit)\"]"));
    let d = l.e.find(&l.ctx(&me), "personal/n.md").unwrap();
    let mut editor = l.ctx(&me);
    editor.capabilities.remove(&Capability::DocChangeVisibility);
    let t = l.text("personal/n.md").replace("note", "edited");
    l.e.save(&editor, "personal", "n.md", t.as_bytes(), Some(&d.current_version_id), SaveOptions::default()).unwrap();
    assert!(l.text("personal/n.md").contains("shared_with: [\"user:me (edit)\"]") && l.text("personal/n.md").contains("edited"));
    l.e.unshare(&l.ctx(&guest), &n.uri.to_string(), &[], false, true).unwrap();
    assert!(!seen(&me) && seen(&guest));

    // A rejected proposal stays rejected for agents.
    let p = "# Idea\n\n## When to use\nx\n\n## Steps\ny\n";
    let helper = ["agent:helper", "user:me"];
    let r = l.save(&helper, "work/inbox/proposals/i.md", p, None).unwrap();
    l.e.reject(&l.ctx(&me), &r.uri.to_string(), "too vague").unwrap();
    assert_eq!(l.save(&helper, "work/inbox/proposals/again.md", p, None).unwrap_err().error.code, "AlreadyRejected");
}

/// INV-07: who can see a file and its description changes for both or for neither, also when
/// someone saves one of them in that moment.
#[test]
fn a_file_and_its_description_open_and_close_together() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let Some(mut l) = Lab::new("together") else { return };
    let (me, helper) = (["user:me"], ["agent:helper", "user:me"]);
    let (pic, meta) = ("work/assets/a.png", "work/assets/a.png.meta.yaml");
    l.save(&me, pic, "pixels", None).unwrap();
    l.save(&me, meta, "visibility: private\ntitle: The party\n", None).unwrap();
    let info = format!("{} dbname=ordtest_together_{}", std::env::var("ORD_TEST_PG").unwrap(), std::process::id());
    let sql = move |s: &str| assert!(Command::new("psql").args([&info, "-qc", s]).status().unwrap().success());
    // Someone else changes one of the two after everything was checked, and before it is stored.
    let (armed, on_text) = (std::sync::Arc::new(AtomicBool::new(false)), std::sync::Arc::new(AtomicBool::new(false)));
    let (go, which, other) = (armed.clone(), on_text.clone(), sql.clone());
    l.e.hook = Box::new(move |s| {
        if s == Step::BlobStored && go.swap(false, Ordering::Relaxed) {
            let path = if which.load(Ordering::Relaxed) { "assets/a.png.meta.yaml" } else { "assets/a.png" };
            other(&format!("UPDATE documents SET current_version_id = '01J00000000000000000000000' WHERE path = '{path}'"));
        }
        Ok(())
    });
    let newest = |what: &str| l.e.find(&l.ctx(&me), what).unwrap().current_version_id;
    let put_back = |p: &str, v: &str| sql(&format!("UPDATE documents SET current_version_id = '{v}' WHERE path = '{}'", p.split_once('/').unwrap().1));
    let seen = || [pic, meta].map(|w| l.e.find(&l.ctx(&helper), w).is_ok());
    let to = |n: &str| [l.e.grantee(n).unwrap()];
    let share = || l.e.share(&l.ctx(&me), pic, &to("agent:helper"), false, false, true);
    let unshare = || l.e.unshare(&l.ctx(&me), pic, &[], false, true);
    let by_hand = |v: &str| {
        let t = l.text(meta);
        let new = t.replace("visibility: scoped", v).replace("visibility: shared", v).replace("visibility: private", v);
        l.save(&me, meta, &new, Some(&newest(meta))).map(|_| ())
    };
    // Runs `f` while one of the two changes, for each of them.
    let race = |f: &dyn Fn() -> CpResult<()>, stays: bool| {
        for (what, text) in [(pic, false), (meta, true)] {
            let v = newest(what);
            on_text.store(text, Ordering::Relaxed);
            armed.store(true, Ordering::Relaxed);
            assert_eq!(f().unwrap_err().status, 409, "{what}");
            put_back(what, &v);
            assert_eq!(seen(), [stays, stays], "{what}");
        }
    };
    race(&|| share().map(|_| ()), false);
    assert_eq!(share().unwrap().changed.len(), 1);
    assert_eq!(seen(), [true, true]);
    assert!(share().unwrap().changed.is_empty());
    race(&|| unshare().map(|_| ()), true);
    assert_eq!(unshare().unwrap().changed.len(), 1);
    assert_eq!(seen(), [false, false]);
    assert!(unshare().unwrap().changed.is_empty());
    by_hand("visibility: shared").unwrap();
    assert_eq!(seen(), [true, true]);
    race(&|| by_hand("visibility: private"), true);
    by_hand("visibility: private").unwrap();
    assert_eq!(seen(), [false, false]);

    // What an earlier version left open is listed, and closed.
    sql("UPDATE documents SET visibility = 'shared' WHERE path = 'assets/a.png.meta.yaml'");
    assert_eq!(seen(), [false, true]);
    let listed = l.e.shared_documents(&l.ctx(&me)).unwrap();
    assert!(listed.iter().any(|d| d.item.path == meta), "{listed:?}");
    assert_eq!(unshare().unwrap().changed.len(), 1);
    assert_eq!(seen(), [false, false]);
    // Taking rights away gives none, also when the description was the more private one.
    sql("UPDATE documents SET visibility = 'shared' WHERE path = 'assets/a.png'");
    l.e.unshare(&l.ctx(&me), pic, &to("user:guest"), false, true).unwrap();
    assert_eq!(seen(), [true, false]);
    // Sharing brings them together.
    share().unwrap();
    assert_eq!(seen(), [true, true]);
    // A description that is open to more people than its file is listed on its own.
    unshare().unwrap();
    share().unwrap();
    let listed = || l.e.shared_documents(&l.ctx(&me)).unwrap().into_iter().map(|d| (d.item.path, d.item.shared_with)).collect::<Vec<_>>();
    assert_eq!(listed(), [(pic.to_owned(), vec!["agent:helper".to_owned()])]);
    sql("UPDATE documents SET visibility = 'shared' WHERE path = 'assets/a.png.meta.yaml'");
    let of_text = vec!["everyone".to_owned(), "agent:helper".to_owned()];
    assert_eq!(listed(), [(pic.to_owned(), vec!["agent:helper".to_owned()]), (meta.to_owned(), of_text)]);
    // One that is open to fewer people is not.
    sql("UPDATE documents SET visibility = 'scoped' WHERE path = 'assets/a.png.meta.yaml'");
    sql("UPDATE documents SET visibility = 'shared' WHERE path = 'assets/a.png'");
    assert_eq!(listed().len(), 1);
}

/// Sharing a file and saving its description at the same moment: one of them wins, and
/// neither waits for the other until the database has to end one.
#[test]
fn a_share_and_a_save_never_block_each_other() {
    use std::sync::{Arc, Barrier, atomic::AtomicBool, atomic::Ordering};
    let Some(mut l) = Lab::new("order") else { return };
    let me = ["user:me"];
    let (pic, meta) = ("work/assets/a.png", "work/assets/a.png.meta.yaml");
    l.save(&me, pic, "pixels", None).unwrap();
    l.save(&me, meta, "visibility: private\ntitle: The party\n", None).unwrap();
    // Each of the two stores two texts, so both begin their transaction together.
    let (racing, both) = (Arc::new(AtomicBool::new(false)), Barrier::new(2));
    let go = racing.clone();
    l.e.hook = Box::new(move |s| {
        if s == Step::BlobStored && go.load(Ordering::Relaxed) {
            both.wait();
        }
        Ok(())
    });
    let l = &l;
    let to = [l.e.grantee("agent:helper").unwrap()];
    for _ in 0..30 {
        let new = l.text(meta).replace("visibility: private", "visibility: shared");
        let base = l.e.find(&l.ctx(&me), meta).unwrap().current_version_id;
        racing.store(true, Ordering::Relaxed);
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| l.e.share(&l.ctx(&me), pic, &to, false, false, true).map(|_| ()));
            let b = s.spawn(|| l.save(&me, meta, &new, Some(&base)).map(|_| ()));
            (a.join().unwrap(), b.join().unwrap())
        });
        racing.store(false, Ordering::Relaxed);
        assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
        // The loser learns which version won. After a deadlock, the database cannot tell.
        let lost = a.and(b).unwrap_err();
        let won = lost.error.details.as_ref().and_then(|d| d.get("current_version_id")).and_then(ordinatio_core::json::Json::as_str);
        assert!(won.is_some(), "{lost:?}");
        let [x, y] = [pic, meta].map(|w| l.e.find(&l.ctx(&me), w).unwrap().visibility);
        assert_eq!(x, y);
        l.e.unshare(&l.ctx(&me), pic, &[], false, true).unwrap();
    }
}
