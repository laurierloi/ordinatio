//! The `store_contract` suite (section 11.1). It panics on the first difference, and it
//! runs unchanged on SQLite and PostgreSQL.

pub mod control_plane;

use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_store::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

pub const T0: Timestamp = Timestamp(1_798_070_400_000);

static N: AtomicU64 = AtomicU64::new(1);

/// A fresh, increasing ULID.
pub fn id() -> Ulid {
    let n = N.fetch_add(1, Ordering::Relaxed);
    Ulid::from_parts(1_798_070_400_000 + n, u128::from(n).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C))
}

pub fn person(name: &str) -> CallerContext {
    CallerContext {
        principal_id: name.into(),
        kind: PrincipalKind::Human,
        act_chain: vec![],
        roles: BTreeSet::new(),
        groups: BTreeSet::new(),
        capabilities: Capability::ALL.iter().copied().collect(),
        domains: Scope::only(["acme", "personal"]),
        projects: Scope::All,
        model_policy_floor: ModelPolicy::None,
        is_dreaming: false,
        expires_at: None,
    }
}

/// A document to be stored, with its derived data.
#[derive(Clone)]
pub struct Item {
    pub doc: Document,
    pub derived: Derived,
    pub parent: Option<String>,
    pub alias: Option<UriAlias>,
    pub grants: Option<Vec<DocumentGrant>>,
}

pub fn item(domain: &str, path: &str, owner: &str, visibility: Visibility) -> Item {
    let uri = Uri::new(domain, "note", id()).expect("valid address");
    let version = id().to_string();
    Item {
        doc: Document {
            uri,
            domain: domain.into(),
            project: None,
            path: path.into(),
            display_path: None,
            doc_type: "note".into(),
            mime_type: None,
            size_bytes: Some(3),
            template_version: None,
            tier: Tier::Working,
            visibility,
            owner_id: owner.into(),
            owner_agents_allowed: false,
            model_policy: ModelPolicy::LocalOnly,
            no_dream: false,
            source_trust: SourceTrust::HumanAuthored,
            status: DocStatus::Active,
            superseded_by: None,
            review_by: None,
            last_verified_at: None,
            pinned: false,
            legal_hold: false,
            upstream_acl_json: None,
            blob_sha256: sha256_hex(version.as_bytes()),
            current_version_id: version,
            has_conditionals: false,
            origin_pack: None,
            origin_sha256: None,
            expires_at: None,
            deleted_at: None,
            updated_at: T0,
        },
        derived: Derived { fts_unconditional_text: Some(String::new()), ..Default::default() },
        parent: None,
        alias: None,
        grants: None,
    }
}

impl Item {
    pub fn text(mut self, t: &str) -> Self {
        self.derived.fts_unconditional_text = Some(t.into());
        self
    }
    pub fn quad(mut self, subject: &str, predicate: &str, object: &str, datatype: &str) -> Self {
        self.derived.quads.push(RdfQuad {
            domain: self.doc.domain.clone(),
            subject: subject.into(),
            predicate: predicate.into(),
            object_value: object.into(),
            object_kind: if object.starts_with("scr://") { ObjectKind::Uri } else { ObjectKind::Literal },
            datatype: datatype.into(),
            source_uri: self.doc.uri.clone(),
        });
        self
    }
    /// The next version of the same document.
    pub fn next(&self) -> Self {
        let mut n = self.clone();
        n.parent = Some(self.doc.current_version_id.clone());
        n.doc.current_version_id = id().to_string();
        n.doc.blob_sha256 = sha256_hex(n.doc.current_version_id.as_bytes());
        n.doc.updated_at = Timestamp(self.doc.updated_at.0 + 1000);
        n.alias = None;
        n
    }
    /// The next version at a new address.
    pub fn moved(&self, domain: &str, doc_type: &str, path: &str) -> Self {
        let mut n = self.next();
        n.doc.uri = self.doc.uri.relocated(domain, doc_type).expect("valid address");
        n.doc.domain = domain.into();
        n.doc.doc_type = doc_type.into();
        n.doc.path = path.into();
        for q in &mut n.derived.quads {
            q.domain = domain.into();
            q.source_uri = n.doc.uri.clone();
        }
        n.alias = Some(UriAlias {
            alias_uri: self.doc.uri.clone(),
            canonical_uri: n.doc.uri.clone(),
            reason: AliasReason::Promotion,
            created_at: n.doc.updated_at,
            created_by: self.doc.owner_id.clone(),
        });
        n
    }
    pub fn version(&self) -> DocumentVersion {
        DocumentVersion {
            version_id: self.doc.current_version_id.clone(),
            uri: self.doc.uri.clone(),
            parent_version_id: self.parent.clone(),
            blob_sha256: self.doc.blob_sha256.clone(),
            author_id: self.doc.owner_id.clone(),
            act_as_id: None,
            act_chain: vec![],
            delegation_depth: 0,
            created_at: self.doc.updated_at,
        }
    }
    pub fn event(&self, t: EventType) -> DomainEvent {
        DomainEvent {
            event_id: id().to_string(),
            event_type: t,
            domain: self.doc.domain.clone(),
            project: self.doc.project.clone(),
            visibility: self.doc.visibility,
            owner_id: self.doc.owner_id.clone(),
            uri: Some(self.doc.uri.clone()),
            version_id: Some(self.doc.current_version_id.clone()),
            path: Some(self.doc.path.clone()),
            emitted_at: self.doc.updated_at,
        }
    }
    pub fn save(&self, s: &dyn MetadataStore) -> StoreResult<i64> {
        s.commit_atomic(
            &person(&self.doc.owner_id),
            &AtomicCommit {
                doc: &self.doc,
                version: &self.version(),
                derived: &self.derived,
                alias: self.alias.as_ref(),
                expected_version_id: self.parent.as_deref(),
                grants: self.grants.as_deref(),
                shares: None,
                event: &self.event(EventType::Upsert),
            },
        )
    }
    pub fn delete(&self, s: &dyn MetadataStore) -> StoreResult<i64> {
        let n = self.next();
        s.soft_delete(&person(&self.doc.owner_id), &self.doc.uri, &self.doc.current_version_id, &n.version(), &n.event(EventType::Delete))
    }
}

type Check = (&'static str, fn(&dyn MetadataStore));

/// Runs every check, each on a new store.
pub fn store_contract(make: &dyn Fn() -> Box<dyn MetadataStore>) {
    let checks: &[Check] = &[
        ("optimistic lock", optimistic_lock),
        ("path uniqueness", path_uniqueness),
        ("round trip", round_trip),
        ("aliases", aliases),
        ("quads", quads),
        ("visibility", visibility),
        ("model policy and dreaming", policy_filters),
        ("search", search),
        ("search with some of the words", search_any),
        ("search with common words", search_any_common),
        ("order of common words", search_any_order),
        ("questions", questions),
        ("openings", openings),
        ("expiry", expiry),
        ("events", events),
        ("versions", versions),
        ("shares", shares),
    ];
    for (name, f) in checks {
        println!("store_contract: {name}");
        f(make().as_ref());
    }
}

fn live(s: &dyn MetadataStore, c: &CallerContext, u: &Uri) -> Option<Document> {
    s.get_by_uri(c, u, T0).expect("lookup").document()
}

fn optimistic_lock(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Shared);
    a.save(s).unwrap();
    let (b, c) = (a.next(), a.next());
    b.save(s).unwrap();
    let current = Some(b.doc.current_version_id.clone());
    assert_eq!(c.save(s), Err(StoreError::Conflict { current: current.clone() }));
    assert_eq!(a.delete(s), Err(StoreError::Conflict { current }));
    assert_eq!(live(s, &person("user:jf"), &a.doc.uri), Some(b.doc.clone()), "the loser changed nothing");
    assert!(matches!(a.save(s), Err(StoreError::Conflict { .. })), "creating it again");
    let ghost = item("acme", "g.md", "user:jf", Visibility::Shared).next();
    assert_eq!(ghost.save(s), Err(StoreError::Conflict { current: None }));
}

fn path_uniqueness(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Shared);
    a.save(s).unwrap();
    assert_eq!(item("acme", "a.md", "user:al", Visibility::Shared).save(s), Err(StoreError::PathTaken));
    item("personal", "a.md", "user:al", Visibility::Shared).save(s).unwrap();
    // Private and scoped paths never collide across owners, so nothing can be probed.
    for v in [Visibility::Private, Visibility::Scoped] {
        for o in ["user:jf", "user:al"] {
            item("acme", "a.md", o, v).save(s).unwrap();
            assert_eq!(item("acme", "a.md", o, v).save(s), Err(StoreError::PathTaken));
        }
    }
    a.delete(s).unwrap();
    assert_eq!(live(s, &person("user:jf"), &a.doc.uri), None);
    item("acme", "a.md", "user:al", Visibility::Shared).save(s).unwrap();
}

fn round_trip(s: &dyn MetadataStore) {
    let mut a = item("acme", "p/é.md", "user:jf", Visibility::Scoped);
    a.doc.project = Some("alpha".into());
    a.doc.display_path = Some("P/É.md".into());
    a.doc.mime_type = Some("text/markdown".into());
    a.doc.template_version = Some(3);
    a.doc.tier = Tier::Canonical;
    a.doc.owner_agents_allowed = true;
    a.doc.model_policy = ModelPolicy::ApprovedCloud;
    a.doc.no_dream = true;
    a.doc.source_trust = SourceTrust::Mixed;
    a.doc.status = DocStatus::Superseded;
    a.doc.superseded_by = Some(Uri::new("acme", "note", id()).unwrap());
    a.doc.review_by = Some("2027-01-31".into());
    a.doc.last_verified_at = Some("2026-12-01".into());
    a.doc.pinned = true;
    a.doc.legal_hold = true;
    a.doc.upstream_acl_json = Some(r#"{"a":1}"#.into());
    a.doc.has_conditionals = true;
    a.doc.origin_pack = Some("base".into());
    a.doc.origin_sha256 = Some("a".repeat(64));
    a.doc.expires_at = Some(Timestamp(T0.0 + 123));
    a.doc.updated_at = Timestamp(T0.0 + 7);
    a.save(s).unwrap();
    let c = person("user:jf");
    assert_eq!(live(s, &c, &a.doc.uri), Some(a.doc.clone()));
    assert_eq!(s.get_by_path(&c, "acme", "p/é.md", T0).unwrap(), Some(a.doc));
}

fn aliases(s: &dyn MetadataStore) {
    let c = person("user:jf");
    let a = item("personal", "p.md", "user:jf", Visibility::Shared).quad("s", "scr:x", "v", "");
    a.save(s).unwrap();
    let b = a.moved("acme", "skill", "skills/p.md");
    b.save(s).unwrap();
    let d = b.moved("acme", "rule", "rules/p.md");
    d.save(s).unwrap();
    assert_eq!(a.doc.uri.ulid(), d.doc.uri.ulid());
    for old in [&a, &b] {
        assert_eq!(s.get_by_uri(&c, &old.doc.uri, T0).unwrap(), UriLookup::Aliased(Box::new(d.doc.clone())));
    }
    assert_eq!(s.get_by_uri(&c, &d.doc.uri, T0).unwrap(), UriLookup::Live(Box::new(d.doc.clone())));
    let q = s.query_quads(&c, &QuadFilter::default(), T0).unwrap();
    assert_eq!((q.len(), &q[0].source_uri, q[0].domain.as_str()), (1, &d.doc.uri, "acme"));
    assert_eq!(s.versions(&person("user:jf"), &d.doc.uri).unwrap().len(), 3, "history moves along");
    // Going back makes the first address current again instead of forming a loop.
    let e = d.moved("personal", "note", "p.md");
    assert_eq!(e.doc.uri, a.doc.uri);
    e.save(s).unwrap();
    assert!(matches!(s.get_by_uri(&c, &a.doc.uri, T0).unwrap(), UriLookup::Live(_)));
    assert!(matches!(s.get_by_uri(&c, &b.doc.uri, T0).unwrap(), UriLookup::Aliased(_)));
    // An address that redirects cannot be given to a new document.
    let mut squat = item("acme", "z.md", "user:al", Visibility::Shared);
    squat.doc.uri = b.doc.uri.clone();
    assert_eq!(squat.save(s), Err(StoreError::PathTaken));
}

fn quads(s: &dyn MetadataStore) {
    let c = person("user:jf");
    let big = "x".repeat(5000);
    let a = item("acme", "a.md", "user:jf", Visibility::Shared).quad("s", "scr:p", "o", "").quad("s", "scr:p", "o", "").quad(
        "third",
        "scr:says",
        &big,
        "xsd:string",
    );
    a.save(s).unwrap();
    let b = item("acme", "b.md", "user:jf", Visibility::Shared).quad("s", "scr:p", "o", "");
    b.save(s).unwrap();
    let p = item("acme", "p.md", "user:al", Visibility::Private).quad("s", "scr:p", "hidden", "");
    p.save(s).unwrap();
    let get = |f: QuadFilter| s.query_quads(&c, &f, T0).unwrap();
    let on = |pred: &str| QuadFilter { predicate: Some(pred.into()), ..Default::default() };
    assert_eq!(get(on("scr:p")).len(), 2, "the same statement from two sources counts twice, a repeat once");
    assert_eq!(get(on("scr:says"))[0].object_value, big);
    assert_eq!(s.query_quads(&person("user:al"), &on("scr:p"), T0).unwrap().len(), 3);
    let mut a2 = a.next();
    a2.derived.quads.clear();
    a2.save(s).unwrap();
    assert_eq!(get(QuadFilter::default()).len(), 1, "a new version replaces its statements");
    b.delete(s).unwrap();
    assert!(get(QuadFilter::default()).is_empty());
}

fn visibility(s: &dyn MetadataStore) {
    let (jf, mut al) = (person("user:jf"), person("user:al"));
    let p = item("acme", "p.md", "user:jf", Visibility::Private).text("walrus");
    p.save(s).unwrap();
    let mut g = item("acme", "g.md", "user:jf", Visibility::Scoped);
    g.grants = Some(vec![DocumentGrant { grantee_kind: GranteeKind::Group, grantee_id: "eng".into(), can_write: false }]);
    g.save(s).unwrap();
    let all = SliceFilter::default();
    assert_eq!(s.query_slice(&jf, &all, T0).unwrap().len(), 2);
    assert!(s.query_slice(&al, &all, T0).unwrap().is_empty());
    assert_eq!(s.get_by_uri(&al, &p.doc.uri, T0).unwrap(), UriLookup::NotFound);
    assert_eq!(s.get_by_path(&al, "acme", "p.md", T0).unwrap(), None);
    assert!(!s.exists_scoped(&al, &p.doc.blob_sha256, T0).unwrap());
    assert!(s.exists_scoped(&jf, &p.doc.blob_sha256, T0).unwrap());
    al.groups.insert("eng".into());
    assert_eq!(s.query_slice(&al, &all, T0).unwrap(), std::slice::from_ref(&g.doc));
    assert_eq!(s.grants(&jf, &g.doc.uri).unwrap().len(), 1);
    let mut g2 = g.next();
    g2.grants = None;
    g2.save(s).unwrap();
    assert_eq!(s.query_slice(&al, &all, T0).unwrap().len(), 1, "grants stay when a save does not mention them");
    let mut out = person("user:jf");
    out.domains = Scope::only(["personal"]);
    assert!(s.query_slice(&out, &all, T0).unwrap().is_empty());
}

fn policy_filters(s: &dyn MetadataStore) {
    for (path, m, no_dream) in [
        ("none.md", ModelPolicy::None, false),
        ("local.md", ModelPolicy::LocalOnly, false),
        ("cloud.md", ModelPolicy::ApprovedCloud, false),
        ("quiet.md", ModelPolicy::ApprovedCloud, true),
    ] {
        let mut i = item("acme", path, "user:jf", Visibility::Shared);
        i.doc.model_policy = m;
        i.doc.no_dream = no_dream;
        i.save(s).unwrap();
    }
    let paths = |c: &CallerContext| -> Vec<String> { s.query_slice(c, &SliceFilter::default(), T0).unwrap().into_iter().map(|d| d.path).collect() };
    let mut c = person("user:al");
    assert_eq!(paths(&c).len(), 4);
    c.model_policy_floor = ModelPolicy::ApprovedCloud;
    assert_eq!(paths(&c), ["cloud.md", "quiet.md"]);
    c.is_dreaming = true;
    assert_eq!(paths(&c), ["cloud.md"]);
    let mut a = person("agent:x");
    a.kind = PrincipalKind::Agent;
    assert_eq!(paths(&a), ["cloud.md", "local.md", "quiet.md"]);
}

fn search(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Shared).text("The quick brown fox");
    a.save(s).unwrap();
    item("acme", "b.md", "user:jf", Visibility::Private).text("a private quick fox").save(s).unwrap();
    let find = |c: &str, t: &str| -> Vec<String> {
        let q = SearchQuery { text: t.into(), domain: None, project: None, doc_type: None, tier: None, limit: 10, any_word: false };
        let mut v: Vec<String> = s.search(&person(c), &q, T0).unwrap().into_iter().map(|h| h.doc.path).collect();
        v.sort();
        v
    };
    assert_eq!(find("user:jf", "quick fox"), ["a.md", "b.md"]);
    assert_eq!(find("user:al", "quick"), ["a.md"]);
    assert!(find("user:jf", "quick zebra").is_empty());
    for hostile in ["\"", "a* OR b", "NEAR(", "-", "uri:x", "' & | ! ( ) :*", ""] {
        find("user:jf", hostile);
    }
    a.next().text("lazy dog").save(s).unwrap();
    assert!(find("user:al", "quick").is_empty());
    assert_eq!(find("user:al", "lazy"), ["a.md"]);
}

fn any(s: &dyn MetadataStore, who: &str, text: &str, limit: usize) -> Vec<String> {
    let q = SearchQuery { text: text.into(), domain: None, project: None, doc_type: None, tier: None, limit, any_word: true };
    s.search(&person(who), &q, T0).unwrap().into_iter().map(|h| h.doc.path).collect()
}

fn search_any(s: &dyn MetadataStore) {
    for (path, visibility, text) in [
        ("both.md", Visibility::Shared, "the pelican meets a walrus"),
        ("one.md", Visibility::Shared, "the pelican rests"),
        ("mine.md", Visibility::Private, "the pelican and the walrus hide"),
        ("none.md", Visibility::Shared, "the weather"),
        ("other.md", Visibility::Shared, "the train"),
        ("last.md", Visibility::Shared, "the bridge"),
    ] {
        item("acme", path, "user:jf", visibility).text(text).save(s).unwrap();
    }
    assert_eq!(any(s, "user:al", "why did pelican and walrus", 10)[..2], ["both.md", "one.md"], "more of the words come first");
    assert!(any(s, "user:jf", "walrus or pelican", 10).contains(&"mine.md".to_owned()));
    assert!(!any(s, "user:al", "walrus or pelican", 10).contains(&"mine.md".to_owned()), "nobody finds what they cannot read");
    assert_eq!(any(s, "user:al", "which pelican walr", 1), ["both.md"], "the last word may be a beginning");
    assert!(any(s, "user:al", "zebra unicorn", 10).is_empty());
    for hostile in ["\"", "a* OR b", "NEAR(", "' & | ! ( ) :*", "{}\\", ""] {
        any(s, "user:jf", hostile, 10);
    }
}

/// A common word still finds its documents beside a rare one, also when the rare one is
/// only found outside the filter.
fn search_any_common(s: &dyn MetadataStore) {
    for (path, project, text) in [
        ("a.md", "web", "server one"),
        ("b.md", "web", "server two"),
        ("c.md", "ops", "server room"),
        ("d.md", "web", "a walrus"),
        ("e.md", "web", "server five"),
    ] {
        let mut i = item("acme", path, "user:jf", Visibility::Shared).text(text);
        i.doc.project = Some(project.into());
        i.save(s).unwrap();
    }
    let find = |project: Option<&str>, limit| -> Vec<String> {
        let q = SearchQuery { text: "server walrus".into(), domain: None, project: project.map(Into::into), doc_type: None, tier: None, limit, any_word: true };
        s.search(&person("user:jf"), &q, T0).unwrap().into_iter().map(|h| h.doc.path).collect()
    };
    let all = find(None, 10);
    assert!(all.len() == 5 && all[0] == "d.md", "{all:?}");
    assert_eq!((find(None, 1), find(None, 3).len()), (vec!["d.md".to_owned()], 3));
    assert_eq!(find(Some("ops"), 10), ["c.md"]);
}

/// With only common words to go by, the documents that have the most of them come first. And
/// they decide between documents that have the same rare word.
fn search_any_order(s: &dyn MetadataStore) {
    let common = ["server", "folder", "agent"];
    let mut whole = Vec::new();
    for n in 0..90_usize {
        // Each word is in about 60 of 100 documents, one to four times.
        let times: Vec<usize> = (1..4).map(|w| if (n * (2 * w + 5) + w * 3) % 10 < 6 { 1 + (n * w) % 4 } else { 0 }).collect();
        let mut text: Vec<&str> = common.iter().zip(&times).flat_map(|(w, t)| vec![*w; *t]).collect();
        text.resize(12, "x");
        let all = times.iter().all(|t| *t > 0);
        // Ten documents have the rare word, some of them with all the common ones.
        if n % 9 == 0 {
            text.push("walrus");
        }
        whole.push(all);
        item("acme", &format!("{n}.md"), "user:jf", Visibility::Shared).text(&text.join(" ")).save(s).unwrap();
    }
    let number = |p: &String| p.trim_end_matches(".md").parse::<usize>().unwrap();
    let best = any(s, "user:jf", "server folder agent mistyped", 10);
    assert!(best.len() == 10 && best.iter().all(|p| whole[number(p)]), "{best:?}");
    let rare = any(s, "user:jf", "server folder agent walrus", 10);
    assert!(rare.iter().all(|p| number(p) % 9 == 0), "the rare word decides first: {rare:?}");
    assert!(whole[number(&rare[0])], "then the common ones: {rare:?}");
}

/// Plain questions about the documentation of this repository, with the heading of the
/// section that answers each one.
const QUESTIONS: &[(&str, &[&str])] = &[
    ("how do I get back a document that somebody deleted", &["One document"]),
    ("what should we back up every night", &["What to keep"]),
    ("what do I do when a signing key was stolen", &["If a key leaks"]),
    ("can a document be removed forever including the backups", &["Erasing for good"]),
    ("how do people log in with google", &["Sign-in services"]),
    ("which ports or software do I need to install the server", &["Install on one machine"]),
    ("why are two files with the same name on google drive a problem", &["Problems"]),
    ("how do I connect my folder to dropbox without the desktop program", &["Set up", "Remotes through rclone"]),
    ("what happens when most files are missing on the remote", &["What it does", "Local mode"]),
    ("how is an existing folder moved to the server", &["A synced folder moves in"]),
    ("who can see something after I share it with a link", &["Sharing"]),
    ("does a valid signature make an imported document trusted", &["Transfers and bundles"]),
    ("is a validator safe to run with untrusted code", &["Validators"]),
    ("can a pack add new people or agents", &["Packs"]),
    ("how do I check that nothing is missing in the storage", &["Check"]),
    ("which storage services were never tested for real", &["Not verified"]),
];

/// FR-11: a question finds its answer, although few answers repeat all of its words.
fn questions(s: &dyn MetadataStore) {
    let docs = [
        include_str!("../../../docs/server.md"),
        include_str!("../../../docs/runbook.md"),
        include_str!("../../../docs/rclone.md"),
        include_str!("../../../docs/decisions.md"),
        include_str!("../../../docs/status.md"),
    ];
    let mut names = Vec::new();
    for section in docs.iter().flat_map(|d| d.split("\n## ").skip(1)) {
        let (title, body) = section.split_once('\n').unwrap();
        let mut i = item("acme", &format!("{}.md", names.len()), "user:jf", Visibility::Shared).text(body);
        i.derived.title = title.into();
        i.save(s).unwrap();
        names.push(title);
    }
    let mut found = 0;
    for (q, answers) in QUESTIONS {
        assert!(answers.iter().all(|a| names.contains(a)), "a section was renamed: {answers:?}");
        let hits: Vec<&str> = any(s, "user:jf", q, 5).iter().map(|p| names[p.trim_end_matches(".md").parse::<usize>().unwrap()]).collect();
        let ok = hits.iter().any(|h| answers.contains(h));
        println!("{} {q}: {hits:?}", if ok { "found " } else { "missed" });
        found += usize::from(ok);
    }
    println!("{found} of {} answered in {} sections", QUESTIONS.len(), names.len());
    assert!(found >= 13, "only {found} of {} questions found their answer", QUESTIONS.len());
}

fn openings(s: &dyn MetadataStore) {
    let mut a = item("acme", "a.md", "user:jf", Visibility::Shared).text(&"é".repeat(5000));
    a.derived.title = "Bridge".into();
    a.save(s).unwrap();
    let b = item("acme", "b.md", "user:jf", Visibility::Private).text("a secret");
    b.save(s).unwrap();
    let all = [a.doc.uri.to_string(), b.doc.uri.to_string()].into();
    let seen = s.openings(&person("user:al"), &all, T0).unwrap();
    assert_eq!(seen.len(), 1, "only what the caller may read");
    let o = &seen[&a.doc.uri.to_string()];
    assert!(o.title == "Bridge" && o.text.starts_with("éé") && o.text.chars().count() < 1000);
    assert_eq!(s.openings(&person("user:jf"), &all, T0).unwrap().len(), 2);
    assert!(s.openings(&person("user:jf"), &Default::default(), T0).unwrap().is_empty());
}

fn expiry(s: &dyn MetadataStore) {
    let c = person("user:jf");
    let later = Timestamp(T0.0 + 10);
    let make = |path: &str| {
        let mut i = item("acme", path, "user:jf", Visibility::Shared);
        i.doc.expires_at = Some(later);
        i
    };
    let stone = |i: &Item, reason| DocumentTombstone {
        uri: i.doc.uri.clone(),
        domain: "acme".into(),
        doc_type: "note".into(),
        title: Some("T".into()),
        author_id: Some("user:jf".into()),
        act_as_id: None,
        last_version_id: Some(i.doc.current_version_id.clone()),
        last_blob_sha256: Some(i.doc.blob_sha256.clone()),
        summary_hint: None,
        reason,
        created_at: later,
        expired_at: later,
    };
    let reap = |i: &Item, now, t: Option<&DocumentTombstone>| s.expire_cas(&i.doc.uri, &i.doc.current_version_id, now, t, &i.event(EventType::Expire)).unwrap();
    let a = make("a.md");
    a.save(s).unwrap();
    assert!(!reap(&a, T0, None), "too early");
    let b = a.next();
    b.save(s).unwrap();
    assert!(!reap(&a, later, None), "the edit wins");
    assert!(reap(&b, later, Some(&stone(&b, TombstoneReason::TtlExpired))));
    match s.get_by_uri(&c, &a.doc.uri, T0).unwrap() {
        UriLookup::Tombstoned(t) => assert_eq!(t.title.as_deref(), Some("T")),
        x => panic!("{x:?}"),
    }
    let mut again = item("acme", "z.md", "user:jf", Visibility::Shared);
    again.doc.uri = a.doc.uri.clone();
    assert_eq!(again.save(s), Err(StoreError::PathTaken), "an ended address is not reused");
    for hold in [true, false] {
        let mut p = make(if hold { "h.md" } else { "p.md" });
        p.doc.legal_hold = hold;
        p.doc.pinned = !hold;
        p.save(s).unwrap();
        assert!(!reap(&p, later, None));
    }
    let h = make("purged.md");
    h.save(s).unwrap();
    assert!(reap(&h, later, Some(&stone(&h, TombstoneReason::HardPurged))));
    match s.get_by_uri(&c, &h.doc.uri, T0).unwrap() {
        UriLookup::Tombstoned(t) => {
            assert!(t.title.is_none() && t.author_id.is_none() && t.last_blob_sha256.is_none() && t.last_version_id.is_none());
        }
        x => panic!("{x:?}"),
    }
    // Alias to tombstone survives.
    let m = make("m.md");
    m.save(s).unwrap();
    let n = m.moved("acme", "skill", "m2.md");
    n.save(s).unwrap();
    assert!(reap(&n, later, Some(&stone(&n, TombstoneReason::TtlExpired))));
    assert!(matches!(s.get_by_uri(&c, &m.doc.uri, T0).unwrap(), UriLookup::Tombstoned(_)));
}

fn events(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Shared);
    let first = a.save(s).unwrap();
    let p = item("acme", "p.md", "user:jf", Visibility::Private);
    p.save(s).unwrap();
    let b = a.next();
    assert!(b.save(s).unwrap() > first);
    let stale = a.next();
    assert!(stale.save(s).is_err());
    b.delete(s).unwrap();
    let list = |who: &str, dom: &[String], since| -> Vec<EventType> {
        s.list_events_since(&person(who), dom, since, T0).unwrap().into_iter().map(|e| e.1.event_type).collect()
    };
    use EventType::*;
    assert_eq!(list("user:jf", &[], 0), [Upsert, Upsert, Upsert, Delete], "a failed save leaves no event");
    assert_eq!(list("user:al", &[], 0), [Upsert, Upsert, Delete], "private activity stays private");
    assert_eq!(list("user:al", &[], first), [Upsert, Delete]);
    assert!(list("user:jf", &["personal".into()], 0).is_empty());
}

/// People share what is theirs without a special right, and revoking removes access.
fn shares(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Private);
    a.save(s).unwrap();
    let mut owner = person("user:jf");
    owner.capabilities.remove(&Capability::DocChangeVisibility);
    let share = |with, id: &str, can_write, via: &str| Share { with, id: id.into(), can_write, via: via.into(), shared_by: "user:jf".into(), shared_at: T0 };
    let decide = |c: &CallerContext, from: &Item, list: &[Share]| {
        let mut n = from.next();
        let (visibility, grants) = Share::effect(list);
        n.doc.visibility = visibility;
        let mut v = n.version();
        v.author_id.clone_from(&c.principal_id);
        let mut event = n.event(EventType::Upsert);
        event.visibility = visibility;
        let commit = AtomicCommit {
            doc: &n.doc,
            version: &v,
            derived: &n.derived,
            alias: None,
            expected_version_id: n.parent.as_deref(),
            grants: Some(&grants),
            shares: Some(list),
            event: &event,
        };
        s.commit_atomic(c, &commit).map(|_| n)
    };
    let (al, bo) = (person("user:al"), person("user:bo"));
    let sees = |c: &CallerContext| live(s, c, &a.doc.uri).is_some();

    let two = [share(ShareWith::Principal, "user:al", true, ""), share(ShareWith::Principal, "user:al", false, "acme/x/")];
    let b = decide(&owner, &a, &two).unwrap();
    assert!(sees(&al) && !sees(&bo));
    assert_eq!(s.shares(&owner, &a.doc.uri).unwrap(), two);
    let grant = DocumentGrant { grantee_kind: GranteeKind::Principal, grantee_id: "user:al".into(), can_write: true };
    assert_eq!(s.grants(&owner, &a.doc.uri).unwrap(), [grant], "two shares with one person are one grant");
    let mut reader = al.clone();
    reader.capabilities.remove(&Capability::DocChangeVisibility);
    assert!(s.shares(&reader, &a.doc.uri).unwrap().is_empty(), "how it is shared is the owner's business");
    let c = decide(&owner, &b, &[two[1].clone(), share(ShareWith::Everyone, "*", false, "")]).unwrap();
    assert!(sees(&al) && sees(&bo));
    let d = decide(&owner, &c, &two[1..]).unwrap();
    assert!(sees(&al) && !sees(&bo));
    decide(&owner, &d, &[]).unwrap();
    assert!(!sees(&al) && sees(&owner) && s.shares(&owner, &a.doc.uri).unwrap().is_empty() && s.grants(&owner, &a.doc.uri).unwrap().is_empty());
}

fn versions(s: &dyn MetadataStore) {
    let a = item("acme", "a.md", "user:jf", Visibility::Shared);
    a.save(s).unwrap();
    let b = a.next();
    b.save(s).unwrap();
    let mut c = b.next();
    let mut v = c.version();
    v.act_as_id = Some("user:jf".into());
    v.act_chain = vec!["user:jf".into()];
    v.delegation_depth = 1;
    c.doc.updated_at = v.created_at;
    s.commit_atomic(
        &person("user:jf"),
        &AtomicCommit {
            doc: &c.doc,
            version: &v,
            derived: &c.derived,
            alias: None,
            expected_version_id: c.parent.as_deref(),
            grants: None,
            shares: None,
            event: &c.event(EventType::Upsert),
        },
    )
    .unwrap();
    assert_eq!(s.versions(&person("user:jf"), &a.doc.uri).unwrap(), [a.version(), b.version(), v]);
}
