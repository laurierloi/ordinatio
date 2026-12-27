use ordinatio_contract::{T0, id, person, store_contract};
use ordinatio_core::*;
use ordinatio_store::*;
use std::fs;
use std::path::PathBuf;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ord-store-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn sqlite_passes_the_store_contract() {
    store_contract(&|| Box::new(SqliteStore::in_memory().unwrap()));
}

#[test]
fn blobs_are_verified_and_confined() {
    let d = temp("blobs");
    let b = LocalBlobs::new(&d);
    let sha = b.put(b"hello").unwrap();
    assert_eq!(b.put(b"hello").unwrap(), sha);
    assert_eq!(b.get(&sha).unwrap().unwrap(), b"hello");
    assert_eq!(b.list().unwrap(), std::slice::from_ref(&sha));
    fs::write(d.join("sha256").join(&sha[..2]).join(&sha), b"tampered").unwrap();
    assert!(matches!(b.get(&sha), Err(StoreError::Corrupt(_))));
    b.put(b"hello").unwrap();
    assert!(b.get(&sha).is_ok(), "storing it again repairs it");
    assert!(b.get("../../../etc/passwd").is_err());
    assert_eq!(b.get(&"0".repeat(64)).unwrap(), None);
    fs::remove_dir_all(d).unwrap();
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn upsert(machine: &str, ts: i64, uri: &Uri, path: &str, parent: Option<&str>, sha: &str) -> UpsertRecord {
    UpsertRecord {
        event_id: id().to_string(),
        ts: Timestamp(ts),
        machine: machine.into(),
        event: EventType::Upsert,
        uri: uri.clone(),
        domain: uri.domain().into(),
        project: None,
        path: path.into(),
        display_path: None,
        doc_type: uri.doc_type().into(),
        mime_type: None,
        size_bytes: None,
        template_version: None,
        tier: Tier::Working,
        visibility: Visibility::Shared,
        owner_id: "user:jf".into(),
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
        version_id: id().to_string(),
        parent_version_id: parent.map(str::to_owned),
        merges: vec![],
        fork: false,
        sha256: sha.into(),
        has_conditionals: false,
        origin_pack: None,
        origin_sha256: None,
        expires_at: None,
        deleted_at: None,
        author_id: format!("user:{machine}"),
        act_as_id: None,
        act_chain: vec![],
        delegation_depth: 0,
        grants: vec![],
        attested_by: None,
        shares: vec![],
        access_at: Some(Timestamp(ts)),
        access_only: false,
    }
}

fn derive(r: &UpsertRecord, b: &[u8]) -> Derived {
    let t = String::from_utf8_lossy(b).into_owned();
    Derived {
        quads: vec![RdfQuad {
            domain: r.domain.clone(),
            subject: r.uri.to_string(),
            predicate: "scr:text".into(),
            object_value: t.clone(),
            object_kind: ObjectKind::Literal,
            datatype: String::new(),
            source_uri: r.uri.clone(),
        }],
        fts_unconditional_text: Some(t),
        ..Default::default()
    }
}

fn apply(s: &SqliteStore, r: &[JournalRecord]) {
    let blob = |h: &str| Some(h.as_bytes().to_vec());
    s.apply(r, &[], &Derive { blob: &blob, derive: &derive }).unwrap();
}

/// T4-09: any order and any batching of three machines' records gives one state.
#[test]
fn replay_is_independent_of_order() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for round in 0..250 {
        let mut recs: Vec<JournalRecord> = Vec::new();
        let mut heads: Vec<UpsertRecord> = Vec::new();
        for step in 0..r.below(40) + 5 {
            let m = ["a", "b", "c"][r.below(3)];
            // Clocks disagree by several steps.
            let ts = T0.0 + ((step + r.below(20)) / 8) as i64; // Coarse, so ties are common.
            let sha = sha256::sha256_hex(&[r.below(6) as u8]);
            let path = format!("p{}.md", r.below(4));
            if heads.is_empty() || r.below(4) == 0 {
                let u = Uri::new("d", "t", id()).unwrap();
                let x = upsert(m, ts, &u, &path, None, &sha);
                recs.push(JournalRecord::Upsert(Box::new(x.clone())));
                heads.push(x);
                continue;
            }
            let i = r.below(heads.len());
            let base = heads[i].clone();
            let mut x = upsert(m, ts, &base.uri, &base.path, Some(&base.version_id), &sha);
            match r.below(8) {
                0 => {
                    x.deleted_at = Some(Timestamp(ts));
                    x.event = EventType::Delete;
                }
                1 => x.path = path,
                2 => {
                    let t = ["t", "u"][r.below(2)];
                    x.uri = base.uri.relocated("d", t).unwrap();
                    x.doc_type = t.into();
                    recs.push(JournalRecord::Alias(AliasRecord {
                        event_id: id().to_string(),
                        ts: Timestamp(ts),
                        machine: m.into(),
                        alias_uri: base.uri.clone(),
                        canonical_uri: x.uri.clone(),
                        reason: AliasReason::Promotion,
                        created_by: "user:jf".into(),
                    }));
                }
                3 => {
                    let hard = r.below(3) == 0;
                    recs.push(JournalRecord::Tombstone(TombstoneRecord {
                        event_id: id().to_string(),
                        ts: Timestamp(ts),
                        machine: m.into(),
                        uri: base.uri.clone(),
                        domain: "d".into(),
                        doc_type: base.doc_type.clone(),
                        title: None,
                        author_id: None,
                        act_as_id: None,
                        summary_hint: None,
                        last_version_id: (!hard).then(|| base.version_id.clone()),
                        last_blob_sha256: None,
                        reason: if hard { TombstoneReason::HardPurged } else { TombstoneReason::TtlExpired },
                        expired_at: Timestamp(ts),
                        keep_stub: r.below(2) == 0,
                    }));
                    continue;
                }
                4 => {
                    // A merge of another branch of the same document.
                    if let Some(o) = recs.iter().rev().find_map(|q| match q {
                        JournalRecord::Upsert(u) if u.uri.ulid() == base.uri.ulid() && u.version_id != base.version_id => Some(u),
                        _ => None,
                    }) {
                        x.merges = vec![o.version_id.clone()];
                    }
                }
                _ => {}
            }
            recs.push(JournalRecord::Upsert(Box::new(x.clone())));
            // Sometimes keep the old head, so the next edit forks.
            if r.below(3) > 0 {
                heads[i] = x;
            }
        }
        // Every record survives its text form.
        for q in &recs {
            assert_eq!(JournalRecord::from_line(&q.to_line(3)).unwrap(), *q);
        }
        let full = SqliteStore::in_memory().unwrap();
        apply(&full, &recs);
        let want = full.dump().unwrap();
        for _ in 0..4 {
            let mut shuffled = recs.clone();
            for i in (1..shuffled.len()).rev() {
                shuffled.swap(i, r.below(i + 1));
            }
            let s = SqliteStore::in_memory().unwrap();
            let mut rest = &shuffled[..];
            while !rest.is_empty() {
                let n = r.below(rest.len()) + 1;
                apply(&s, &rest[..n]);
                if r.below(3) == 0 {
                    apply(&s, &rest[..n]); // Repeats change nothing.
                }
                rest = &rest[n..];
            }
            let got = s.dump().unwrap();
            if got != want {
                let diff: Vec<_> = got.lines().filter(|l| !want.contains(l)).chain(want.lines().filter(|l| !got.contains(l))).collect();
                panic!("round {round}: {}", diff.join("\n"));
            }
        }
    }
}

/// Two people share a document while a third one edits it. None of that is a conflict.
#[test]
fn several_changes_of_access_beside_an_edit() {
    let u = Uri::new("d", "t", id()).unwrap();
    let first = upsert("a", 1, &u, "a.md", None, &"0".repeat(64));
    let on_first = |m: &str, ts: i64, sha: &str| upsert(m, ts, &u, "a.md", Some(&first.version_id), &sha.repeat(64));
    let access = |m: &str, ts: i64, v: Visibility| {
        // Its text shows the new state, so it has another hash.
        let mut x = on_first(m, ts, if m == "b" { "1" } else { "2" });
        (x.access_only, x.access_at, x.visibility) = (true, Some(Timestamp(ts)), v);
        x
    };
    let (b, c) = (access("b", 3, Visibility::Private), access("c", 4, Visibility::Scoped));
    let edit = on_first("e", 2, "3");
    let run = |v: &[&UpsertRecord]| fold::fold(v.iter().map(|x| (*x).clone()).collect(), &[]);
    for order in [[&first, &b, &c, &edit], [&edit, &c, &b, &first]] {
        let f = run(&order);
        let head = f.head.unwrap();
        assert_eq!((head.version_id, head.visibility), (edit.version_id.clone(), Visibility::Scoped), "the edit, as the last decision shows it");
        assert!(f.forks.is_empty());
    }
    let f = run(&[&first, &c, &b]);
    assert_eq!((f.head.unwrap().version_id, f.forks.len()), (c.version_id.clone(), 0), "without an edit, the last one stays");
}

#[test]
fn journal_survives_cut_and_damaged_lines() {
    let d = temp("journal");
    let j = Journal::new(&d, "pc");
    let u = Uri::new("d", "t", id()).unwrap();
    let rec = |p: &str| JournalRecord::Upsert(Box::new(upsert("pc", T0.0, &u, p, None, &"0".repeat(64))));
    let end = j.append(&[rec("a.md"), rec("b.md")], 1).unwrap();
    let b = j.read_from("pc", 0).unwrap();
    assert_eq!((b.records.len(), b.end), (2, end));
    // A line cut short by a crash is not read, and the next append closes it.
    let f = d.join("pc.jsonl");
    let mut t = fs::read_to_string(&f).unwrap();
    t.push_str("{\"seq\":3,\"op\":\"ups");
    fs::write(&f, &t).unwrap();
    assert_eq!(j.read_from("pc", end).unwrap().end, end);
    j.append(&[rec("c.md")], 3).unwrap();
    let b = j.read_from("pc", end).unwrap();
    assert_eq!((b.records.len(), b.damaged.len()), (1, 1));
    // Records from elsewhere cannot name a path outside the tree.
    for bad in ["../x.md", "/etc/x", "a\\\\b", "_index.md"] {
        let line = rec("a.md").to_line(1).replace("a.md", bad);
        assert!(JournalRecord::from_line(&line).is_err(), "{bad}");
    }
    assert!(JournalRecord::from_line(&rec("a.md").to_line(1).replace(&"0".repeat(64), "../../x")).is_err());
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn reads_the_journal_lines_in_the_spec() {
    let line = r#"{"seq":1,"event_id":"01JGY8X9K2M4N5P6Q7R8S9T0V1","ts":"2026-12-24T15:30:00Z","machine":"pc-home-01","op":"upsert","uri":"scr://personal/task/01JGY8X9K2M4N5P6Q7R8S9T0V1","domain":"personal","project":"setup","path":"project/setup/tasks/setup-v0.md","display_path":"project/setup/tasks/setup-v0.md","doc_type":"task","tier":"working","visibility":"shared","owner_id":"user:jf","owner_agents_allowed":false,"model_policy":"local_only","no_dream":false,"source_trust":"human_authored","version_id":"01JGY8X9K2M4N5P6Q7R8S9T0V2","parent_version_id":null,"sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","has_conditionals":false,"origin_pack":null,"origin_sha256":null,"expires_at":null,"deleted_at":null,"author_id":"user:jf","act_as_id":null,"act_chain":[],"delegation_depth":0,"derived_from":[]}"#;
    let r = JournalRecord::from_line(line).unwrap();
    let s = SqliteStore::in_memory().unwrap();
    apply(&s, &[r]);
    let d = s.get_by_path(&person("user:jf"), "personal", "project/setup/tasks/setup-v0.md", T0).unwrap();
    assert_eq!(d.unwrap().project.as_deref(), Some("setup"));
}

#[test]
fn audit_rows_cannot_be_changed() {
    let s = SqliteStore::in_memory().unwrap();
    let e = AuditEntry { actor: "user:jf", act_as: None, action: "hard_purge", target: None, domain: None, details: "{}", at: T0 };
    s.audit(&e).unwrap();
    assert!(s.raw_execute("UPDATE data_audit_log SET actor_id = 'x'", &[]).is_err());
    assert!(s.raw_execute("DELETE FROM data_audit_log", &[]).is_err());
}

#[test]
fn merge_rules() {
    let u = Uri::new("d", "t", id()).unwrap();
    let sha = |n: u8| sha256::sha256_hex(&[n]);
    let a = upsert("a", 10, &u, "p.md", None, &sha(1));
    let b = upsert("a", 20, &u, "p.md", Some(&a.version_id), &sha(2));
    let c = upsert("b", 30, &u, "p.md", Some(&a.version_id), &sha(3));
    let f = |v: &[&UpsertRecord], t: &[TombstoneRecord]| fold::fold(v.iter().map(|x| (*x).clone()).collect(), t);
    let ids = |v: &[UpsertRecord]| v.iter().map(|x| x.version_id.clone()).collect::<Vec<_>>();

    let x = f(&[&c, &b, &a], &[]);
    assert_eq!(x.head.as_ref(), Some(&c), "the later edit is shown");
    assert_eq!(x.forks, std::slice::from_ref(&b), "and the other is kept for a decision");
    assert_eq!(x.versions, [a.clone(), b.clone(), c.clone()]);
    let mut m = upsert("a", 40, &u, "p.md", Some(&c.version_id), &sha(4));
    m.merges = vec![b.version_id.clone()];
    let x = f(&[&a, &b, &c, &m], &[]);
    assert_eq!((x.head.as_ref(), x.forks.len()), (Some(&m), 0), "a merge settles it");

    let mut copy = c.clone();
    copy.fork = true;
    assert_eq!(f(&[&a, &b, &copy], &[]).head.as_ref(), Some(&b), "a recovered copy never wins by itself");
    let mut del = c.clone();
    del.deleted_at = Some(Timestamp(30));
    let x = f(&[&a, &b, &del], &[]);
    assert_eq!((x.head.as_ref(), x.forks.len()), (Some(&b), 0), "an edit outlives a deletion");
    let mut same = c.clone();
    same.sha256 = b.sha256.clone();
    assert!(f(&[&a, &b, &same], &[]).forks.is_empty(), "equal edits do not conflict");

    let stone = |last: Option<&UpsertRecord>, ts| TombstoneRecord {
        event_id: id().to_string(),
        ts: Timestamp(ts),
        machine: "a".into(),
        uri: u.clone(),
        domain: "d".into(),
        doc_type: "t".into(),
        title: None,
        author_id: None,
        act_as_id: None,
        summary_hint: None,
        last_version_id: last.map(|x| x.version_id.clone()),
        last_blob_sha256: None,
        reason: if last.is_some() { TombstoneReason::TtlExpired } else { TombstoneReason::HardPurged },
        expired_at: Timestamp(ts),
        keep_stub: true,
    };
    let x = f(&[&a, &b], &[stone(Some(&b), 50)]);
    assert!(x.head.is_none() && x.tombstone.is_some());
    assert_eq!(f(&[&a, &b, &c], &[stone(Some(&b), 50)]).head.as_ref(), Some(&c), "an unseen edit survives expiry");
    let x = f(&[&a, &b, &c], &[stone(None, 25)]);
    assert_eq!(ids(&x.versions), ids(std::slice::from_ref(&c)), "a purge erases what came before it");
    assert!(f(&[&a, &b, &c], &[stone(None, 60)]).versions.is_empty());

    let v = u.relocated("d", "v").unwrap();
    let w = u.relocated("d", "w").unwrap();
    let al = |ts, x: &Uri, y: &Uri| AliasRecord {
        event_id: id().to_string(),
        ts: Timestamp(ts),
        machine: "a".into(),
        alias_uri: x.clone(),
        canonical_uri: y.clone(),
        reason: AliasReason::Manual,
        created_by: "user:jf".into(),
    };
    let get = |r: Vec<AliasRecord>| fold::fold_aliases(r).into_iter().map(|(a, (b, _))| (a, b)).collect::<Vec<_>>();
    let (us, vs, ws) = (u.to_string(), v.to_string(), w.to_string());
    let chain = vec![al(2, &v, &w), al(1, &u, &v)];
    assert_eq!(get(chain.clone()), [(us.clone(), ws.clone()), (vs.clone(), ws.clone())], "one hop");
    let back = [chain, vec![al(3, &w, &u)]].concat();
    assert_eq!(get(back), [(vs, us.clone()), (ws, us)], "no loop after moving back");
}

/// An index from an earlier version gets the newer log without losing its lines.
#[test]
fn old_logs_are_carried_over() {
    let f = std::env::temp_dir().join(format!("ord-old-log-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&f);
    let mut c = ordinatio_sqlite::Connection::open(&f).unwrap();
    c.exec(include_str!("../../../migrations/sqlite/0002_m3_m4_extensions.sql")).unwrap();
    c.exec("INSERT INTO data_audit_log (actor_id, action, created_at) VALUES ('user:me', 'doc_export', 'x')").unwrap();
    drop(c);
    for _ in 0..2 {
        SqliteStore::open(&f).unwrap();
    }
    let mut c = ordinatio_sqlite::Connection::open(&f).unwrap();
    c.exec("INSERT INTO data_audit_log (actor_id, action, created_at) VALUES ('user:me', 'transfer_import', 'x')").unwrap();
    assert_eq!(c.query("SELECT id FROM data_audit_log", &[]).unwrap().len(), 2);
    assert!(c.exec("DELETE FROM data_audit_log").is_err());
    drop(c);
    std::fs::remove_file(f).unwrap();
}
