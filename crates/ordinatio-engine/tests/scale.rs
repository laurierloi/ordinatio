//! T4-09 at size. `ORD_SCALE=50000 cargo test --release -p ordinatio-engine --test scale`
mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_engine::Engine;
use ordinatio_store::*;
use std::time::Instant;

#[test]
fn large_journals_replay_to_the_same_state() {
    let total: usize = std::env::var("ORD_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(3_000);
    let p = Pc::new("a");
    let mut r = Rng(42);
    let dir = p.root().join(".ordinatio/journal");
    let journals = [Journal::new(&dir, "b"), Journal::new(&dir, "c"), Journal::new(&dir, "d")];
    // One real record serves as the pattern for the others.
    p.write("work/seed.md", "seed\n");
    p.clean_sync();
    let pattern = match p.e.journal.read_from("a", 0).unwrap().records.remove(0).0 {
        JournalRecord::Upsert(u) => *u,
        x => panic!("{x:?}"),
    };
    let mut heads: Vec<UpsertRecord> = Vec::new();
    let mut out: [Vec<JournalRecord>; 3] = Default::default();
    let shas: Vec<String> = (0..50).map(|i| p.e.blobs.put(format!("---\n---\ntext {i} walrus\n").as_bytes()).unwrap()).collect();
    for step in 0..total {
        let ts = Timestamp(T0 + step as i64 * 100 + r.below(60_000) as i64); // skewed clocks
        let mut u = pattern.clone();
        let m = r.below(3);
        u.machine = ["b", "c", "d"][m].into();
        u.ts = ts;
        u.event_id = ordinatio_engine::new_id(ts).to_string();
        u.version_id = ordinatio_engine::new_id(ts).to_string();
        u.sha256 = shas[r.below(50)].clone();
        if heads.len() < 2 || r.below(12) == 0 {
            u.uri = Uri::new("work", "note", ordinatio_engine::new_id(ts)).unwrap();
            u.path = format!("bulk/n{}.md", r.below(total / 8));
            u.parent_version_id = None;
            heads.push(u.clone());
        } else {
            let i = r.below(heads.len());
            u.uri = heads[i].uri.clone();
            u.path = heads[i].path.clone();
            u.parent_version_id = Some(heads[i].version_id.clone());
            if r.below(30) > 0 {
                heads[i] = u.clone();
            }
        }
        out[m].push(JournalRecord::Upsert(Box::new(u)));
    }
    let half = |v: &[JournalRecord]| v.len() / 2;
    for (j, v) in journals.iter().zip(&out) {
        j.append(&v[..half(v)], 1).unwrap();
    }
    let open = |name: &str, snap: bool| {
        let t = Instant::now();
        let (e, notes) = Engine::reindex(config(), &p.root(), &p.dir.join(name), "a", snap).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        (e, t.elapsed())
    };
    let (first, _) = open("x", false);
    first.snapshot().unwrap();
    for (j, v) in journals.iter().zip(&out) {
        j.append(&v[half(v)..], 1).unwrap();
    }
    let (full, t_full) = open("y", false);
    let (snap, t_snap) = open("z", true);
    println!("{total} records, {} documents: full replay {t_full:?}, snapshot and rest {t_snap:?}", full.store.all_documents().unwrap().len());
    assert!(dump(&full) == dump(&snap), "a snapshot plus the rest must equal a full replay");
}
