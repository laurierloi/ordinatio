//! Several machines and a person with a phone, on one remote, through the real `rclone`.
//!
//! The remote is a folder of this computer. `hasher` puts hashes on top of it, so that
//! both ways of comparing files are tested: Google Drive tells hashes, others do not.
//! Without `rclone` the tests do nothing, unless `ORD_TEST_RCLONE` is set.

#[path = "../../ordinatio-engine/tests/common.rs"]
mod common;
use common::*;
use ordinatio_driver_rclone::{Exchange, Remote, exchange};
use ordinatio_engine::SyncReport;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Cloud {
    dir: PathBuf,
    name: String,
}

impl Cloud {
    fn new(hashes: bool) -> Option<Cloud> {
        if !Command::new("rclone").arg("version").output().is_ok_and(|o| o.status.success()) {
            assert!(std::env::var_os("ORD_TEST_RCLONE").is_none(), "rclone is not installed");
            eprintln!("skipped: rclone is not installed");
            return None;
        }
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ord-cloud-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let d = dir.display();
        let name = if hashes { format!(":hasher,remote=\"{d}\",hashes=sha256,max_age=0:") } else { d.to_string() };
        Some(Cloud { dir, name })
    }
    fn both() -> Vec<Cloud> {
        [false, true].into_iter().filter_map(Cloud::new).collect()
    }
    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.dir.join("files").join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }
    fn write(&self, rel: &str, text: &str) {
        let f = self.dir.join("files").join(rel);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, text).unwrap();
    }
    fn delete(&self, rel: &str) {
        fs::remove_file(self.dir.join("files").join(rel)).unwrap();
    }
    fn exists(&self, rel: &str) -> bool {
        self.dir.join("files").join(rel).exists()
    }
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        shown(&self.dir.join("files"))
    }
    fn join(&self, p: &Pc) -> Remote {
        Remote::set(&p.e.data, &p.e.cfg.instance_id, &self.name).unwrap()
    }
    fn go(&self, p: &Pc) -> (SyncReport, Exchange) {
        p.tick(1000);
        let r = Remote::load(&p.e.data).unwrap().unwrap_or_else(|| self.join(p));
        exchange(&p.e, &p.me(), &r, false).unwrap()
    }
    /// Exchanges and expects no problem.
    fn clean(&self, p: &Pc) -> (SyncReport, Exchange) {
        let (s, x) = self.go(p);
        assert!(s.errors.is_empty() && x.errors.is_empty() && s.waiting.is_empty(), "{:?} {:?} {:?}", s.errors, x.errors, s.waiting);
        (s, x)
    }
}

impl Drop for Cloud {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The documents of a `files/` folder, without generated notes.
fn shown(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    if !dir.is_dir() {
        return BTreeMap::new();
    }
    tree(dir).into_iter().filter(|(k, _)| !k.contains(".conflict.") && !k.starts_with("_errors/")).collect()
}

fn local(p: &Pc) -> BTreeMap<String, Vec<u8>> {
    shown(&p.root().join("files"))
}

#[test]
fn documents_travel_with_their_history() {
    for c in Cloud::both() {
        let (a, b) = (Pc::new("a"), Pc::new("b"));
        fs::write(c.dir.join("holiday.jpg"), "not ours").unwrap();
        a.write("work/Plan.md", "one\n");
        a.write("work/pic.png", "pixels");
        assert_eq!(c.clean(&a).1.sent.len(), 2);
        c.clean(&b);
        assert_eq!(local(&a), local(&b));
        assert_eq!(local(&a), c.files());
        assert_eq!(a.doc("work/plan.md"), b.doc("work/plan.md"));

        b.write("work/Plan.md", &format!("{}two\n", b.read("work/Plan.md")));
        c.clean(&b);
        c.clean(&a);
        assert!(a.read("work/Plan.md").contains("two") && a.versions("work/plan.md") == 2);

        a.rename("work/Plan.md", "work/deep/New.md");
        a.delete("work/pic.png");
        c.clean(&a);
        assert!(!c.exists("work/Plan.md") && c.exists("work/deep/New.md") && !c.exists("work/pic.png"));
        c.clean(&b);
        assert_eq!(local(&a), local(&b));
        assert_eq!(b.versions("work/deep/new.md"), 3);

        // Once the storage has shown what it holds, nothing more is copied.
        c.clean(&a);
        c.clean(&b);
        for p in [&a, &b] {
            assert!(c.clean(p).1.is_quiet());
            p.check();
        }
        assert_eq!(fs::read_to_string(c.dir.join("holiday.jpg")).unwrap(), "not ours");
    }
}

#[test]
fn edits_on_the_remote_come_in() {
    for c in Cloud::both() {
        let (a, b) = (Pc::new("a"), Pc::new("b"));
        for n in ["edit", "move", "delete", "clash", "gone"] {
            a.write(&format!("work/{n}.md"), &format!("{n}\n"));
        }
        for p in [&a, &b, &a] {
            c.clean(p);
        }
        let more = |n: &str, t: &str| c.write(n, &format!("{}{t}\n", c.read(n)));
        more("work/edit.md", "phone");
        c.write("work/new.md", "from the phone\n");
        let text = c.read("work/move.md");
        c.delete("work/move.md");
        c.write("work/moved.md", &text);
        c.delete("work/delete.md");
        // Changed on both sides.
        more("work/clash.md", "phone");
        a.write("work/clash.md", &format!("{}desk\n", a.read("work/clash.md")));
        // Deleted there, but edited here.
        c.delete("work/gone.md");
        a.write("work/gone.md", &format!("{}still needed\n", a.read("work/gone.md")));

        let (s, x) = c.clean(&a);
        assert_eq!(x.fetched, ["work/clash.md", "work/edit.md", "work/moved.md", "work/new.md"]);
        assert_eq!(x.removed, ["work/delete.md", "work/move.md"]);
        assert_eq!(s.conflicts, ["work/clash.md"]);
        assert!(a.read("work/clash.md").contains("desk") && a.versions("work/clash.md") == 3);
        assert!(a.read("work/edit.md").contains("phone") && a.versions("work/edit.md") == 2);
        assert_eq!(a.versions("work/moved.md"), 2, "a moved file keeps its history");
        assert!(!a.exists("work/delete.md") && !a.exists("work/move.md"));
        assert!(c.read("work/gone.md").contains("still needed"));
        assert!(c.read("work/new.md").starts_with("---"), "it got its address, which goes back");

        c.clean(&b);
        c.clean(&a);
        assert_eq!(local(&a), local(&b));
        assert_eq!(local(&a), c.files());
        a.check();
        b.check();
    }
}

#[test]
fn what_looks_wrong_is_not_carried_out() {
    for c in Cloud::both() {
        let a = Pc::new("a");
        for n in 0..12 {
            a.write(&format!("work/n{n}.md"), "text\n");
        }
        c.clean(&a);
        c.clean(&a);
        let before = local(&a);

        // The visible files are gone. This stays so until someone confirms it.
        fs::rename(c.dir.join("files"), c.dir.join("elsewhere")).unwrap();
        for _ in 0..2 {
            let (_, x) = c.go(&a);
            assert!(x.errors.len() == 12 && x.errors[0].1.code == "ManyFilesMissing" && x.sent.is_empty());
            assert_eq!(local(&a), before);
        }
        fs::rename(c.dir.join("elsewhere"), c.dir.join("files")).unwrap();
        c.clean(&a);

        // A file with a password is not stored, and does not leave this machine.
        a.write("work/n1.md", &format!("{}key AKIAIOSFODNN7EXAMPLE and -----BEGIN RSA PRIVATE KEY-----\n", a.read("work/n1.md")));
        let (s, _) = c.go(&a);
        assert!(!s.errors.is_empty() && !c.read("work/n1.md").contains("PRIVATE KEY"));
        a.write("work/n1.md", std::str::from_utf8(&before["work/n1.md"]).unwrap());

        // Names that lead elsewhere, or that no document can have.
        c.write("nowhere/x.md", "x\n");
        c.write("work/_index.md", "x\n");
        let (_, x) = c.go(&a);
        assert_eq!(x.errors.iter().map(|e| e.1.code.as_str()).collect::<Vec<_>>(), ["UnknownDomain"]);
        fs::remove_dir_all(c.dir.join("files/nowhere")).unwrap();

        // The whole folder is gone.
        fs::rename(&c.dir, c.dir.with_extension("moved")).unwrap();
        let r = Remote::load(&a.e.data).unwrap().unwrap();
        assert_eq!(exchange(&a.e, &a.me(), &r, true).unwrap_err().code, "RemoteGone");
        assert_eq!(local(&a), before);
        fs::rename(c.dir.with_extension("moved"), &c.dir).unwrap();
        c.clean(&a);
        assert_eq!(local(&a), before);
        a.check();
    }
}

#[test]
fn journals_only_grow() {
    for c in Cloud::both() {
        let (a, b) = (Pc::new("a"), Pc::new("b"));
        a.write("work/x.md", "x\n");
        c.clean(&a);
        c.clean(&b);
        // The remote went back to an older journal of `a`: `b` keeps what it has.
        let f = c.dir.join(".ordinatio/journal/a.jsonl");
        let full = fs::read_to_string(&f).unwrap();
        a.write("work/x.md", &format!("{}y\n", a.read("work/x.md")));
        c.clean(&a);
        c.clean(&b);
        fs::write(&f, &full).unwrap();
        c.clean(&b);
        assert_eq!(b.versions("work/x.md"), 2);
        b.check();
        // `a` restores it.
        c.clean(&a);
        assert!(fs::read_to_string(&f).unwrap().len() > full.len());

        // Two computers with one name.
        let twin = Pc::new("a");
        twin.write("work/z.md", "z\n");
        twin.sync();
        let r = c.join(&twin);
        let old = fs::read(&f).unwrap();
        assert_eq!(exchange(&twin.e, &twin.me(), &r, false).unwrap_err().code, "MachineNameTaken");
        assert_eq!(fs::read(&f).unwrap(), old);

        // A computer that was set up again gets its own journal back.
        let again = Pc::new("a");
        c.clean(&again);
        assert_eq!(local(&again), local(&a));
        again.write("work/new.md", "new\n");
        c.clean(&again);
        assert!(fs::read(&f).unwrap().starts_with(&old));

        // The remote of another instance.
        fs::write(c.dir.join(".ordinatio/instance.json"), "{\"instance\":\"other\"}").unwrap();
        let e = Remote::set(&twin.e.data, &twin.e.cfg.instance_id, &c.name).unwrap_err();
        assert_eq!(e.code, "OtherInstance");
    }
}

#[test]
fn an_exchange_can_stop_anywhere() {
    for c in Cloud::both() {
        let (a, b) = (Pc::new("a"), Pc::new("b"));
        a.write("work/x.md", "x\n");
        c.clean(&a);
        c.clean(&b);
        a.write("work/x.md", &format!("{}y\n", a.read("work/x.md")));
        let old = tree(&c.dir);
        c.clean(&a);
        // As if only a part had arrived: everything but the file, but the journal, ...
        let new = tree(&c.dir);
        let parts: Vec<&String> = new.iter().filter(|(k, v)| old.get(*k) != Some(*v)).map(|x| x.0).collect();
        assert_eq!(parts.len(), 3, "{parts:?}");
        for n in [1, 2] {
            for (i, p) in [".ordinatio/objects", ".ordinatio/journal", "files"].iter().enumerate() {
                let k = parts.iter().find(|k| k.starts_with(p)).unwrap();
                match (i < n, old.get(*k)) {
                    (true, _) => fs::write(c.dir.join(k), &new[*k]).unwrap(),
                    (false, Some(t)) => fs::write(c.dir.join(k), t).unwrap(),
                    (false, None) => fs::remove_file(c.dir.join(k)).unwrap(),
                }
            }
            let (s, x) = c.clean(&b);
            assert!(s.conflicts.is_empty() && x.fetched.is_empty());
        }
        // This machine forgot what it had seen. Nothing is taken for an edit.
        fs::remove_file(b.e.data.join("rclone/state.json")).unwrap();
        for p in [&b, &a, &b] {
            let (s, x) = c.clean(p);
            assert!(s.conflicts.is_empty() && x.fetched.is_empty());
        }
        assert_eq!(local(&a), local(&b));
        assert_eq!(local(&a), c.files());
        assert_eq!(b.versions("work/x.md"), 2);
    }
}

/// Random work on three machines and on the remote itself. All must end up the same, and
/// every word that someone wrote must be in some version.
#[test]
fn everyone_agrees_and_no_edit_is_lost() {
    let rounds: u64 = std::env::var("ORD_CLOUD_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(6);
    // Most of the time goes into starting rclone, so several run at once.
    std::thread::scope(|s| {
        for t in 0..4 {
            s.spawn(move || (1..=rounds).filter(|n| n % 4 == t).for_each(one_round));
        }
    });
}

fn one_round(seed: u64) {
    let Some(c) = Cloud::new(seed.is_multiple_of(2)) else { return };
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let pcs = [Pc::new("a"), Pc::new("b"), Pc::new("c")];
    for p in &pcs {
        p.tick(r.below(600_000) as i64);
    }
    let mut words = Vec::new();
    for step in 0..40 {
        let p = &pcs[r.below(3)];
        let w = format!("word{seed}x{step}");
        let new = format!("work/n{}.md", r.below(6));
        let mine: Vec<String> = local(p).into_keys().collect();
        let theirs: Vec<String> = c.files().into_keys().collect();
        match r.below(10) {
            0 | 1 => {
                p.write(&new, &format!("{w}\n"));
                words.push(w);
            }
            2 | 3 if !mine.is_empty() => {
                let f = &mine[r.below(mine.len())];
                p.write(f, &format!("{}{w}\n", p.read(f)));
                words.push(w);
            }
            4 if !mine.is_empty() => {
                let to = format!("work/d{}/n{}.md", r.below(2), r.below(6));
                if !p.exists(&to) {
                    p.rename(&mine[r.below(mine.len())], &to);
                }
            }
            5 if !mine.is_empty() => p.delete(&mine[r.below(mine.len())]),
            6 if !c.exists(&new) => {
                c.write(&new, &format!("{w}\n"));
                words.push(w);
            }
            7 if !theirs.is_empty() => {
                let f = &theirs[r.below(theirs.len())];
                c.write(f, &format!("{}{w}\n", c.read(f)));
                words.push(w);
            }
            8 if !theirs.is_empty() => {
                // Whoever deletes a file has read it, so what it says may go. Yet only
                // a word that some machine has seen can be found again.
                let f = &theirs[r.below(theirs.len())];
                let text = c.read(f);
                c.delete(f);
                if r.below(2) == 0 {
                    c.write(&format!("work/m{step}.md"), &text);
                } else {
                    words.retain(|w| !text.lines().any(|l| l == w));
                }
            }
            _ => {}
        }
        p.sync();
        if r.below(3) == 0 {
            let (s, x) = c.go(p);
            assert!(x.errors.iter().chain(&s.errors).all(|e| e.1.code == "ManyFilesMissing"), "seed {seed}: {:?} {:?}", x.errors, s.errors);
        }
    }
    for _ in 0..4 {
        for p in &pcs {
            p.tick(1000);
            exchange(&p.e, &p.me(), &c.join(p), true).unwrap();
        }
    }
    for p in &pcs {
        p.check();
        assert_eq!(local(p), local(&pcs[0]), "seed {seed}: {}", p.name);
        assert_eq!(dump(&p.e), dump(&pcs[0].e), "seed {seed}: {}", p.name);
        let (_, x) = c.clean(p);
        assert!(x.is_quiet(), "seed {seed}: {x:?}");
    }
    assert_eq!(local(&pcs[0]), c.files(), "seed {seed}");
    let mut all = String::new();
    for (k, v) in tree(&pcs[0].root().join(".ordinatio/objects")) {
        assert!(k.len() > 60);
        all.push_str(&String::from_utf8_lossy(&v));
    }
    for w in words {
        assert!(all.lines().any(|l| l == w), "seed {seed}: {w} is lost");
    }
}
