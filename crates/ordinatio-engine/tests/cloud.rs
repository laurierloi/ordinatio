//! Three machines on one simulated Drive or Dropbox folder.
mod common;
use common::*;
use ordinatio_core::{ShareWith, sha256};
use ordinatio_engine::Grantee;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

type Tree = BTreeMap<String, Vec<u8>>;

/// What one machine's sync client did last, to tell local from remote changes.
#[derive(Default)]
struct Client {
    seen: Tree,
}

struct Cloud {
    files: Tree,
    copies: usize,
}

impl Cloud {
    /// Moves a random part of the pending changes, or all of them.
    fn exchange(&mut self, p: &Pc, c: &mut Client, r: &mut Rng, all: bool) {
        let root = p.root();
        let local: Tree = tree(&root).into_iter().filter(|(k, _)| !k.contains(".tmp")).collect();
        let names: BTreeSet<String> = local.keys().chain(self.files.keys()).chain(c.seen.keys()).cloned().collect();
        for n in names {
            if !all && r.below(3) == 0 {
                continue;
            }
            let (l, w, s) = (local.get(&n), self.files.get(&n).cloned(), c.seen.get(&n));
            let set = |v: &Option<Vec<u8>>| {
                let f = root.join(&n);
                match v {
                    Some(b) => {
                        fs::create_dir_all(f.parent().unwrap()).unwrap();
                        fs::write(f, b).unwrap();
                    }
                    None => {
                        let _ = fs::remove_file(f);
                    }
                }
            };
            let now = if l == w.as_ref() {
                w
            } else if w.as_ref() == s {
                match l {
                    Some(b) => self.files.insert(n.clone(), b.clone()),
                    None => self.files.remove(&n),
                };
                l.cloned()
            } else if l == s || l.is_none() {
                set(&w);
                w
            } else if let (Some(mine), None) = (l, &w) {
                self.files.insert(n.clone(), mine.clone());
                l.cloned()
            } else {
                // Changed on both sides: keep the local text under another name.
                assert!(!n.starts_with(".ordinatio/"), "nothing below .ordinatio may ever conflict: {n}");
                self.copies += 1;
                let (stem, ext) = n.rsplit_once('.').unwrap();
                let copy = format!("{stem} ({}'s conflicted copy {}).{ext}", p.name, self.copies);
                fs::write(root.join(&copy), l.map(Vec::as_slice).unwrap_or_default()).unwrap();
                set(&w);
                w
            };
            match now {
                Some(b) => c.seen.insert(n, b),
                None => c.seen.remove(&n),
            };
        }
    }
}

#[test]
fn machines_converge_and_no_edit_is_lost() {
    let rounds = std::env::var("ORD_CLOUD_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(25);
    let (mut conflicts, mut decisions, mut described) = (0, 0, 0);
    for seed in 1..=rounds {
        let mut r = Rng(u64::wrapping_mul(seed, 0x9E37_79B9_7F4A_7C15) | 1);
        let pcs = [Pc::new("a"), Pc::new("b"), Pc::new("c")];
        let mut clients = [Client::default(), Client::default(), Client::default()];
        let mut cloud = Cloud { files: Tree::new(), copies: 0 };
        for p in &pcs {
            p.tick(r.below(600_000) as i64); // Clocks up to ten minutes apart.
        }
        let mut words: Vec<String> = Vec::new();
        for step in 0..60 {
            let i = r.below(3);
            let p = &pcs[i];
            let mine: Vec<String> = tree(&p.root().join("files"))
                .into_keys()
                .filter(|f| f.ends_with(".md") && !f.contains(".conflict") && !f.contains("conflicted copy") && !f.starts_with("_"))
                .collect();
            match r.below(14) {
                0..=2 => {
                    let w = format!("word{seed}x{step}");
                    p.write(&format!("work/n{}.md", r.below(6)), &format!("{w}\n"));
                    words.push(w);
                }
                3..=5 if !mine.is_empty() => {
                    let f = &mine[r.below(mine.len())];
                    let w = format!("word{seed}x{step}");
                    p.write(f, &format!("{}{w}\n", p.read(f)));
                    words.push(w);
                }
                6 if !mine.is_empty() => {
                    let to = format!("work/d{}/n{}.md", r.below(2), r.below(6));
                    if !p.exists(&to) {
                        p.rename(&mine[r.below(mine.len())], &to);
                    }
                }
                7 if !mine.is_empty() && r.below(2) == 0 => p.delete(&mine[r.below(mine.len())]),
                8 | 9 if !mine.is_empty() => {
                    // Someone shares or revokes, whatever state the file is in.
                    p.tick(1000);
                    let f = &mine[r.below(mine.len())];
                    let who = [Grantee { with: ShareWith::Everyone, id: "*".into() }];
                    let done = match r.below(3) {
                        0 => p.e.unshare(&p.me(), f, &[], r.below(2) == 0, true).is_ok(),
                        n => p.e.share(&p.me(), f, &who, false, n == 2, true).is_ok(),
                    };
                    decisions += usize::from(done);
                }
                12 => {
                    p.write(&format!("work/assets/p{}.png", r.below(2)), &format!("pixels {seed} {step}"));
                }
                13 => {
                    // Someone describes a picture, or changes who sees it there.
                    let f = format!("work/assets/p{}.png.meta.yaml", r.below(2));
                    let old = if p.exists(&f) { p.read(&f) } else { String::new() };
                    let v = ["private", "shared"][r.below(2)];
                    let kept = old.lines().filter(|l| !l.starts_with("visibility:") && !l.starts_with("tags:")).map(|l| format!("{l}\n")).collect::<String>();
                    p.write(&f, &format!("{kept}visibility: {v}\ntags: [t{step}]\n"));
                }
                _ => {}
            }
            // An edit counts once the machine has seen it; before that, an editor could
            // still overwrite it.
            let s = p.sync();
            assert!(s.errors.iter().all(|e| e.1.code == "OrphanedCopy" || e.1.code == "ManyFilesMissing"), "seed {seed}: {:?}", s.errors);
            if r.below(2) == 0 {
                cloud.exchange(p, &mut clients[i], &mut r, false);
            }
        }
        for _ in 0..6 {
            for (p, c) in pcs.iter().zip(&mut clients) {
                cloud.exchange(p, c, &mut r, true);
                p.sync();
                cloud.exchange(p, c, &mut r, true);
            }
        }
        let first = dump(&pcs[0].e);
        for p in &pcs {
            p.check();
            assert!(p.sync().waiting.is_empty());
            let d = dump(&p.e);
            if d != first {
                let diff: Vec<_> = d.lines().filter(|l| !first.contains(*l)).chain(first.lines().filter(|l| !d.contains(*l))).take(6).collect();
                panic!("seed {seed}: {} differs from a\n{}", p.name, diff.join("\n"));
            }
        }
        let shown =
            |p: &Pc| -> Tree { tree(&p.root().join("files")).into_iter().filter(|(k, _)| !k.contains("conflicted copy") && !k.starts_with('_')).collect() };
        assert_eq!(shown(&pcs[0]).keys().collect::<Vec<_>>(), shown(&pcs[1]).keys().collect::<Vec<_>>(), "seed {seed}");
        assert_eq!(shown(&pcs[0]), shown(&pcs[2]), "seed {seed}");
        for d in pcs[0].e.store.all_documents().unwrap().iter().filter(|d| d.deleted_at.is_none()) {
            if let Some(pic) = d.path.strip_suffix(".meta.yaml")
                && let Some(a) = pcs[0].e.store.path_holder(&d.domain, pic).unwrap()
            {
                described += 1;
                assert_eq!(a.visibility, d.visibility, "seed {seed}: {pic} and its description");
            }
            // Of two files with one name, the second gets another name, and so does what
            // describes it. It is an ordinary file then.
            if !d.path.ends_with(".md") && !d.path.ends_with(".meta.yaml") {
                continue;
            }
            let text = pcs[1].read(&format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path)));
            assert_eq!(sha256::sha256_hex(text.as_bytes()), d.blob_sha256, "seed {seed}: {} is not what the index says\n{text}", d.path);
            let text = format!("\n{text}");
            assert!(text.contains(&format!("\nvisibility: {}\n", d.visibility)), "seed {seed}: the file shows who can see it\n{text}");
            let shares = pcs[2].e.store.all_shares(&d.uri).unwrap();
            assert_eq!(text.contains("\nshared_with: "), !shares.is_empty(), "seed {seed}\n{text}");
        }
        // Every word ever saved is still in some stored version.
        let all: String = tree(&pcs[0].root().join(".ordinatio/objects")).values().map(|b| String::from_utf8_lossy(b).into_owned()).collect();
        for w in &words {
            assert!(all.contains(&format!("{w}\n")), "seed {seed}: lost {w}");
        }
        conflicts += pcs[0].e.store.forks().unwrap().len();
    }
    println!("{decisions} shares and {conflicts} open conflicts, {described} descriptions over {rounds} runs");
    assert!(conflicts > 0, "the simulation must produce conflicts");
}
