//! INV-02: the pure crates have no dependencies outside the workspace and do no I/O.

use std::fs;
use std::path::Path;

#[test]
fn pure_crates_do_no_io() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let banned = ["std::fs", "std::net", "std::process", "std::env", "std::io", "std::thread", "SystemTime", "Instant::now", "println!", "unsafe "];
    let mut files = 0;
    for c in ["ordinatio-core", "ordinatio-parser", "ordinatio-policy", "ordinatio-protocol"] {
        let manifest = fs::read_to_string(crates.join(c).join("Cargo.toml")).unwrap();
        let deps = manifest.split("[dependencies]").nth(1).unwrap();
        for d in deps.lines().filter(|l| !l.trim().is_empty()) {
            assert!(d.starts_with("ordinatio-"), "{c} depends on {d}");
        }
        for f in fs::read_dir(crates.join(c).join("src")).unwrap() {
            let f = f.unwrap().path();
            let src = fs::read_to_string(&f).unwrap();
            for b in banned {
                assert!(!src.contains(b), "{} uses {b}", f.display());
            }
            files += 1;
        }
    }
    assert!(files >= 20);
}
