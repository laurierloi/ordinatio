//! A mounted folder that a person works in while `ord` refreshes it.

#[path = "../../ordinatio-engine/tests/common.rs"]
mod common;
use common::*;
use ordinatio_driver_sync::DiskWorkspace;
use ordinatio_engine::block_on;
use ordinatio_gateway_core::{GatewayCore, MountState, Workspace};
use ordinatio_parser::ignore::Ignore;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;

/// Lets someone save a file right after the folder was listed.
struct Busy {
    disk: DiskWorkspace,
    save: RefCell<Option<(String, String)>>,
}

impl Workspace for Busy {
    fn list(&self, skip: &dyn Fn(&str) -> bool) -> io::Result<BTreeMap<String, String>> {
        let l = self.disk.list(skip)?;
        if let Some((path, text)) = self.save.take() {
            self.disk.write(&path, text.as_bytes(), false)?;
        }
        Ok(l)
    }
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        self.disk.read(path)
    }
    fn write(&self, path: &str, bytes: &[u8], read_only: bool) -> io::Result<()> {
        self.disk.write(path, bytes, read_only)
    }
    fn replace(&self, path: &str, bytes: &[u8], read_only: bool, was: Option<&str>) -> io::Result<bool> {
        self.disk.replace(path, bytes, read_only, was)
    }
    fn set_read_only(&self, path: &str, read_only: bool) -> io::Result<()> {
        self.disk.set_read_only(path, read_only)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.disk.remove(path)
    }
}

#[test]
fn a_refresh_keeps_what_was_saved_meanwhile() {
    let p = Pc::new("a");
    let me = p.me();
    let shared = "---\nvisibility: shared\n---\n";
    for n in ["update", "end"] {
        p.write(&format!("work/{n}.md"), &format!("{shared}one\n"));
    }
    p.clean_sync();
    let w = Busy { disk: DiskWorkspace::new(&p.dir.join("mount")).unwrap(), save: RefCell::default() };
    let mut g = GatewayCore { control: &p.e, workspace: &w, ctx: &me, state: MountState::new("work", &["user:me"]), ignore: Ignore::new("") };
    block_on(g.hydrate()).unwrap();
    let text = |n: &str| String::from_utf8(w.read(n).unwrap()).unwrap();
    let mine = |n: &str| Some((n.to_owned(), format!("{}mine\n", text(n))));

    // The document changes, and its file is saved here at the same time.
    p.write("work/update.md", &format!("{}theirs\n", p.read("work/update.md")));
    p.clean_sync();
    w.save.replace(mine("update.md"));
    let r = block_on(g.hydrate()).unwrap();
    assert_eq!(r.kept, ["update.md"]);
    assert!(text("update.md").contains("mine"));
    // A push then knows which version the edit started from, and reports the conflict.
    let r = block_on(g.push(false)).unwrap();
    assert_eq!(r.conflicts, ["update.md"], "{r:?}");
    assert!(text("update.md").contains("mine"));

    // The document ends, and its file is saved here at the same time.
    p.delete("work/end.md");
    p.clean_sync();
    w.save.replace(mine("end.md"));
    let r = block_on(g.hydrate()).unwrap();
    assert!(r.removed.is_empty() && text("end.md").contains("mine"), "{r:?}");

    // A new document arrives where someone just saved a file of that name.
    p.write("work/both.md", &format!("{shared}theirs\n"));
    p.clean_sync();
    w.save.replace(Some(("both.md".into(), "mine\n".into())));
    let r = block_on(g.hydrate()).unwrap();
    assert!(r.kept.contains(&"both.md".to_owned()) && text("both.md") == "mine\n", "{r:?}");
}
