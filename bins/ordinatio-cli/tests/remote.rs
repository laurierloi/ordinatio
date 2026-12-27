//! `ord remote`, and `ord sync` through the real `rclone`, with a folder as the remote.
//! Without `rclone` the tests do nothing, unless `ORD_TEST_RCLONE` is set.

use ordinatio_core::json::Json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Lab {
    fn new(name: &str) -> Option<Lab> {
        if !Command::new("rclone").arg("version").output().is_ok_and(|o| o.status.success()) {
            assert!(std::env::var_os("ORD_TEST_RCLONE").is_none(), "rclone is not installed");
            eprintln!("skipped: rclone is not installed");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("ord-remote-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("cloud")).unwrap();
        Some(Lab(dir.canonicalize().unwrap()))
    }
    fn cloud(&self) -> String {
        self.0.join("cloud").display().to_string()
    }
    /// `pc` has its own folder and its own local data.
    fn cmd(&self, pc: &str, a: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ord"));
        c.args(a).current_dir(&self.0).env("ORDINATIO_DATA", self.0.join(format!("data-{pc}"))).env_remove("ORD_CTX");
        c
    }
    fn json(&self, pc: &str, a: &[&str]) -> (i32, Json) {
        let o = self.cmd(pc, &[a, &["--json"]].concat()).output().unwrap();
        let t = String::from_utf8(o.stdout).unwrap();
        assert_eq!(t.lines().count(), 1, "one line of JSON: {t}{}", String::from_utf8_lossy(&o.stderr));
        (o.status.code().unwrap(), Json::parse(t.trim()).unwrap())
    }
    fn ok(&self, pc: &str, a: &[&str]) -> Json {
        let (c, j) = self.json(pc, a);
        assert_eq!(c, 0, "{pc} {a:?}: {j}");
        j
    }
    fn init(&self, pc: &str) -> Json {
        let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/scriptorium-personal").display().to_string();
        self.ok(pc, &["init", pc, "--config", &config, "--as", "user:me", "--machine", pc, "--remote", &self.cloud()])
    }
    fn file(&self, place: &str, rel: &str) -> PathBuf {
        self.0.join(place).join("files").join(rel)
    }
}

fn len(j: &Json, k: &str) -> usize {
    match j.get(k) {
        Some(Json::Arr(v)) => v.len(),
        x => panic!("{k}: {x:?}"),
    }
}

fn code(j: &Json) -> Option<&str> {
    j.get("error")?.get("code")?.as_str()
}

#[test]
fn two_machines_and_a_remote() {
    let Some(l) = Lab::new("two") else { return };
    // The second machine takes over the starter documents instead of adding its own.
    assert!(len(&l.init("one"), "seeded") > 0);
    assert_eq!(len(&l.init("two"), "seeded"), 0);
    assert_eq!(l.ok("two", &["remote"]).get("remote").and_then(Json::as_str), Some(l.cloud().as_str()));

    fs::write(l.file("one", "work/note.md"), "hello\n").unwrap();
    let j = l.ok("one", &["sync"]);
    assert_eq!((len(&j, "saved"), len(j.get("remote").unwrap(), "sent")), (1, 1));
    l.ok("two", &["sync"]);
    assert!(fs::read_to_string(l.file("two", "work/note.md")).unwrap().contains("hello"));

    // `--local` stays here, and so does everything without a connection.
    let more = |place: &str, t: &str| {
        let f = l.file(place, "work/note.md");
        fs::write(&f, format!("{}{t}\n", fs::read_to_string(&f).unwrap())).unwrap();
    };
    more("two", "first");
    assert!(l.ok("two", &["sync", "--local"]).get("remote").is_none());
    more("two", "second");
    let o = l.cmd("two", &["sync", "--json"]).env("ORD_RCLONE", "/nowhere/rclone").output().unwrap();
    let j = Json::parse(String::from_utf8(o.stdout).unwrap().trim()).unwrap();
    assert_eq!((o.status.code(), len(&j, "saved")), (Some(1), 1), "the edit is stored in any case");
    assert_eq!(code(j.get("remote").unwrap()), Some("NoRclone"));
    assert!(!fs::read_to_string(l.file("cloud", "work/note.md")).unwrap().contains("first"));
    l.ok("two", &["sync"]);
    let t = fs::read_to_string(l.file("cloud", "work/note.md")).unwrap();
    assert!(t.contains("first") && t.contains("second"));

    // Without a remote, nothing is exchanged any more.
    l.ok("two", &["remote", "off"]);
    assert!(l.ok("two", &["sync"]).get("remote").is_none());
    assert_eq!(l.ok("two", &["remote"]).get("remote"), Some(&Json::Null));
    for pc in ["one", "two"] {
        l.ok(pc, &["fsck"]);
    }
}

#[test]
fn mistakes_are_explained() {
    let Some(l) = Lab::new("mistakes") else { return };
    l.init("one");
    for (a, want) in [
        (&["remote", "set"][..], "Usage"),
        (&["remote", "bogus"], "Usage"),
        (&["sync", "--every", "1"], "Usage"),
        (&["remote", "set", "folder"], "NoRemote"),
        (&["remote", "set", "--config=x:"], "Usage"),
        (&["remote", "set", "not-configured:x"], "RemoteFailed"),
    ] {
        let (c, j) = l.json("one", a);
        assert_eq!((c, code(&j)), (1, Some(want)), "{a:?}: {j}");
        assert!(want != "RemoteFailed" || j.to_string().contains("not-configured"), "rclone's reason is shown: {j}");
    }
    assert_eq!(l.ok("one", &["remote"]).get("remote").and_then(Json::as_str), Some(l.cloud().as_str()), "the old one stays");
}

#[test]
fn watching_asks_the_remote() {
    let Some(l) = Lab::new("watch") else { return };
    l.init("one");
    l.ok("one", &["sync"]);
    let mut c = l.cmd("one", &["sync", "--watch", "--every", "5"]).stdout(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    fs::create_dir_all(l.file("cloud", "work")).unwrap();
    fs::write(l.file("cloud", "work/phone.md"), "from the phone\n").unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    let back = || fs::read_to_string(l.file("cloud", "work/phone.md")).is_ok_and(|t| t.starts_with("---"));
    while !(l.file("one", "work/phone.md").exists() && back()) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(200));
    }
    let alive = c.try_wait().unwrap().is_none();
    c.kill().unwrap();
    c.wait().unwrap();
    assert!(alive && l.file("one", "work/phone.md").exists() && back());
}

/// Google Drive can hold several files with one name. The stand-in lists one file twice.
#[cfg(unix)]
#[test]
fn doubled_files_are_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    let Some(l) = Lab::new("doubled") else { return };
    l.init("one");
    fs::create_dir_all(l.file("one", "work")).unwrap();
    fs::write(l.file("one", "work/note.md"), "hello\n").unwrap();
    l.ok("one", &["sync"]);
    l.ok("one", &["sync"]);
    let fake = l.0.join("rclone");
    let script = "#!/bin/sh\nif [ \"$1\" = lsjson ]; then rclone \"$@\" | sed -e '/note\\.md/{h;s/,$//;s/$/,/;p;g;}'; else exec rclone \"$@\"; fi\n";
    fs::write(&fake, script).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let f = l.file("one", "work/note.md");
    fs::write(&f, format!("{}more\n", fs::read_to_string(&f).unwrap())).unwrap();
    let before = fs::read(l.file("cloud", "work/note.md")).unwrap();
    let o = l.cmd("one", &["sync", "--json"]).env("ORD_RCLONE", &fake).output().unwrap();
    let j = Json::parse(String::from_utf8(o.stdout).unwrap().trim()).unwrap();
    let r = j.get("remote").unwrap();
    assert_eq!((o.status.code(), len(r, "errors"), len(r, "sent")), (Some(1), 1, 0), "{j}");
    assert!(r.to_string().contains("DoubledFile"));
    assert_eq!(fs::read(l.file("cloud", "work/note.md")).unwrap(), before);
    l.ok("one", &["sync"]);
    assert_ne!(fs::read(l.file("cloud", "work/note.md")).unwrap(), before);
}
