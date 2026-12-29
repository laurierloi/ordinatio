//! Runs the real `ord` program.

use ordinatio_core::json::Json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static N: AtomicU64 = AtomicU64::new(0);

struct Lab {
    dir: PathBuf,
}
struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Lab {
    fn new() -> Self {
        let l = Self::bare();
        let r = l.ord(&["init", "sync", "--config", &config(), "--as", "user:me", "--machine", "laptop"]);
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        l
    }
    fn bare() -> Self {
        let dir = std::env::temp_dir().join(format!("ord-cli-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir: dir.canonicalize().unwrap() }
    }
    fn cmd(&self, a: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ord"));
        c.args(a).current_dir(&self.dir).env("ORDINATIO_DATA", self.dir.join("data")).env_remove("ORD_CTX");
        c
    }
    fn ord(&self, a: &[&str]) -> Run {
        let o = self.cmd(a).output().unwrap();
        Run { code: o.status.code().unwrap(), out: String::from_utf8(o.stdout).unwrap(), err: String::from_utf8(o.stderr).unwrap() }
    }
    fn ok(&self, a: &[&str]) -> String {
        let r = self.ord(a);
        assert_eq!(r.code, 0, "{a:?}\n{}{}", r.out, r.err);
        r.out
    }
    fn json(&self, a: &[&str]) -> (i32, Json) {
        let r = self.ord(&[a, &["--json"]].concat());
        assert_eq!(r.out.lines().count(), 1, "one line of JSON: {}", r.out);
        (r.code, Json::parse(r.out.trim()).unwrap())
    }
    fn write(&self, p: &str, t: &str) {
        let f = self.dir.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, t).unwrap();
    }
    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.dir.join(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
    }
    fn exists(&self, p: &str) -> bool {
        self.dir.join(p).exists()
    }
    fn edit(&self, p: &str, a: &str, b: &str) {
        let t = self.read(p);
        assert!(t.contains(a), "{p}: {t}");
        self.write(p, &t.replace(a, b));
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn config() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/scriptorium-personal").display().to_string()
}

fn list(j: &Json, k: &str) -> Vec<String> {
    match j.get(k) {
        Some(Json::Arr(v)) => v.iter().map(|x| x.as_str().map_or_else(|| x.get("file").and_then(Json::as_str).unwrap_or("").into(), str::to_owned)).collect(),
        x => panic!("{k}: {x:?}"),
    }
}

const NOTE: &str = "sync/files/work/note.md";
const SHARED: &str = "---\nvisibility: shared\n---\none\n";

#[test]
fn errors_say_what_why_and_how() {
    let l = Lab::bare();
    for (a, code) in [
        (&["sync"][..], "NoInstance"),
        (&["bogus"], "Usage"),
        (&["sync", "--bogus"], "Usage"),
        (&["init"], "Usage"),
        (&["init", "s", "--config", "missing"], "InvalidConfig"),
    ] {
        let (c, j) = l.json(a);
        let e = j.get("error").unwrap();
        assert_eq!((c, e.get("code").and_then(Json::as_str)), (1, Some(code)), "{a:?}");
        for k in ["what", "why", "fix_command"] {
            assert!(!e.get(k).unwrap().as_str().unwrap().is_empty());
        }
        let r = l.ord(a);
        assert!(r.out.is_empty() && r.err.contains("Fix: "), "{a:?}");
    }
    assert_eq!(l.ord(&["help"]).code, 0);
    let l = Lab::new();
    for a in [
        &["pin", "work/none.md"][..],
        &["diff", "work/none.md"],
        &["blob", "fetch", "scr://work/note/01JGY8X9K2M4N5P6Q7R8S9T0V1"],
        &["mount", "none", "m"],
        &["mount", "work", "sync/files/x"],
        &["mount", "work", "m", "--driver=9p"],
        &["search", "x", "--tier", "gold"],
        &["sync", "--as", "user:guest"],
        &["sync", "--as", "agent:unknown"],
    ] {
        let (c, j) = l.json(a);
        assert_eq!(c, 1, "{a:?}");
        assert!(j.get("error").is_some(), "{a:?}");
    }
}

#[test]
fn a_document_from_start_to_finish() {
    let l = Lab::new();
    let (_, j) = l.json(&["new", "task", "Fix login", "--domain", "work", "--project", "alpha"]);
    assert_eq!(j.get("path").unwrap().as_str(), Some("work/project/alpha/tasks/fix-login.md"));
    let f = "sync/files/work/project/alpha/tasks/fix-login.md";
    assert_eq!(l.ord(&["diff", f]).code, 0);
    l.edit(f, "## Goal", "## Goal\nwalrus");
    let r = l.ord(&["diff", f]);
    assert_eq!(r.code, 2);
    assert!(r.out.contains("\n+walrus\n") && r.out.starts_with("--- "));
    let uri = j.get("uri").unwrap().as_str().unwrap().to_owned();
    let r = l.ord(&["promote", &uri, "--to", "canonical", "--type", "skill"]);
    assert!(r.code == 1 && r.err.contains("ord sync"), "unsaved edits first: {}", r.err);
    l.ok(&["sync"]);
    assert!(l.ok(&["search", "walr"]).contains("Fix login"));
    // The target's template is checked before a promotion.
    let r = l.ord(&["promote", &uri, "--to", "canonical", "--type", "skill"]);
    assert!(r.code == 1 && r.err.contains("## Steps"), "{}", r.err);
    l.edit(f, "## Notes", "## When to use\n\n## Steps");
    l.ok(&["sync"]);
    let (_, j) = l.json(&["promote", &uri, "--to", "canonical", "--type", "skill"]);
    let new = j.get("uri").unwrap().as_str().unwrap().to_owned();
    assert!(new.starts_with("scr://work/skill/") && !l.exists(f) && l.exists("sync/files/work/skills/fix-login.md"));
    l.ok(&["blob", "fetch", &uri, "--out", "copy.md"]);
    assert!(l.read("copy.md").contains("walrus"), "the old address still works");
    assert_eq!(l.ord(&["blob", "fetch", &uri, "--out", "copy.md"]).code, 1, "never overwrites");
    l.ok(&["fsck"]);
    l.ok(&["snapshot"]);
    let (_, a) = l.json(&["reindex"]);
    let (_, b) = l.json(&["reindex", "--full"]);
    assert_eq!(a.get("documents"), b.get("documents"));
    l.ok(&["fsck"]);
    assert_eq!(l.ok(&["sync"]), "Everything is up to date.\n");
}

/// `ord new` in a mounted folder writes there. It once stored an empty document behind the folder.
#[test]
fn new_documents_start_in_the_mounted_folder() {
    let l = Lab::new();
    l.ok(&["mount", "work", "m", "--as", "agent:helper"]);
    assert!(l.read("m/_index.md").contains("`ord push`"));
    let inside = |a: &[&str]| {
        let o = l.cmd(a).current_dir(l.dir.join("m")).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap())
    };
    let new = ["new", "task", "Fix login", "--domain", "work", "--project", "alpha"];
    let (c, t) = inside(&new);
    assert!(c == 0 && t.contains("ord push"), "{t}");
    let f = "project/alpha/tasks/fix-login.md";
    assert!(l.exists(&format!("m/{f}")) && !l.exists(&format!("sync/files/work/{f}")));
    l.edit(&format!("m/{f}"), "## Goal", "## Goal\nwalrus");
    assert_eq!(inside(&new).0, 1, "an existing file is kept");
    assert!(l.read(&format!("m/{f}")).contains("walrus"));
    l.ok(&["push", "m"]);
    let stored = l.read(&format!("sync/files/work/{f}"));
    assert!(stored.contains("walrus") && stored.contains("owner: agent:helper"), "{stored}");
}

#[test]
fn mounted_slices() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.write("sync/files/work/secret.md", "mine\n");
    l.write("sync/files/work/rules/r.md", "rule\n");
    l.write("sync/files/work/mixed.md", "---\nvisibility: shared\n---\nopen\n<!-- if: role=boss -->\nBONUS\n<!-- endif -->\n");
    l.ok(&["sync"]);
    l.ok(&["mount", "work", "m", "--as", "agent:helper"]);
    assert!(l.exists("m/note.md") && !l.exists("m/secret.md") && l.exists("m/_index.md") && l.exists("m/_templates/task.md"));
    assert!(!l.read("m/mixed.md").contains("BONUS"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| fs::metadata(l.dir.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("m/note.md"), mode("m/rules/r.md"), mode("m/mixed.md"), mode("m/_index.md")), (0o644, 0o444, 0o444, 0o444));
    }
    // INV-04: nothing of ours inside the folder but the documented files.
    let mut names: Vec<_> = fs::read_dir(l.dir.join("m")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["_graph", "_index.md", "_templates", "mixed.md", "note.md", "rules"]);

    // Edit, add, move and delete in one push.
    l.edit("m/note.md", "one", "two");
    l.write("m/project/alpha/tasks/t.md", "## Goal\nx\n");
    let (c, j) = l.json(&["push", "m"]);
    assert_eq!(c, 0, "{j}");
    assert_eq!(list(&j, "pushed"), ["note.md", "project/alpha/tasks/t.md"]);
    assert!(l.read(NOTE).contains("two") && l.read("m/project/alpha/tasks/t.md").contains("owner: agent:helper"));
    fs::rename(l.dir.join("m/project/alpha/tasks/t.md"), l.dir.join("m/project/alpha/tasks/u.md")).unwrap();
    assert_eq!(list(&l.json(&["push", "m"]).1, "pushed"), ["project/alpha/tasks/u.md"]);
    assert!(l.exists("sync/files/work/project/alpha/tasks/u.md") && !l.exists("sync/files/work/project/alpha/tasks/t.md"));
    // Read-only text comes back when deleted; edits to it are refused and kept.
    let f = l.dir.join("m/rules/r.md");
    let _ = fs::remove_file(&f);
    l.write("m/rules/r.md", "changed rule\n");
    let (c, j) = l.json(&["push", "m"]);
    assert_eq!((c, list(&j, "errors")), (1, vec!["rules/r.md".to_owned()]));
    assert!(l.read("m/_errors/rules/r.md.err.md").contains("read-only"));
    assert_eq!(l.read("m/rules/r.md"), "changed rule\n");
    fs::remove_file(&f).unwrap();
    assert_eq!(l.ord(&["push", "m"]).code, 0);
    assert!(l.read("m/rules/r.md").contains("rule\n") && !l.exists("m/_errors"));
    // Secrets stay in the folder.
    l.write("m/k.md", &format!("ghp_{}\n", "a1B2".repeat(9)));
    assert_eq!(l.ord(&["push", "m"]).code, 1);
    assert!(l.read("m/_errors/k.md.err.md").contains("GitHub token"));
    // A push keeps the agent's rights even when a person runs it, and agents cannot delete here.
    fs::remove_file(l.dir.join("m/k.md")).unwrap();
    fs::remove_file(l.dir.join("m/note.md")).unwrap();
    let (c, j) = l.json(&["push", "m"]);
    assert_eq!((c, list(&j, "errors")), (1, vec!["note.md".to_owned()]));
    assert!(l.exists("m/note.md") && l.exists(NOTE), "it is delivered again");
}

/// A share reaches a mounted folder, and a revocation takes the document away again.
#[test]
fn sharing_from_the_command_line() {
    let l = Lab::new();
    l.write("sync/files/work/deep/b.md", "b\n");
    l.ok(&["sync"]);
    let b = l.read("sync/files/work/deep/b.md");
    let b = b.lines().find_map(|x| x.strip_prefix("uri: ")).unwrap();
    l.write(NOTE, &format!("one [[{b}]]\n"));
    l.ok(&["sync"]);
    l.ok(&["mount", "work", "m", "--as", "agent:helper"]);
    assert!(!l.exists("m/note.md"));
    let t = l.ok(&["share", "work/note.md", "--with", "agent:helper"]);
    assert!(t.contains("work/note.md  ->  agent:helper") && t.contains("Link: scr://work/note/"), "{t}");
    assert!(l.read(NOTE).contains("shared_with: [\"agent:helper\"]"));
    l.ok(&["push", "m"]);
    assert!(l.exists("m/note.md") && !l.exists("m/deep/b.md"));
    let r = l.ord(&["share", "work/note.md", "--as", "agent:helper"]);
    assert!(r.code != 0 && r.err.contains("ord request \"<why>\" -- share"), "{}{}", r.out, r.err);

    // Following links shows what would happen first.
    let t = l.ok(&["share", "work/note.md", "--recursive", "--with", "agent:helper"]);
    assert!(t.contains("would share") && t.contains("work/deep/b.md") && t.contains("--yes"), "{t}");
    assert!(l.read("sync/files/work/deep/b.md").contains("visibility: private"));
    l.ok(&["share", "work/note.md", "--recursive", "--with", "agent:helper", "--yes"]);
    l.ok(&["push", "m"]);
    assert!(l.exists("m/deep/b.md"));
    let t = l.ok(&["shares"]);
    assert!(t.contains("work/deep/b.md  ->  agent:helper") && t.contains("through scr://work/note/"), "{t}");
    let (c, j) = l.json(&["unshare", "work/note.md", "--recursive"]);
    assert_eq!(c, 0, "{j}");
    l.ok(&["push", "m"]);
    assert!(!l.exists("m/note.md") && !l.exists("m/deep/b.md"));
    assert!(l.read(NOTE).contains("visibility: private") && !l.read(NOTE).contains("shared_with"));
    assert!(l.ok(&["shares"]).starts_with("You have shared nothing.\n"));
    assert_eq!(l.ord(&["fsck"]).code, 0);
}

#[test]
fn mount_conflicts() {
    for how in ["--ours", "--theirs", "--merged"] {
        let l = Lab::new();
        l.write(NOTE, SHARED);
        l.ok(&["sync"]);
        l.ok(&["mount", "work", "m"]);
        l.edit(NOTE, "one", "from the desk");
        l.ok(&["sync"]);
        l.edit("m/note.md", "one", "from the mount");
        for _ in 0..2 {
            let (c, j) = l.json(&["push", "m"]);
            assert_eq!((c, list(&j, "conflicts")), (1, vec!["note.md".to_owned()]));
            assert!(l.read("m/note.md").contains("from the mount"), "the local text stays");
            assert!(l.read("m/note.conflict.remote.md").contains("ord resolve note.md --ours"));
            assert_eq!(fs::read_dir(l.dir.join("m")).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("conflict")).count(), 1);
        }
        let d = l.ord(&["diff", "m/note.md"]);
        assert!(d.code == 2 && d.out.contains("-from the desk") && d.out.contains("+from the mount"));
        if how == "--merged" {
            l.edit("m/note.md", "from the mount", "both");
        }
        l.ok(&["resolve", "m/note.md", how]);
        let want = match how {
            "--ours" => "from the mount",
            "--theirs" => "from the desk",
            _ => "both",
        };
        assert!(l.read("m/note.md").contains(want) && l.read(NOTE).contains(want), "{how}");
        assert!(!l.exists("m/note.conflict.remote.md"));
        assert_eq!(l.ok(&["push", "m"]), "Everything is up to date.\n");
        l.ok(&["fsck"]);
    }
}

#[test]
fn a_mount_never_follows_links_out() {
    let l = Lab::new();
    l.write("sync/files/work/d/x.md", SHARED);
    l.ok(&["sync"]);
    l.write("outside/keep.txt", "k");
    fs::create_dir(l.dir.join("m")).unwrap();
    l.ok(&["mount", "work", "m"]);
    #[cfg(unix)]
    {
        fs::remove_dir_all(l.dir.join("m/d")).unwrap();
        std::os::unix::fs::symlink(l.dir.join("outside"), l.dir.join("m/d")).unwrap();
        l.edit("sync/files/work/d/x.md", "one", "two");
        l.ok(&["sync"]);
        l.ord(&["push", "m"]);
        assert!(!l.exists("outside/x.md"));
    }
}

#[test]
#[cfg(unix)]
fn ephemeral_mounts_run_a_command() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.ok(&["sync"]);
    let r = l.ord(&["mount", "work", "tmp1", "--ephemeral", "--as", "agent:helper", "--", "sh", "-c", "sed -i.bak s/one/edited/ note.md && rm note.md.bak"]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(l.read(NOTE).contains("edited") && !l.exists("tmp1"));
    let r = l.ord(&["mount", "work", "tmp2", "--ephemeral", "--", "sh", "-c", "exit 3"]);
    assert!(r.code == 1 && !l.exists("tmp2"));
    let secret = format!("echo ghp_{} > s.md", "a1B2".repeat(9));
    let r = l.ord(&["mount", "work", "tmp3", "--ephemeral", "--", "sh", "-c", &secret]);
    assert!(r.code == 1 && l.exists("tmp3/s.md"), "unsent work is kept");
}

/// An agent that forgets `--as` is still the agent, not the person whose computer it is.
#[test]
#[cfg(unix)]
fn programs_of_an_agent_stay_the_agent() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.write("sync/files/work/diary.md", "walrus\n");
    l.ok(&["sync"]);
    let ord = env!("CARGO_BIN_EXE_ord");
    let inside =
        |cmd: &str| l.ord(&["mount", "work", "tmp", "--ephemeral", "--as", "agent:helper", "--", "sh", "-c", &cmd.replace("ord ", &format!("{ord} "))]);
    let r = inside("ord search walrus > found.txt 2>&1; cat found.txt >&2; rm found.txt");
    assert!(r.code == 0 && !r.err.contains("diary"), "{}{}", r.out, r.err);
    let r = inside("cd /; ord search walrus --as user:me >&2; test $? = 1");
    assert!(r.code == 0 && r.err.contains("started for `agent:helper`"), "{}{}", r.out, r.err);
    let r = inside("ord init x --config y >&2; test $? = 1");
    assert!(r.code == 0 && r.err.contains("Only a person"), "{}{}", r.out, r.err);

    // Without a program around it, the folder decides. A person has to say who they are.
    l.ok(&["mount", "work", "m", "--as", "agent:helper"]);
    l.ok(&["mount", "work", "own"]);
    let at = |dir: &str, a: &[&str]| {
        let o = l.cmd(a).current_dir(l.dir.join(dir)).output().unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    assert!(at(".", &["search", "walrus"]).1.contains("diary") && at("own", &["search", "walrus"]).1.contains("diary"));
    assert!(!at("m", &["search", "walrus"]).1.contains("diary"));
    assert!(!at("m/_graph", &["search", "walrus"]).1.contains("diary"));
    assert!(at("m", &["search", "walrus", "--as", "user:me"]).1.contains("diary"));
    // It cannot send changes through the person's own folder either.
    l.edit("own/note.md", "one", "two");
    let r = at("m", &["push", "../own"]);
    assert!(!r.0 && r.1.contains("mounted by someone else"), "{}", r.1);
    assert!(at("m", &["push", "."]).0 && at(".", &["push", "own"]).0);
}

#[test]
fn watching_picks_up_edits() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.ok(&["sync"]);
    let mut c = l.cmd(&["sync", "--watch", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(900));
    l.edit(NOTE, "one", "watched");
    let until = Instant::now() + Duration::from_secs(15);
    let mut seen = false;
    while !seen && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(300));
        seen = l.ok(&["search", "watched"]).contains("work/note.md");
    }
    let alive = c.try_wait().unwrap().is_none();
    c.kill().unwrap();
    c.wait().unwrap();
    assert!(seen && alive);
    l.ok(&["fsck"]);
}

#[test]
fn two_machines_share_a_folder() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.ok(&["sync"]);
    let other = |a: &[&str]| {
        let o = l.cmd(a).env("ORDINATIO_DATA", l.dir.join("data2")).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap())
    };
    let r = other(&["init", "sync", "--config", &config(), "--as", "user:me"]);
    assert!(r.0 == 0 && !r.1.contains("starter"), "it finds what is there: {}", r.1);
    l.edit(NOTE, "one", "two");
    assert_eq!(other(&["sync"]).0, 0);
    assert_eq!(l.ok(&["sync"]).lines().count(), 1);
    assert!(l.ok(&["search", "two"]).contains("note.md"));
    let journals = fs::read_dir(l.dir.join("sync/.ordinatio/journal")).unwrap().count();
    assert_eq!(journals, 2, "each machine writes its own journal");
}

/// Joining an instance in use changes nothing in it, also when the configuration has a new starter document.
#[test]
fn joining_adds_no_starter_documents() {
    let l = Lab::new();
    let next = l.dir.join("next");
    copy(Path::new(&config()), &next);
    let seed = next.join("seed/work/rules/late.md");
    fs::create_dir_all(seed.parent().unwrap()).unwrap();
    fs::write(&seed, "---\ntype: rule\ntier: canonical\n---\n# Late\n\nAdded after the start.\n").unwrap();
    let join = |who: &str, data: &str| {
        let o = l
            .cmd(&["init", "sync", "--config", &next.display().to_string(), "--as", who, "--machine", data])
            .env("ORDINATIO_DATA", l.dir.join(data))
            .output()
            .unwrap();
        (o.status.code().unwrap(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let late = l.dir.join("sync/files/work/rules/late.md");
    for (who, data) in [("agent:helper", "data2"), ("user:me", "data3")] {
        let (c, t) = join(who, data);
        assert!(c == 0 && t.contains("ord apply") && !late.exists(), "{t}");
    }
    let o = l.cmd(&["apply"]).env("ORDINATIO_DATA", l.dir.join("data3")).output().unwrap();
    assert!(o.status.success() && late.exists(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn lint_and_render() {
    let l = Lab::new();
    l.write("sync/files/work/skills/s.md", "# S\n<!-- if: role=boss -->\nBONUS\n<!-- endif -->\n");
    let r = l.ord(&["lint", "sync/files/work/skills/s.md"]);
    assert!(r.code == 1 && r.out.contains("## Steps"), "{}", r.out);
    let render = |role: &str| l.ok(&["render", "sync/files/work/skills/s.md", "--role", role]);
    assert!(render("boss").contains("BONUS") && !render("guest").contains("BONUS"));
    l.write("sync/files/work/b.md", "a\n\n<!-- if: rank=1 -->SECRET\n");
    let r = l.ord(&["render", "sync/files/work/b.md", "--role", "boss"]);
    assert!(r.code == 1 && !r.out.contains("SECRET") && r.err.contains("line 3"), "{}{}", r.out, r.err);
    assert_eq!(l.ord(&["render", "sync/files/work/b.md", "--role", "x", "--as", "agent:helper"]).code, 1);
}

/// NFR-01. Build with --release for a meaningful number.
#[test]
fn warm_hydration_of_a_thousand_files() {
    let l = Lab::new();
    for i in 0..1000 {
        l.write(&format!("sync/files/work/project/p{}/n{i}.md", i % 20), &format!("# Note {i}\n\n{}\n", "text ".repeat(200)));
    }
    let t = Instant::now();
    l.ok(&["sync"]);
    let first = t.elapsed();
    let t = Instant::now();
    l.ok(&["mount", "work", "m"]);
    let cold = t.elapsed();
    let warm = (0..5)
        .map(|_| {
            let t = Instant::now();
            l.ok(&["mount", "work", "m"]);
            t.elapsed()
        })
        .min()
        .unwrap();
    println!("store 1000: {first:?}, cold mount: {cold:?}, warm mount: {warm:?}");
    if !cfg!(debug_assertions) {
        assert!(warm < Duration::from_millis(250), "{warm:?}");
    }
}

#[test]
fn documents_for_another_instance() {
    let (a, b) = (Lab::new(), Lab::new());
    fs::create_dir_all(a.dir.join("sync/files/work/project/alpha")).unwrap();
    fs::write(a.dir.join("sync/files/work/project/alpha/plan.md"), "# Plan\n").unwrap();
    fs::write(a.dir.join("sync/files/work/project/alpha/mine.md"), "---\nvisibility: private\n---\nx\n").unwrap();
    a.ok(&["sync"]);
    let t = a.ok(&["transfer", "keygen", "key.pem"]);
    let public = t.lines().find(|l| l.starts_with("ed25519:")).unwrap().to_owned();
    assert_ne!(a.ord(&["transfer", "keygen", "key.pem"]).code, 0, "a key is never replaced");
    assert_ne!(a.ord(&["transfer", "export", "--project", "alpha", "--out", "x"]).code, 0);
    assert!(!a.dir.join("x").exists());
    let out = b.dir.join("in.scr.tar.zst");
    let out = out.to_str().unwrap();
    let t = a.ok(&["transfer", "export", "--project", "alpha", "--strip-private", "--sign", "key.pem", "--out", out]);
    assert!(t.contains("1 documents") && t.contains("left out"), "{t}");
    b.ok(&["transfer", "keygen", "other.pem"]);
    let wrong = b.ord(&["transfer", "import", "in.scr.tar.zst", "--domain", "personal", "--from", "ed25519:AAAA"]);
    assert!(wrong.code != 0 && wrong.err.contains("another key"), "{}", wrong.err);
    let t = b.ok(&["transfer", "import", "in.scr.tar.zst", "--domain", "personal", "--from", &public]);
    assert!(t.contains("Signed with the key") && t.contains("imported   personal/"), "{t}");
    assert!(b.ok(&["search", "Plan"]).contains("transfers"));
    let mut bytes = fs::read(b.dir.join("in.scr.tar.zst")).unwrap();
    let n = bytes.len() / 2;
    bytes[n] ^= 1;
    fs::write(b.dir.join("bad"), bytes).unwrap();
    assert_ne!(b.ord(&["transfer", "import", "bad", "--domain", "personal"]).code, 0);
}

#[cfg(unix)]
#[test]
fn validators_from_outside() {
    use std::os::unix::fs::PermissionsExt;
    let l = Lab::bare();
    let cfg = l.dir.join("config");
    copy(Path::new(&config()), &cfg);
    let r = l.ord(&["init", "sync", "--config", cfg.to_str().unwrap(), "--as", "user:me", "--machine", "laptop"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let put = |n: &str, t: &str| fs::write(l.dir.join("sync/files/work").join(n), t).unwrap();
    for n in ["a.md", "b.md", "c.md"] {
        put(n, "x\n");
    }
    l.ok(&["sync"]);
    assert!(l.ok(&["validate"]).contains("no problems"));
    let uri =
        |n: &str| fs::read_to_string(l.dir.join("sync/files/work").join(n)).unwrap().lines().find_map(|x| x.strip_prefix("uri: ").map(str::to_owned)).unwrap();
    // A circle that no single document shows.
    for (n, to) in [("a.md", "b.md"), ("b.md", "c.md"), ("c.md", "a.md")] {
        let t = fs::read_to_string(l.dir.join("sync/files/work").join(n)).unwrap();
        put(n, &format!("{t}\n[[bb:depends_on::{}]]\n", uri(to)));
    }
    l.ok(&["sync"]);
    let r = l.ord(&["validate"]);
    assert!(r.code == 1 && r.out.contains("depends on itself"), "{}{}", r.out, r.err);

    // Only exactly what was allowed runs.
    let hook = cfg.join("validators/shapes.py");
    let old = fs::read_to_string(&hook).unwrap();
    let trace = l.dir.join("trace");
    fs::write(&hook, format!("{old}\nopen({:?}, 'w')\n", trace)).unwrap();
    assert!(l.ord(&["validate"]).err.contains("not the file that was allowed"));
    assert!(!trace.exists());
    let allow = |text: &str| {
        fs::write(&hook, text).unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
        let f = cfg.join("scriptorium.toml");
        let t = fs::read_to_string(&f).unwrap();
        let hash = ordinatio_core::sha256::sha256_hex(text.as_bytes());
        let t: String = t
            .lines()
            .map(|l| if l.starts_with("allowed_hooks") { format!("allowed_hooks = [\"validators/shapes.py sha256:{hash}\"]\n") } else { format!("{l}\n") })
            .collect();
        fs::write(f, t).unwrap();
    };
    // It sees nothing of the caller's environment, and cannot hold up the check.
    allow("#!/bin/sh\necho \"{\\\"severity\\\": \\\"warning\\\", \\\"message\\\": \\\"$(env | grep -c SECRET) $(ls | grep -c .)\\\"}\"\n");
    let o = l.cmd(&["validate"]).env("MY_SECRET", "x").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success() && t.contains("0 0"), "{t}{}", String::from_utf8_lossy(&o.stderr));
    for (bad, why) in [
        ("#!/bin/sh\nsleep 60 & sleep 60\n", "longer than"),
        ("#!/bin/sh\nyes\n", "wrote too much"),
        ("#!/bin/sh\necho broken >&2; exit 3\n", "broken"),
        ("#!/bin/sh\necho hello\n", "no finding"),
        ("#!/no/such/program\n", "cannot be started"),
    ] {
        allow(bad);
        let from = Instant::now();
        let r = l.ord(&["validate", "--timeout", "2"]);
        assert!(r.code != 0 && r.err.contains(why), "{bad}: {}{}", r.out, r.err);
        assert!(from.elapsed() < Duration::from_secs(10));
    }
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let t = to.join(e.file_name());
        if e.path().is_dir() { copy(&e.path(), &t) } else { fs::write(t, fs::read(e.path()).unwrap()).unwrap() }
    }
}

#[test]
fn a_slice_in_one_file() {
    let l = Lab::new();
    let f = |n: &str, t: &str| fs::write(l.dir.join("sync/files/work").join(n), t).unwrap();
    f("open.md", "---\nvisibility: shared\n---\nfor all\n");
    f("mine.md", "---\nvisibility: private\n---\nonly me\n");
    l.ok(&["sync"]);
    let public = l.ok(&["transfer", "keygen", "k.pem"]).lines().find(|x| x.starts_with("ed25519:")).unwrap().to_owned();
    l.ok(&["bundle", "work", "--as", "agent:helper", "--out", "s", "--sign", "k.pem"]);
    // Opening it needs nothing but the file.
    let far = Lab::bare();
    fs::copy(l.dir.join("s"), far.dir.join("s")).unwrap();
    assert!(far.ord(&["bundle", "open", "s", "d", "--from", "ed25519:AA"]).err.contains("another key"));
    far.ok(&["bundle", "open", "s", "d", "--from", &public]);
    assert!(fs::read_to_string(far.dir.join("d/open.md")).unwrap().contains("for all"));
    assert!(far.dir.join("d/_index.md").exists() && !far.dir.join("d/mine.md").exists());
    assert!(fs::metadata(far.dir.join("d/open.md")).unwrap().permissions().readonly());
    assert!(far.ord(&["bundle", "open", "s", "d"]).err.contains("not empty"));
    assert_ne!(l.ord(&["transfer", "import", "s", "--domain", "work"]).code, 0, "another kind of bundle");
}

/// A Git branch, or a folder of a sync service, as the place where a slice is edited.
#[test]
fn a_git_branch_as_a_bridge() {
    let l = Lab::new();
    fs::write(l.dir.join("sync/files/work/a.md"), "---\nvisibility: shared\n---\none\n").unwrap();
    l.ok(&["sync"]);
    let git = |a: &[&str]| {
        let o = Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@example.com"]).args(a).current_dir(&l.dir).output().unwrap();
        assert!(o.status.success(), "{a:?} {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    git(&["init", "-q", "-b", "slice", "bridge"]);
    l.ok(&["mount", "work", "bridge"]);
    git(&["-C", "bridge", "add", "-A"]);
    git(&["-C", "bridge", "commit", "-qm", "slice"]);
    git(&["clone", "-q", "bridge", "elsewhere"]);
    let f = l.dir.join("elsewhere/a.md");
    fs::write(&f, fs::read_to_string(&f).unwrap().replace("one", "two")).unwrap();
    git(&["-C", "elsewhere", "commit", "-qam", "edit"]);
    git(&["-C", "bridge", "pull", "-q", "../elsewhere", "slice"]);
    l.ok(&["push", "bridge"]);
    l.ok(&["sync"]);
    assert!(fs::read_to_string(l.dir.join("sync/files/work/a.md")).unwrap().contains("two"));
    assert!(!git(&["-C", "bridge", "ls-files"]).contains("state.json"));
}

/// In an agent's folder, commands are the agent's, and it cannot redirect the instance.
#[test]
fn some_commands_need_a_person() {
    let l = Lab::new();
    l.ok(&["mount", "work", "agent", "--as", "agent:helper"]);
    let here = l.dir.join("agent");
    let text = |o: std::process::Output| (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned());
    for c in [&["remote", "set", "x:y"][..], &["remote", "off"], &["init", "z"], &["login", "https://x.example"], &["logout"], &["migrate"]] {
        let (ok, err) = text(l.cmd(c).current_dir(&here).output().unwrap());
        assert!(!ok && err.contains("Only a person can do this"), "{c:?}: {err}");
        // The same for a program that was started for an agent, wherever it goes.
        let (ok, err) = text(l.cmd(c).env("ORD_AS", "agent:helper").output().unwrap());
        assert!(!ok && err.contains("Only a person can do this"), "{c:?}: {err}");
    }
    assert!(l.ok(&["remote"]).contains("No remote is set"), "nothing was changed");
    // A person gets as far as asking rclone, which does not know `x`, or is not installed.
    // `remote.rs` tests what follows with a remote that exists.
    let (_, j) = l.json(&["remote", "set", "x:y"]);
    let code = j.get("error").and_then(|e| e.get("code")).and_then(Json::as_str);
    assert!(matches!(code, Some("RemoteFailed" | "NoRclone")), "{j}");
    l.ok(&["remote", "off"]);
}

/// FR-02 without a server: list, read and bring back older versions.
#[test]
fn versions_come_back() {
    let l = Lab::new();
    l.write(NOTE, SHARED);
    l.ok(&["sync"]);
    let before = l.read(NOTE);
    l.edit(NOTE, "one", "two");
    l.ok(&["sync"]);
    let (_, j) = l.json(&["log", NOTE]);
    let Some(Json::Arr(v)) = j.get("versions") else { panic!("{j}") };
    let old = v[1].get("version_id").unwrap().as_str().unwrap().to_owned();
    assert!(l.ok(&["log", NOTE]).contains("text changed (current)"));
    assert!(l.ok(&["show", NOTE]).contains("two") && l.ok(&["show", NOTE, "--version", &old]) == before);
    assert!(l.ord(&["restore", NOTE]).err.contains("ord log"));
    l.ok(&["restore", NOTE, "--version", &old]);
    assert_eq!(l.read(NOTE), before);
    // The same from a mounted folder, by the name that the file has there.
    l.ok(&["mount", "work", "m", "--as", "agent:helper"]);
    assert_eq!(l.ok(&["show", "m/note.md"]), before);
    fs::remove_file(l.dir.join(NOTE)).unwrap();
    l.ok(&["sync"]);
    assert_eq!(l.ord(&["show", NOTE]).code, 1);
    assert!(l.ok(&["log", NOTE]).contains("  deleted\n"));
    let r = l.ord(&["restore", "m/note.md"]);
    assert!(r.code == 1 && r.err.contains("not found"), "agents cannot bring documents back: {}", r.err);
    l.ok(&["restore", NOTE]);
    assert_eq!(l.read(NOTE), before);
    assert_eq!(l.ok(&["sync"]), "Everything is up to date.\n");
    l.ok(&["fsck"]);
    // Words that no document has all of.
    assert!(l.ok(&["search", "is there one walrus"]).starts_with("No document has all these words."));
}
