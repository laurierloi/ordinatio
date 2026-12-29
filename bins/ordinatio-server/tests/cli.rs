//! The `ord` program with a real server. `ORD_TEST_PG` as in the store tests.
mod common;
use common::*;
use ordinatio_core::json::Json;
use ordinatio_net::Request;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const ME: &[&str] = &["user:me"];

/// Builds the program that belongs to this source, like the test itself.
fn program() -> &'static Path {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let dir = Path::new(env!("CARGO_BIN_EXE_ordinatio-server")).parent().unwrap();
        let mut c = Command::new(env!("CARGO"));
        c.args(["build", "--offline", "--quiet", "-p", "ordinatio-cli"]).current_dir(env!("CARGO_MANIFEST_DIR"));
        if dir.ends_with("release") {
            c.arg("--release");
        }
        assert!(c.status().unwrap().success());
        dir.join("ord")
    })
}

struct Laptop<'a> {
    w: &'a World,
    dir: PathBuf,
}
impl<'a> Laptop<'a> {
    fn new(w: &'a World, name: &str) -> Self {
        let dir = w.dir.join(name);
        fs::create_dir_all(&dir).unwrap();
        Self { w, dir: dir.canonicalize().unwrap() }
    }
    fn cmd(&self, a: &[&str]) -> Command {
        let mut c = Command::new(program());
        c.args(a).current_dir(&self.dir).env("ORDINATIO_DATA", self.dir.join("data")).env("ORD_NO_KEYCHAIN", "1");
        for v in ["ORD_CTX", "ORD_SERVER", "ORD_TOKEN"] {
            c.env_remove(v);
        }
        c
    }
    fn run(&self, a: &[&str]) -> (i32, String, String) {
        let o = self.cmd(a).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
    }
    fn ok(&self, a: &[&str]) -> String {
        let (code, out, err) = self.run(a);
        assert_eq!(code, 0, "{a:?}\n{out}{err}");
        out
    }
    fn fails(&self, a: &[&str]) -> String {
        let (code, out, err) = self.run(a);
        assert_ne!(code, 0, "{a:?}\n{out}");
        err + &out
    }
    fn json(&self, a: &[&str]) -> Json {
        Json::parse(&self.ok(&[a, &["--json"]].concat())).unwrap()
    }
    /// Signs in through a browser, which this test plays.
    fn login(&self, provider: &str, sub: &str) -> String {
        self.w.idp.next("sub", s(sub));
        let mut c = self.cmd(&["login", &self.w.url, "--provider", provider, "--no-browser"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let url = BufReader::new(c.stderr.take().unwrap()).lines().map(Result::unwrap).find(|l| l.starts_with("http")).unwrap();
        let (status, back, page) = self.w.browse(&url);
        assert_eq!(status, 302, "{page}");
        // Something else on this computer calls the same address first.
        let base = back.split('?').next().unwrap();
        for wrong in ["/favicon.ico".to_owned(), format!("{base}?code=stolen&state=guess")] {
            let u = if wrong.starts_with('/') { base.replace("/callback", &wrong) } else { wrong };
            assert_eq!(Request::new("GET", u).send().unwrap().status, 404);
        }
        assert_eq!(Request::new("GET", back).send().unwrap().status, 200);
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success());
        String::from_utf8(o.stdout).unwrap()
    }
    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.dir.join(p)).unwrap()
    }
    fn write(&self, p: &str, t: &str) {
        let f = self.dir.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, t).unwrap();
    }
}

fn wait(what: &str, mut ready: impl FnMut() -> bool) -> Duration {
    let t = Instant::now();
    while !ready() {
        assert!(t.elapsed() < Duration::from_secs(20), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
    t.elapsed()
}

#[test]
fn working_with_a_server() {
    let Some(w) = World::start(false, "") else { return };
    let l = Laptop::new(&w, "laptop");
    assert!(l.fails(&["whoami"]).contains("ord login"));
    assert!(l.fails(&["login", "http://example.com"]).contains("not a safe address"));
    assert!(l.fails(&["login", &w.url]).contains("--provider with one of: "));
    let out = l.login("idp", "1001");
    assert!(out.contains("as user:me") && out.contains("only you can read"), "{out}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = fs::read_dir(l.dir.join("data")).unwrap().flatten().map(|e| e.path().join("login.json")).find(|p| p.exists()).unwrap();
        assert_eq!(fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(l.ok(&["whoami"]).starts_with("user:me at http"));

    // Files go to the server and come back on another machine.
    let new = l.ok(&["new", "task", "First idea", "--domain", "work"]);
    let path = new.lines().next().unwrap().to_owned();
    l.ok(&["mount", "everything", "m"]);
    assert!(l.read(&format!("m/{path}")).contains("First idea"));
    // Inside the mounted folder, a new document waits there for `ord push`.
    let o = l.cmd(&["new", "task", "Second idea", "--domain", "work"]).current_dir(l.dir.join("m")).output().unwrap();
    assert!(String::from_utf8(o.stdout).unwrap().contains("ord push"));
    assert!(l.fails(&["show", &path.replace("first", "second")]).contains("not"));
    assert!(l.ok(&["push", "m"]).contains("second-idea.md"));
    assert!(l.ok(&["show", &path.replace("first", "second")]).contains("Second idea"));
    l.write("m/work/plan.md", &format!("# Plan\n\nThe zebra crosses.\n\nSee [[{}]].\n", new.lines().nth(1).unwrap()));
    assert!(l.ok(&["push", "m"]).contains("plan.md"));
    assert!(l.ok(&["search", "zebra"]).contains("work/plan.md"));
    assert!(l.ok(&["show", "work/plan.md"]).contains("zebra"));
    l.ok(&["blob", "fetch", "work/plan.md", "--out", "copy.md"]);
    assert!(l.read("copy.md").contains("zebra"));
    assert!(l.ok(&["lint", "m/work/plan.md"]).contains("No problems"));
    assert!(l.ok(&["digest"]).starts_with("# Digest"));
    let graph = l.ok(&["graph", "export"]);
    assert!(graph.contains("references"), "{graph}");
    l.ok(&["pin", "work/plan.md"]);

    // An agent asks for what it may not do. The person reads it, and approves exactly that.
    l.write("m/work/inbox/proposals/stripes.md", "---\nvisibility: shared\n---\n# Stripes\n\nZebras have stripes.\n");
    l.ok(&["push", "m"]);
    let promote = ["promote", "work/inbox/proposals/stripes.md", "--to", "canonical", "--path", "rules/stripes.md"];
    assert!(l.fails(&[&promote[..], &["--as", "agent:helper"]].concat()).contains("ord request"));
    let t = l.ok(&[&["request", "Finished", "--as", "agent:helper", "--"], &promote[..]].concat());
    let r = t.trim_end().rsplit(' ').next().unwrap().to_owned();
    assert!(l.ok(&["digest"]).contains("Requests waiting for your approval (1)") && l.ok(&["approve"]).contains(&r));
    let t = l.ok(&["approve", &r]);
    assert!(t.contains("agent:helper") && t.contains("| Finished") && t.contains("| Zebras have stripes."), "{t}");
    let version = t.split(" --version ").last().unwrap().split_whitespace().next().unwrap().to_owned();
    l.fails(&["approve", &r, "--version", &version, "--as", "agent:helper"]);
    assert!(l.ok(&["approve", &r, "--version", &version]).contains("Promoted to"));
    assert!(l.ok(&["show", "work/rules/stripes.md"]).contains("Zebras"));
    l.fails(&["approve", &r, "--version", &version]);
    l.ok(&["push", "m"]);
    // It also asks to share something, to bring it back, and to erase it for good.
    let ask = |a: &[&str]| {
        let t = l.ok(&[&["request", "Finished", "--as", "agent:helper", "--"], a].concat());
        t.trim_end().rsplit(' ').next().unwrap().to_owned()
    };
    let shown = |r: &str| {
        let t = l.ok(&["approve", r]);
        let v = t.split(&format!("ord approve {r} --version ")).nth(1).map_or("", |x| x.split_whitespace().next().unwrap()).to_owned();
        (t, v)
    };
    let tiger = "work/tiger.md";
    l.write("m/work/tiger.md", "---\nvisibility: shared\n---\n# Tigers\n\nThey swim.\n");
    l.ok(&["push", "m"]);
    let address = l.read("m/work/tiger.md").lines().find_map(|x| x.strip_prefix("uri: ").map(str::to_owned)).unwrap();
    l.write("m/work/cat.md", &format!("See [[{address}]].\n"));
    l.ok(&["push", "m"]);
    let r = ask(&["share", tiger, "--with", "user:guest"]);
    let (t, version) = shown(&r);
    assert!(t.contains("Read by everyone, user:guest") && t.contains("| They swim."), "{t}");
    assert!(l.ok(&["approve", &r, "--version", &version]).contains("shared"));
    l.ok(&["push", "m"]);
    fs::remove_file(l.dir.join("m/work/tiger.md")).unwrap();
    l.ok(&["push", "m", "--confirm-deletes"]);
    l.fails(&["show", tiger]);
    let r = ask(&["restore", tiger]);
    let (t, version) = shown(&r);
    assert!(t.contains("deleted on 20") && t.contains("| They swim."), "{t}");
    l.ok(&["approve", &r, "--version", &version]);
    assert!(l.ok(&["show", tiger]).contains("They swim."));
    let r = ask(&["purge", tiger]);
    let (t, version) = shown(&r);
    for want in [
        "--confirm --version",
        "high: Nothing can bring it back",
        "Every version is gone for good",
        "These documents link to its address: scr://work/",
        "would be erased",
        "| They swim.",
    ] {
        assert!(t.contains(want), "{want}\n{t}");
    }
    // A legal hold comes first, and nothing is erased that changed since.
    l.ok(&["hold", tiger]);
    assert!(l.fails(&["approve", &r, "--version", &version]).contains("not what was shown"));
    assert!(shown(&r).0.contains("on legal hold"));
    l.ok(&["hold", tiger, "--off"]);
    assert!(l.fails(&["purge", tiger, "--confirm", "--version", "01JGY8X9K2M4N5P6Q7R8S9T0V1"]).contains("newer version"));
    l.fails(&["approve", &r, "--version", &version, "--as", "agent:helper"]);
    assert!(l.ok(&["approve", &r, "--version", &version]).contains("Erased scr://work/"));
    assert!(l.fails(&["restore", tiger]).contains("not found"));
    l.ok(&["push", "m"]);
    // A program runs on the person's computer, which must know the same one as the server.
    #[cfg(unix)]
    {
        let t = l.ok(&["request", "Finished", "--domain", "work", "--as", "agent:helper", "--", "action", "release", "1.0"]);
        let r = t.trim_end().rsplit(' ').next().unwrap().to_owned();
        let t = l.ok(&["approve", &r]);
        let version = t.split(" --version ").last().unwrap().split_whitespace().next().unwrap().to_owned();
        let go = |config: &[&str]| {
            let o = l.cmd(&[&["approve", &r, "--version", &version][..], config].concat()).env("HOME", &l.dir).output().unwrap();
            (o.status.success(), String::from_utf8(o.stderr).unwrap())
        };
        assert!(go(&[]).1.contains("--config is missing"));
        let repo = w.dir.join("config");
        let other = l.dir.join("other");
        let copied = Command::new("cp").arg("-R").args([&repo, &other]).status().unwrap();
        assert!(copied.success());
        let toml = fs::read_to_string(other.join("scriptorium.toml")).unwrap();
        fs::write(other.join("scriptorium.toml"), toml.replace("actions/release.sh sha256:", "actions/other.sh sha256:")).unwrap();
        let t = go(&["--config", other.to_str().unwrap()]);
        assert!(!t.0 && t.1.contains("another program"), "{t:?}");
        // The request is still open after both.
        let t = go(&["--config", repo.to_str().unwrap()]);
        assert!(t.0, "{t:?}");
        assert_eq!(l.read("ran"), "1.0\n");
        assert!(!go(&["--config", repo.to_str().unwrap()]).0);
    }

    // Two people edit: the second sees both texts and chooses.
    let d = Laptop::new(&w, "desktop");
    d.login("idp", "1001");
    d.ok(&["mount", "work", "m"]);
    let there = if d.dir.join("m/plan.md").exists() { "m/plan.md" } else { "m/work/plan.md" };
    let base = d.read(there);
    d.write(there, &base.replace("crosses", "sleeps"));
    d.ok(&["push", "m"]);
    l.write("m/work/plan.md", &base.replace("crosses", "runs"));
    assert_ne!(l.run(&["push", "m"]).0, 0);
    let diff = l.run(&["diff", "m/work/plan.md"]).1;
    assert!(diff.contains("-The zebra sleeps.") && diff.contains("+The zebra runs."), "{diff}");
    l.ok(&["resolve", "m/work/plan.md", "--ours"]);
    l.ok(&["push", "m"]);
    d.ok(&["push", "m"]);
    assert!(d.read(there).contains("runs"));

    // Sharing, also by a link that anyone can open until it is revoked.
    let g = Laptop::new(&w, "guest");
    g.login("idp", "2002");
    l.write("m/personal/visit.md", "# For guests\n\nThe key is under the mat.\n");
    l.ok(&["push", "m"]);
    let p = "personal/visit.md".to_owned();
    assert!(g.fails(&["show", &p]).contains("not"));
    l.ok(&["share", &p, "--with", "user:guest"]);
    assert!(g.ok(&["show", &p]).contains("For guests"));
    let out = l.ok(&["share", &p, "--link"]);
    let link = out.lines().find_map(|x| x.strip_prefix("Link: ")).unwrap().to_owned();
    let open = || Request::new("GET", &link).send().unwrap();
    assert!(open().status == 200 && String::from_utf8_lossy(&open().body).contains("For guests"));
    assert!(l.ok(&["shares"]).contains(&p));
    l.ok(&["unshare", &p]);
    assert_eq!(open().status, 404);
    g.fails(&["show", &p]);
    // A folder is shared only after a look at the list.
    assert!(l.ok(&["share", "personal/", "--recursive", "--with", "user:guest"]).contains("Nothing was shared yet"));
    g.fails(&["show", &p]);
    l.ok(&["share", "personal/", "--recursive", "--with", "user:guest", "--yes"]);
    g.ok(&["show", &p]);

    // Another instance gets a file, and what it sends back waits for a person.
    l.ok(&["transfer", "export", &path, "--out", "t.scr.tar.zst"]);
    assert!(g.fails(&["transfer", "export", &p, "--out", "t"]).contains("doc:export"));
    let t = l.ok(&["transfer", "import", "t.scr.tar.zst", "--domain", "personal"]);
    assert!(t.contains("Not signed") && t.contains("imported   personal/"), "{t}");
    assert!(
        w.sql("SELECT action FROM data_audit_log ORDER BY 1").contains("doc_export\ntransfer_import")
            || w.sql("SELECT string_agg(action, ',') FROM data_audit_log").contains("transfer_import")
    );

    // An older text, and a document that was deleted.
    let log = l.ok(&["log", "work/plan.md"]);
    let first = log.lines().last().unwrap().split(' ').next().unwrap().to_owned();
    assert!(log.contains("(current)") && log.contains("created"), "{log}");
    l.ok(&["restore", "work/plan.md", "--version", &first]);
    assert!(l.ok(&["show", "work/plan.md"]).contains("The zebra crosses."));
    g.fails(&["log", "work/plan.md"]);
    d.ok(&["push", "m"]);
    fs::remove_file(d.dir.join(there)).unwrap();
    d.ok(&["push", "m", "--confirm-deletes"]);
    l.fails(&["show", "work/plan.md"]);
    assert!(l.ok(&["show", "work/plan.md", "--version", &first]).contains("The zebra crosses."));
    g.fails(&["restore", "work/plan.md"]);
    l.ok(&["restore", "work/plan.md"]);
    assert!(l.ok(&["show", "work/plan.md"]).contains("The zebra crosses."));
    assert!(l.ok(&["search", "where does that zebra go"]).starts_with("No document has all these words."));

    // Erasing asks first.
    assert!(l.fails(&["purge", "work/plan.md"]).contains("--confirm"));
    l.ok(&["hold", "work/plan.md"]);
    assert!(g.fails(&["hold", "work/plan.md", "--off"]).contains("not"));
    assert!(l.fails(&["purge", "work/plan.md", "--confirm"]).contains("hold"));
    l.ok(&["hold", "work/plan.md", "--off"]);
    l.ok(&["purge", "work/plan.md", "--confirm"]);
    l.fails(&["show", "work/plan.md"]);
    assert!(l.fails(&["render", "work/plan.md"]).contains("does not exist for a team server"));

    // An old access token is replaced by itself, also by several programs at once.
    let f = fs::read_dir(l.dir.join("data")).unwrap().flatten().map(|e| e.path().join("login.json")).find(|p| p.exists()).unwrap();
    let j = fs::read_to_string(&f).unwrap();
    let at = j.find("\"expires_ms\":").unwrap() + 13;
    fs::write(&f, format!("{}1{}", &j[..at], &j[j[at..].find(',').unwrap() + at..])).unwrap();
    let many: Vec<_> = (0..4).map(|_| l.cmd(&["whoami"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()).collect();
    for c in many {
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    // After signing out nothing on this computer opens the server.
    let kept = fs::read_to_string(&f).unwrap();
    l.ok(&["logout"]);
    assert!(!f.exists() && l.fails(&["whoami"]).contains("ord login"));
    let old = Json::parse(&kept).unwrap();
    assert!(w.client(text(&old, "access_token")).get("/v1/me", &[]).is_err());
}

#[test]
fn a_folder_that_stays_current() {
    let Some(w) = World::start(false, "") else { return };
    let l = Laptop::new(&w, "laptop");
    l.login("idp", "1001");
    w.save(ME, "work/a.md", "---\nvisibility: shared\n---\none\n");
    let mut c = l.cmd(&["mount", "everything", "m", "--watch"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait("the first files", || l.dir.join("m/work/a.md").exists());
    w.save(ME, "work/b.md", "---\nvisibility: shared\n---\ntwo\n");
    let took = wait("a change from the server", || l.dir.join("m/work/b.md").exists());
    assert!(took < Duration::from_secs(5), "{took:?}");
    l.write("m/work/c.md", "three\n");
    let me = w.as_(ME);
    wait("a change from the folder", || me.get("/v1/documents", &[("what", "work/c.md")]).is_ok());
    assert!(c.try_wait().unwrap().is_none());
    c.kill().unwrap();
    c.wait().unwrap();
}

/// The exit gate of Batch 4: a cloud job gets its slice with the token of its platform,
/// works, sends its result, and leaves nothing behind.
#[test]
fn a_cloud_job() {
    let Some(w) = World::start(true, "") else { return };
    w.save(ME, "work/brief.md", "---\nvisibility: shared\n---\nDo the thing.\n");
    w.save(ME, "personal/secret.md", "nothing for agents\n");
    let l = Laptop::new(&w, "job");
    let t = w.idp.sign(vec![("iss", s(&w.idp.url)), ("sub", s("repo:org/x")), ("aud", s("ordinatio")), ("exp", Json::Int(secs() + 600))]);
    l.write("token", &t);
    l.ok(&["login", &w.url, "--workload", "ci", "--token-file", "token"]);
    let sh = "test -f brief.md || cd work; test -f brief.md && mkdir -p inbox && echo 'It is done.' > inbox/result.md";
    l.ok(&["mount", "work", "slice", "--ephemeral", "--", "sh", "-c", sh]);
    assert!(!l.dir.join("slice").exists());
    assert!(
        w.sql("SELECT d.path, v.author_id FROM documents d JOIN document_versions v ON v.uri = d.uri WHERE d.path LIKE '%result.md'").contains("agent:helper")
    );

    // A person hands a sandbox a token for one slice, and nothing else.
    let me = Laptop::new(&w, "laptop");
    me.login("idp", "1001");
    assert!(me.fails(&["token", "mint", "--agent", "agent:helper", "--ttl", "9d"]).contains("not a valid time"));
    let t = me.ok(&["token", "mint", "--agent", "agent:helper", "--slice", "work", "--ttl", "10m"]);
    let bare = Laptop::new(&w, "sandbox");
    let with = |a: &[&str]| bare.cmd(a).env("ORD_SERVER", &w.url).env("ORD_TOKEN", t.trim()).output().unwrap();
    let who = with(&["whoami"]);
    assert!(String::from_utf8_lossy(&who.stdout).starts_with("agent:helper for user:me"));
    assert!(with(&["show", "work/brief.md"]).status.success());
    assert!(!with(&["show", "personal/secret.md"]).status.success());
    assert!(!with(&["mount", "everything", "m"]).status.success());
    assert!(with(&["bundle", "work", "--out", "b"]).status.success());
    bare.ok(&["bundle", "open", "b", "opened"]);
    assert!(bare.dir.join("opened/brief.md").exists() || bare.dir.join("opened/work/brief.md").exists());
    assert!(with(&["validate", "--config", concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/scriptorium-personal")]).status.success());
    // `--as` does the same for each command.
    assert!(me.ok(&["--as", "agent:helper", "whoami"]).starts_with("agent:helper for user:me"));

    // A scheduled agent does its work once.
    let sh = "test -n \"$ORD_RUN\" && mkdir -p inbox && echo 'From the night.' > inbox/night.md";
    let run = |sh: &str, window: &str| me.run(&["run", "exec", "nightly", "--window", window, "--model", "m1", "--cost", "0.25", "--", "sh", "-c", sh]);
    let r = run(sh, "w1");
    assert!(r.0 == 0 && r.1.contains("night.md"), "{r:?}");
    assert!(run(sh, "w1").1.contains("nothing to do"));
    let r = run("exit 3", "w2");
    assert!(r.0 == 1 && r.1.contains("failed in its command"), "{r:?}");
    assert_eq!(w.sql("SELECT status, cost_usd FROM runs ORDER BY started_at"), "succeeded|0.250000\nfailed|0.250000");
    let list = me.json(&["run", "list"]);
    assert!(matches!(&list, Json::Arr(v) if v.len() == 2));
}

#[test]
fn signing_in_without_a_browser_here() {
    let Some(w) = World::start(false, "") else { return };
    let l = Laptop::new(&w, "far");
    let mut c = l.cmd(&["login", &w.url, "--provider", "idp", "--device"]).stderr(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stderr.take().unwrap()).read_line(&mut line).unwrap();
    let code = line.trim().rsplit(' ').next().unwrap();
    let (page, cookie) = w.device_question(code);
    assert_eq!(w.agree(&page, &cookie, "same-origin").0, 200);
    assert!(c.wait().unwrap().success());
    assert!(l.ok(&["whoami"]).starts_with("user:me"));
}

/// Over HTTPS, `ord` sends a token only to a server whose certificate is right.
#[test]
fn certificates_are_checked() {
    let Some(w) = World::start(false, "") else { return };
    let l = Laptop::new(&w, "laptop");
    let make = |name: &str, days: &str| {
        let o = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost", "-days", days])
            .args(["-addext", "subjectAltName=DNS:localhost", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.pem")])
            .current_dir(&l.dir)
            .output();
        o.is_ok_and(|o| o.status.success())
    };
    if !make("good", "2") || !make("other", "2") {
        eprintln!("skipped: no openssl program");
        return;
    }
    let proxy = "\
import socket,ssl,sys,threading
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('good.pem','good.key')
l=socket.create_server(('localhost',0)); print(l.getsockname()[1],flush=True)
def pump(a,b):
    try:
        while (d:=a.recv(65536)): b.sendall(d)
    except OSError: pass
    try: b.shutdown(2)
    except OSError: pass
def one(s):
    try: s=c.wrap_socket(s,server_side=True)
    except OSError: return
    u=socket.create_connection(('127.0.0.1',int(sys.argv[1])))
    threading.Thread(target=pump,args=(s,u),daemon=True).start(); pump(u,s)
while True: threading.Thread(target=one,args=(l.accept()[0],),daemon=True).start()
";
    let port = w.url.rsplit(':').next().unwrap();
    let mut p = Command::new("python3").args(["-c", proxy, port]).current_dir(&l.dir).stdout(Stdio::piped()).spawn().unwrap();
    let mut at = String::new();
    BufReader::new(p.stdout.take().unwrap()).read_line(&mut at).unwrap();
    let t = w.token(ME);
    let ask = |host: &str, ca: Option<&str>| {
        let mut c = l.cmd(&["whoami"]);
        c.env("ORD_SERVER", format!("https://{host}:{}", at.trim())).env("ORD_TOKEN", &t);
        if let Some(f) = ca {
            c.env("ORD_CA_FILE", l.dir.join(f));
        }
        c.output().unwrap()
    };
    let good = ask("localhost", Some("good.pem"));
    let (none, other, name) = (ask("localhost", None), ask("localhost", Some("other.pem")), ask("127.0.0.1", Some("good.pem")));
    let _ = p.kill();
    let _ = p.wait();
    assert!(good.status.success(), "{}", String::from_utf8_lossy(&good.stderr));
    for o in [none, other, name] {
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).to_lowercase().contains("certificate"), "{}", String::from_utf8_lossy(&o.stderr));
    }
}
