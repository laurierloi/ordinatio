//! Working with a team server: signing in, and the commands that go over the network.

use crate::args::{Args, usage};
use crate::instance::{Fail, base, io_problem, problem};
use crate::{Global, Out, Output, cp, done, gateway_output, gw, obj, share_output};
use ordinatio_client::HttpControlPlaneClient;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_driver_sync::{DiskWorkspace, StateFile, watch};
use ordinatio_engine::{Digest, PackReport, RequestView, ShareReport, SharedDocument, block_on, system_clock};
use ordinatio_gateway_core::{GatewayCore, GatewayError, Keep, MountState};
use ordinatio_net::{encode, is_safe_url};
use ordinatio_parser::ignore::{self, Ignore};
use ordinatio_protocol::*;
use std::cell::RefCell;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

json_struct! {
    pub struct Remote {
        pub url: String,
        pub principal: String,
        pub provider: String,
    }
}

json_struct! {
    /// What a sign-in left behind. The refresh token is in the keychain if there is one.
    pub struct Login {
        pub access_token: String,
        pub expires_ms: i64,
        pub refresh_token: Option<String>,
    }
}

/// An opened connection to a server.
pub struct Link {
    data: PathBuf,
    r: Remote,
    /// The agent that acts for the person, from `--as`.
    acting: Option<String>,
    /// Set by `ORD_TOKEN`: nothing is stored.
    fixed: Option<String>,
    agent_token: RefCell<Option<(String, i64)>>,
}

const MARGIN_MS: i64 = 5 * 60_000;

fn text<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}
fn int(j: &Json, k: &str) -> i64 {
    if let Some(Json::Int(n)) = j.get(k) { *n } else { 0 }
}
fn s(x: &str) -> Json {
    Json::Str(x.to_owned())
}

fn random() -> Result<String, Fail> {
    let b = ordinatio_crypto::random::<32>()
        .map_err(|e| problem("NoRandomness", "A secure sign-in in the browser is not possible here.", format!("{e}."), "ord login <server> --device"))?;
    Ok(base64::encode_url(&b))
}

/// Writes a file that only this user can read.
fn write_private(f: &Path, t: &str) -> std::io::Result<()> {
    let tmp = f.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&tmp)?.write_all(t.as_bytes())?;
    fs::rename(tmp, f)
}

/// The system's keychain, through the programs that come with it.
mod keychain {
    use super::*;
    const SERVICE: &str = "ordinatio";

    fn run(prog: &str, args: &[&str], input: &str) -> Option<String> {
        if std::env::var_os("ORD_NO_KEYCHAIN").is_some() {
            return None;
        }
        let mut c = Command::new(prog).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        c.stdin.take()?.write_all(input.as_bytes()).ok()?;
        let o = c.wait_with_output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim_end().to_owned())
    }

    /// True if the secret is stored and can be read back.
    pub fn put(name: &str, secret: &str) -> bool {
        // The secret goes through standard input, where other programs cannot see it.
        let ok = if cfg!(target_os = "macos") {
            run("security", &["-i"], &format!("add-generic-password -U -s {SERVICE} -a \"{name}\" -w \"{secret}\"\n")).is_some()
        } else {
            run("secret-tool", &["store", "--label=Ordinatio", "service", SERVICE, "account", name], secret).is_some()
        };
        ok && get(name).as_deref() == Some(secret)
    }
    pub fn get(name: &str) -> Option<String> {
        let r = if cfg!(target_os = "macos") {
            run("security", &["find-generic-password", "-s", SERVICE, "-a", name, "-w"], "")
        } else {
            run("secret-tool", &["lookup", "service", SERVICE, "account", name], "")
        };
        r.filter(|x| !x.is_empty())
    }
    pub fn remove(name: &str) {
        if cfg!(target_os = "macos") {
            run("security", &["delete-generic-password", "-s", SERVICE, "-a", name], "");
        } else {
            run("secret-tool", &["clear", "service", SERVICE, "account", name], "");
        }
    }
}

fn save_login(data: &Path, j: &Json) -> Result<(), Fail> {
    let account = data.to_string_lossy().into_owned();
    let refresh = Some(text(j, "refresh_token")).filter(|r| !r.is_empty());
    let in_keychain = refresh.is_some_and(|r| keychain::put(&account, r));
    let l = Login {
        access_token: text(j, "access_token").to_owned(),
        expires_ms: system_clock().0 + int(j, "expires_in") * 1000,
        refresh_token: refresh.filter(|_| !in_keychain).map(str::to_owned),
    };
    write_private(&data.join("login.json"), &l.to_json().to_string()).map_err(|e| io_problem("The sign-in cannot be saved.", e))
}

fn load_login(data: &Path) -> Option<Login> {
    Login::from_json(&Json::parse(&fs::read_to_string(data.join("login.json")).ok()?).ok()?).ok()
}

/// The server that a command is meant for, if it is not a synced folder.
pub fn find(g: &Global) -> Result<Option<Link>, Fail> {
    let env = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    let base = base()?;
    if let (Some(url), Some(t)) = (env("ORD_SERVER"), env("ORD_TOKEN")) {
        // A sandbox gets both from outside, and keeps neither.
        let me = HttpControlPlaneClient::new(&url, &t).get("/v1/me", &[]).map_err(cp)?;
        let data = base.join(format!("token-{}", &sha256::sha256_hex(url.as_bytes())[..12]));
        fs::create_dir_all(&data).map_err(|e| io_problem("The local data folder cannot be created.", e))?;
        let r = Remote { url, principal: text(&me, "principal").to_owned(), provider: String::new() };
        return Ok(Some(Link { data, r, acting: g.acting.clone(), fixed: Some(t), agent_token: RefCell::default() }));
    }
    let has = |d: &Path, f: &str| d.join(f).is_file();
    let name = g.ctx.clone().or_else(|| env("ORD_CTX"));
    let data = match name {
        Some(n) => base.join(n),
        None => {
            let all: Vec<PathBuf> =
                fs::read_dir(&base).into_iter().flatten().flatten().map(|e| e.path()).filter(|d| has(d, "instance.json") || has(d, "remote.json")).collect();
            match &all[..] {
                [one] => one.clone(),
                _ => return Ok(None),
            }
        }
    };
    let Ok(t) = fs::read_to_string(data.join("remote.json")) else { return Ok(None) };
    let r = Json::parse(&t).and_then(|j| Remote::from_json(&j)).map_err(|e| io_problem("The settings are damaged.", e))?;
    Ok(Some(Link { data, r, acting: g.acting.clone(), fixed: None, agent_token: RefCell::default() }))
}

impl Link {
    fn own_token(&self) -> Result<String, Fail> {
        if let Some(t) = &self.fixed {
            return Ok(t.clone());
        }
        let fresh = |l: &Login| l.expires_ms - system_clock().0 > MARGIN_MS;
        let out = || problem("SignInNeeded", "You are not signed in.", "There is no valid sign-in on this computer.", format!("ord login {}", self.r.url));
        if let Some(l) = load_login(&self.data).filter(fresh) {
            return Ok(l.access_token);
        }
        // A refresh token works once, so only one program at a time may use it.
        let lock = fs::File::create(self.data.join("login.lock")).map_err(|e| io_problem("The sign-in cannot be renewed.", e))?;
        lock.lock().map_err(|e| io_problem("The sign-in cannot be renewed.", e))?;
        let l = load_login(&self.data).ok_or_else(out)?;
        if fresh(&l) {
            return Ok(l.access_token);
        }
        let account = self.data.to_string_lossy();
        let Some(refresh) = l.refresh_token.or_else(|| keychain::get(&account)) else {
            // Programs have no refresh token; theirs is good until it ends.
            return if l.expires_ms > system_clock().0 { Ok(l.access_token) } else { Err(out()) };
        };
        let q = obj(vec![("grant_type", s("refresh_token")), ("refresh_token", s(&refresh))]);
        let j = HttpControlPlaneClient::new(&self.r.url, "").post("/v1/auth/token", &q).map_err(cp)?;
        save_login(&self.data, &j)?;
        Ok(text(&j, "access_token").to_owned())
    }

    /// A client with a token that is good for some minutes.
    pub fn client(&self) -> Result<HttpControlPlaneClient, Fail> {
        let own = self.own_token()?;
        let Some(agent) = self.acting.as_ref().filter(|a| **a != self.r.principal) else {
            return Ok(HttpControlPlaneClient::new(&self.r.url, &own));
        };
        let now = system_clock().0;
        if let Some((t, end)) = &*self.agent_token.borrow()
            && end - now > MARGIN_MS
        {
            return Ok(HttpControlPlaneClient::new(&self.r.url, t));
        }
        let j = HttpControlPlaneClient::new(&self.r.url, &own).post("/v1/tokens", &obj(vec![("agent", s(agent))])).map_err(cp)?;
        *self.agent_token.borrow_mut() = Some((text(&j, "access_token").to_owned(), now + int(&j, "expires_in") * 1000));
        Ok(HttpControlPlaneClient::new(&self.r.url, text(&j, "access_token")))
    }

    fn chain(&self) -> Vec<String> {
        let own = Some(self.r.principal.clone());
        self.acting.clone().filter(|a| *a != self.r.principal).into_iter().chain(own).collect()
    }
}

/// The server looks at the token alone. This is only what the interface asks for.
fn nobody(chain: &[String]) -> CallerContext {
    CallerContext {
        principal_id: chain[0].clone(),
        kind: PrincipalKind::Human,
        act_chain: chain[1..].to_vec(),
        roles: Default::default(),
        groups: Default::default(),
        capabilities: Default::default(),
        domains: Scope::All,
        projects: Scope::All,
        model_policy_floor: ModelPolicy::None,
        is_dreaming: false,
        expires_at: None,
    }
}

fn open_browser(url: &str) {
    let (prog, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("open", &[])
    } else if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else {
        ("xdg-open", &[])
    };
    let _ = Command::new(prog).args(args).arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

/// Waits for the browser to come back with a code.
fn receive(l: &TcpListener, state: &str) -> Result<String, Fail> {
    let lost = |why: &str| problem("SignInFailed", "You were not signed in.", why, "ord login, once more");
    l.set_nonblocking(true).map_err(|e| io_problem("The sign-in cannot be received.", e))?;
    let until = Instant::now() + Duration::from_secs(300);
    while Instant::now() < until {
        let Ok((mut c, _)) = l.accept() else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let _ = c.set_nonblocking(false);
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        let mut first = String::new();
        let _ = BufReader::new((&mut c).take(8192)).read_line(&mut first);
        let query = first.split(' ').nth(1).and_then(|t| t.strip_prefix("/callback?")).unwrap_or("");
        let get = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").to_owned();
        // Browsers also ask for an icon, and other pages could call this address.
        let good = get("state") == state && !get("code").is_empty();
        let (code, body) = if good { ("200 OK", "You are signed in. You can close this page.") } else { ("404 Not Found", "Nothing here.") };
        let _ = write!(c, "HTTP/1.1 {code}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        if good {
            return Ok(get("code"));
        }
    }
    Err(lost("The browser did not come back within five minutes."))
}

pub fn login(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["provider", "workload", "token-file", "name"], &["device", "no-browser"])?;
    a.at_most(1)?;
    let old = find(&Global { acting: None, ..g.clone() })?;
    let url = match (a.positional.first(), &old) {
        (Some(u), _) => u.trim_end_matches('/').to_owned(),
        (None, Some(l)) => l.r.url.clone(),
        (None, None) => return Err(usage("The server's address is missing.", "ord login https://<server>")),
    };
    if !is_safe_url(&url) {
        return Err(usage(format!("`{url}` is not a safe address."), "It must start with https://"));
    }
    let c = HttpControlPlaneClient::new(&url, "");
    let j = if let Some(p) = a.get("workload") {
        let t = workload_token(a.get("token-file"))?;
        c.post("/v1/auth/token", &obj(vec![("grant_type", s("workload")), ("provider", s(p)), ("token", s(&t))])).map_err(cp)?
    } else {
        let provider = match a.get("provider") {
            Some(p) => p.to_owned(),
            None => {
                let all = c.get("/v1/auth/providers", &[]).map_err(cp)?;
                let Json::Arr(all) = all else { return Err(usage("The server names no sign-in service.", "Ask the administrator")) };
                let people: Vec<&str> = all.iter().filter(|p| text(p, "kind") != "workload_jwt").map(|p| text(p, "id")).collect();
                match people[..] {
                    [one] => one.to_owned(),
                    _ => return Err(usage("There are several ways to sign in, or none.", format!("Add --provider with one of: {}", people.join(", ")))),
                }
            }
        };
        if a.flag("device") { device_login(&c, &provider)? } else { browser_login(&c, &url, &provider, !a.flag("no-browser"))? }
    };
    let me = HttpControlPlaneClient::new(&url, text(&j, "access_token")).get("/v1/me", &[]).map_err(cp)?;
    let name = a.get("name").map_or_else(|| text(&me, "instance").to_owned(), str::to_owned);
    if !uri::is_slug(&name) {
        return Err(usage(format!("`{name}` is not a valid name."), "Add --name <name>, in lowercase letters"));
    }
    let data = base()?.join(&name);
    if data.join("instance.json").exists() {
        return Err(problem(
            "NameTaken",
            format!("There is already a synced folder called `{name}`."),
            "Each context needs a name of its own.",
            "Add --name <name>",
        ));
    }
    fs::create_dir_all(&data).map_err(|e| io_problem("The local data folder cannot be created.", e))?;
    let r =
        Remote { url: url.clone(), principal: text(&me, "principal").to_owned(), provider: a.get("workload").or(a.get("provider")).unwrap_or("").to_owned() };
    save_login(&data, &j)?;
    fs::write(data.join("remote.json"), format!("{}\n", r.to_json())).map_err(|e| io_problem("The settings cannot be saved.", e))?;
    let mut t = format!("Signed in to {url} as {}. This context is called `{name}`.\n", r.principal);
    if load_login(&data).is_some_and(|l| l.refresh_token.is_some()) {
        t.push_str("There is no keychain here, so the sign-in is stored in a file that only you can read.\n");
    }
    done(t, obj(vec![("context", s(&name)), ("principal", s(&r.principal)), ("url", s(&url))]))
}

fn browser_login(c: &HttpControlPlaneClient, url: &str, provider: &str, open: bool) -> Result<Json, Fail> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| io_problem("The sign-in cannot be received.", e))?;
    let port = l.local_addr().map_err(|e| io_problem("The sign-in cannot be received.", e))?.port();
    let (state, verifier) = (random()?, random()?);
    let h = sha256::sha256_hex(verifier.as_bytes());
    let bytes: Vec<u8> = (0..32).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
    let to = format!(
        "{url}/v1/auth/login?provider={}&redirect_uri=http://127.0.0.1:{port}/callback&state={state}&code_challenge={}&code_challenge_method=S256",
        encode(provider),
        base64::encode_url(&bytes)
    );
    eprintln!("Sign in here:\n{to}");
    if open {
        open_browser(&to);
    }
    let code = receive(&l, &state)?;
    c.post("/v1/auth/token", &obj(vec![("grant_type", s("authorization_code")), ("code", s(&code)), ("code_verifier", s(&verifier))])).map_err(cp)
}

fn device_login(c: &HttpControlPlaneClient, provider: &str) -> Result<Json, Fail> {
    let d = c.post("/v1/auth/device", &obj(vec![("provider", s(provider))])).map_err(cp)?;
    eprintln!("Open {} on any device and enter {}", text(&d, "verification_uri"), text(&d, "user_code"));
    let until = Instant::now() + Duration::from_secs(int(&d, "expires_in").max(0) as u64);
    let q = obj(vec![("grant_type", s("device_code")), ("device_code", s(text(&d, "device_code")))]);
    loop {
        std::thread::sleep(Duration::from_secs(int(&d, "interval").clamp(1, 60) as u64));
        match c.post("/v1/auth/token", &q) {
            Err(e) if e.status == 428 && Instant::now() < until => {}
            r => return r.map_err(cp),
        }
    }
}

/// The token that a cloud platform gives its jobs.
fn workload_token(file: Option<&str>) -> Result<String, Fail> {
    if let Some(f) = file {
        return fs::read_to_string(f).map(|t| t.trim().to_owned()).map_err(|e| io_problem(&format!("`{f}` cannot be read."), e));
    }
    let env = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    let (Some(url), Some(t)) = (env("ACTIONS_ID_TOKEN_REQUEST_URL"), env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")) else {
        return Err(usage("There is no workload token.", "Add --token-file <file>, or run this in a GitHub Actions job with `id-token: write`"));
    };
    let r = ordinatio_net::Request::new("GET", format!("{url}&audience=ordinatio")).header("Authorization", &format!("Bearer {t}")).send();
    let r = r.map_err(|e| io_problem("The platform did not give a token.", e))?;
    let j = Json::parse(&String::from_utf8_lossy(&r.body)).unwrap_or(Json::Null);
    match text(&j, "value") {
        "" => Err(io_problem("The platform did not give a token.", format!("status {}", r.status))),
        v => Ok(v.to_owned()),
    }
}

fn logout(l: &Link) -> Out {
    // Also when the server is away, this computer forgets the sign-in.
    let told = l.client().and_then(|c| c.post("/v1/auth/logout", &obj(vec![])).map_err(cp));
    keychain::remove(&l.data.to_string_lossy());
    let _ = fs::remove_file(l.data.join("login.json"));
    let _ = fs::remove_file(l.data.join("remote.json"));
    let note = if told.is_ok() { "" } else { "The server could not be told; the session there ends by itself.\n" };
    done(format!("Signed out.\n{note}"), obj(vec![("signed_out", Json::Bool(true)), ("server_told", Json::Bool(told.is_ok()))]))
}

fn as_report<T: JsonCodec>(j: &Json) -> Result<T, Fail> {
    T::from_json(j).map_err(|e| problem("UnexpectedAnswer", "The server's answer was not understood.", format!("{}.", e.0), "Update `ord`"))
}

fn with_gateway<T>(
    l: &Link,
    root: &Path,
    state: MountState,
    f: impl FnOnce(&mut GatewayCore<'_, HttpControlPlaneClient, DiskWorkspace>) -> Result<T, GatewayError>,
) -> Result<T, Fail> {
    let w = DiskWorkspace::new(root).map_err(|e| io_problem("The mounted folder cannot be used.", e))?;
    let file = StateFile::new(&l.data, w.root());
    let ctx = nobody(&l.chain());
    let c = l.client()?;
    let mut g = GatewayCore { control: &c, workspace: &w, ctx: &ctx, state, ignore: Ignore::new(&ignore::default_file(&[])) };
    let r = f(&mut g);
    file.save(&g.state).map_err(|e| io_problem("The mount state cannot be saved.", e))?;
    r.map_err(gw)
}

/// The mounted folder that a path is in.
fn mounted(l: &Link, what: &str) -> Result<(PathBuf, String, MountState), Fail> {
    let abs = std::path::absolute(what).unwrap_or_else(|_| PathBuf::from(what));
    let abs = match (abs.parent().and_then(|p| p.canonicalize().ok()), abs.file_name()) {
        (Some(d), Some(n)) => d.join(n),
        _ => abs,
    };
    for up in abs.ancestors() {
        if let Some(state) = StateFile::new(&l.data, up).load() {
            let rel = abs.strip_prefix(up).unwrap_or(&abs).to_string_lossy().replace('\\', "/");
            return Ok((up.to_owned(), rel, state));
        }
    }
    Err(problem(
        "NotMounted",
        format!("`{what}` is not in a mounted folder."),
        "This command works on files that `ord mount` delivered.",
        "ord mount <slice> <dir>",
    ))
}

/// A mounted folder keeps the caller that it was mounted for.
fn as_mounted(mut l: Link, m: &MountState) -> Result<Link, Fail> {
    crate::check_mount(l.acting.as_ref(), m)?;
    l.acting = m.principal.first().cloned().filter(|p| *p != l.r.principal);
    Ok(l)
}

fn mount(raw: &[String], l: Link, g: &Global) -> Out {
    let a = Args::parse(raw, &["driver", "env"], &["watch", "ephemeral"])?;
    a.at_most(2)?;
    let slice = a.need(0, "slice")?.to_owned();
    let dir = PathBuf::from(a.need(1, "dir")?);
    let w = DiskWorkspace::new(&dir).map_err(|e| io_problem("The folder cannot be used.", e))?;
    let root = w.root().to_owned();
    let file = StateFile::new(&l.data, &root);
    let chain = l.chain();
    let state = match file.load() {
        Some(m) if m.slice_id == slice && m.principal == chain => m,
        old => {
            if !crate::is_free(&root) {
                let why = if old.is_some() { "It holds another slice, or was mounted by someone else." } else { "It is not empty." };
                return Err(problem("BadMountPoint", "A slice cannot be mounted here.", why, "Choose an empty folder"));
            }
            MountState::new(&slice, &chain.iter().map(String::as_str).collect::<Vec<_>>())
        }
    };
    let r = with_gateway(&l, &root, state, |g| block_on(g.hydrate()))?;
    let out = gateway_output(&r);
    if a.flag("ephemeral") {
        // A token of the agent's own is all that a job in the cloud has to work with.
        let own: &[&str] = if l.fixed.is_some() && l.r.principal == chain[0] { &["ORD_SERVER", "ORD_TOKEN"] } else { &[] };
        let push = |m| with_gateway(&l, &root, m, |g| block_on(g.push(false)));
        return crate::ephemeral(&push, &chain[0], &root, &file, &a, own, out, g.json);
    }
    if !a.flag("watch") {
        let t = if r.written.len() > 20 { format!("{} files written\n", r.written.len()) } else { out.text };
        return Ok(Output { text: format!("{t}Mounted `{slice}` in {}\n", root.display()), ..out });
    }
    crate::emit(&out, g.json);
    // A second thread listens to the server and leaves a mark when something changes.
    let marks = l.data.join("changes").join(&sha256::sha256_hex(root.to_string_lossy().as_bytes())[..16]);
    fs::create_dir_all(&marks).map_err(|e| io_problem("The local data folder cannot be used.", e))?;
    let ears = Link { data: l.data.clone(), r: l.r.clone(), acting: l.acting.clone(), fixed: l.fixed.clone(), agent_token: RefCell::default() };
    let (m2, s2) = (marks.join("seen"), slice);
    std::thread::spawn(move || {
        let mut seen = -1;
        let mut n = 0u64;
        loop {
            if let Ok(c) = ears.client() {
                let _ = c.listen(&s2, seen.max(0), &mut |e| {
                    let at = Json::parse(&e.data).map_or(0, |j| int(&j, "seq"));
                    if at > seen {
                        seen = at;
                        n += 1;
                        let _ = fs::write(&m2, n.to_string());
                    }
                    true
                });
            }
            // After a lost connection something may have been missed.
            n += 1;
            let _ = fs::write(&m2, n.to_string());
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    let mut failed = None;
    watch(&[root.clone(), marks], Duration::from_millis(500), Duration::from_millis(300), || {
        let again = file.load().ok_or_else(|| problem("NotMounted", "The mount state is gone.", "Its file was deleted.", "Mount the slice again"));
        match again.and_then(|m| with_gateway(&l, &root, m, |g| block_on(g.push(false)))) {
            Ok(r) => {
                if r.pushed.len() + r.deleted.len() + r.written.len() + r.removed.len() + r.conflicts.len() + r.errors.len() > 0 {
                    crate::emit(&gateway_output(&r), g.json);
                }
                true
            }
            // Without a connection, edits wait in the folder.
            Err(e) if e.code == "ServerUnreachable" => true,
            Err(e) => {
                failed = Some(e);
                false
            }
        }
    });
    failed.map_or_else(|| done("", Json::Null), Err)
}

/// Runs a command on the server. `None` means that it exists only for synced folders.
pub fn run(cmd: &str, raw: &[String], l: Link, g: &Global) -> Option<Out> {
    Some(match cmd {
        "logout" => logout(&l),
        "whoami" => whoami(&l),
        "token" => token(raw, &l),
        "mount" => mount(raw, l, g),
        "push" => push(raw, l),
        "diff" => diff(raw, l),
        "resolve" => resolve(raw, l),
        "search" => search(raw, &l),
        "show" => show(raw, &l),
        "log" => log(raw, &l),
        "restore" => restore(raw, &l),
        "new" => new(raw, &l),
        "lint" => lint(raw, &l),
        "promote" => promote(raw, &l),
        "pin" => pin(raw, &l),
        "hold" => hold(raw, &l),
        "share" => share(raw, &l),
        "unshare" => unshare(raw, &l),
        "shares" => shares(raw, &l),
        "digest" => digest(raw, &l),
        "request" => crate::ask::request(raw, &l),
        "approve" => crate::ask::approve(raw, &l, g),
        "action" => crate::ask::action(raw, None, &l.chain()[0], g.json),
        "graph" => graph(raw, &l),
        "blob" => blob(raw, &l),
        "apply" => apply(raw, &l),
        "purge" => purge(raw, &l),
        "run" => agent_run(raw, &l),
        "validate" => validate(raw, &l),
        "bundle" => crate::bundle::run(raw, &|slice| {
            let chain = l.chain();
            let files = crate::bundle::collect(&l.client()?, &nobody(&chain), slice, &chain).map_err(gw)?;
            Ok((chain, files))
        }),
        "transfer" => transfer(raw, &l),
        _ => return None,
    })
}

fn whoami(l: &Link) -> Out {
    let me = l.client()?.get("/v1/me", &[]).map_err(cp)?;
    let list = |k: &str| me.get(k).and_then(|v| Vec::<String>::from_json(v).ok()).unwrap_or_default().join(", ");
    let on = Some(list("act_chain")).filter(|x| !x.is_empty()).map(|x| format!(" for {x}")).unwrap_or_default();
    done(format!("{}{on} at {}\nDomains: {}\nSlices: {}\n", text(&me, "principal"), l.r.url, list("domains"), list("slices")), me)
}

/// `90s`, `30m`, `2h`, at most a day.
fn seconds(x: &str) -> Option<i64> {
    let (n, unit) = x.split_at_checked(x.len().checked_sub(1)?)?;
    let n: i64 = n.parse().ok().filter(|n| *n > 0 && *n <= 86_400)?;
    let f = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };
    Some(n * f).filter(|t| (60..=86_400).contains(t))
}

fn token(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["agent", "slice", "ttl", "domain", "project"], &["dreaming"])?;
    a.at_most(1)?;
    const HOW: &str = "ord token mint --agent <agent> [--slice <slice>] [--ttl 1h]";
    if a.need(0, "mint")? != "mint" {
        return Err(usage("The only token command is `mint`.", HOW));
    }
    let agent = a.get("agent").ok_or_else(|| usage("--agent is missing.", HOW))?;
    let mut q = vec![("agent", s(agent)), ("dreaming", Json::Bool(a.flag("dreaming")))];
    if let Some(t) = a.get("ttl") {
        q.push(("ttl_seconds", Json::Int(seconds(t).ok_or_else(|| usage(format!("`{t}` is not a valid time."), "Use for example 30m or 2h, at most 24h"))?)));
    }
    for k in ["slice", "domain", "project"] {
        q.extend(a.get(k).map(|v| (k, s(v))));
    }
    let j = l.client()?.post("/v1/tokens", &obj(q)).map_err(cp)?;
    done(format!("{}\n", text(&j, "access_token")), j)
}

fn push(raw: &[String], l: Link) -> Out {
    let a = Args::parse(raw, &[], &["confirm-deletes", "remove"])?;
    a.at_most(1)?;
    let (root, _, m) = mounted(&l, a.need(0, "dir")?)?;
    let l = as_mounted(l, &m)?;
    let r = with_gateway(&l, &root, m, |g| block_on(g.push(a.flag("confirm-deletes"))))?;
    let mut out = gateway_output(&r);
    if a.flag("remove") {
        crate::remove_folder(&root, &StateFile::new(&l.data, &root), &r, &mut out)?;
    }
    Ok(out)
}

fn diff(raw: &[String], l: Link) -> Out {
    let a = Args::parse(raw, &[], &[])?;
    a.at_most(1)?;
    let (root, rel, m) = mounted(&l, a.need(0, "path")?)?;
    let l = as_mounted(l, &m)?;
    let (mine, theirs) = with_gateway(&l, &root, m, |g| block_on(g.compare(&rel)))?;
    crate::diff_output(&theirs, &mine, format!("{rel} (newest)"), format!("{rel} (yours)"))
}

fn resolve(raw: &[String], l: Link) -> Out {
    let a = Args::parse(raw, &[], &["ours", "theirs", "merged"])?;
    a.at_most(1)?;
    let what = a.need(0, "path")?;
    let keep = match (a.flag("ours") || a.flag("merged"), a.flag("theirs")) {
        (true, false) => Keep::Ours,
        (false, true) => Keep::Theirs,
        _ => return Err(usage("Say which text to keep.", format!("ord resolve {what} --ours, --theirs or --merged"))),
    };
    let (root, rel, m) = mounted(&l, what)?;
    let l = as_mounted(l, &m)?;
    Ok(gateway_output(&with_gateway(&l, &root, m, |g| block_on(g.resolve(&rel, keep)))?))
}

fn search(raw: &[String], l: &Link) -> Out {
    let (q, _) = crate::search_request(raw)?;
    let c = l.client()?;
    let r = block_on(c.search(&nobody(&l.chain()), q)).map_err(cp)?;
    crate::search_output(&r)
}

fn fetch(l: &Link, what: &str, version: Option<&str>) -> Result<(Document, Vec<u8>), Fail> {
    let mut q = vec![("what", what)];
    q.extend(version.map(|v| ("version", v)));
    let j = l.client()?.get("/v1/documents", &q).map_err(cp)?;
    let d = as_report(j.get("document").unwrap_or(&Json::Null))?;
    Ok((d, base64::decode(text(&j, "content_base64")).unwrap_or_default()))
}

fn show(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["version"], &[])?;
    a.at_most(1)?;
    let (d, b) = fetch(l, a.need(0, "uri|path")?, a.get("version"))?;
    crate::show_output(&d, b)
}

fn log(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &[], &[])?;
    a.at_most(1)?;
    let j = l.client()?.get("/v1/documents/history", &[("what", a.need(0, "uri|path")?)]).map_err(cp)?;
    crate::log_output(&as_report(&j)?)
}

fn restore(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["version"], &[])?;
    a.at_most(1)?;
    let what = a.need(0, "uri|path")?;
    let mut q = vec![("what", s(what))];
    q.extend(a.get("version").map(|v| ("version", s(v))));
    let j = l.client()?.post("/v1/documents/restore", &obj(q)).map_err(cp)?;
    crate::restore_output(what, &as_report(&j)?)
}

fn new(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["domain", "project"], &["print"])?;
    a.at_most(2)?;
    let c = l.client()?;
    let domain = match a.get("domain") {
        Some(d) => d.to_owned(),
        None => {
            let me = c.get("/v1/me", &[]).map_err(cp)?;
            let all = me.get("domains").and_then(|v| Vec::<String>::from_json(v).ok()).unwrap_or_default();
            match &all[..] {
                [one] => one.clone(),
                _ => return Err(usage("There are several domains.", format!("Add --domain with one of: {}", all.join(", ")))),
            }
        }
    };
    let mut q = vec![("type", s(a.need(0, "type")?)), ("title", s(a.need(1, "title")?)), ("domain", s(&domain))];
    q.extend(a.get("project").map(|p| ("project", s(p))));
    let n = c.post("/v1/documents/new", &obj(q)).map_err(cp)?;
    let path = format!("{domain}/{}", text(&n, "path"));
    if a.flag("print") {
        return done(text(&n, "text"), obj(vec![("path", s(&path)), ("text", s(text(&n, "text")))]));
    }
    if let Ok((root, _, m)) = mounted(l, "./_") {
        return crate::draft(&root, &m, &domain, text(&n, "path"), text(&n, "text"));
    }
    let q = CommitRequest {
        domain,
        path: text(&n, "path").to_owned(),
        content_base64: base64::Bytes(text(&n, "text").as_bytes().to_vec()),
        base_version_id: None,
        mime_type: None,
    };
    let r = block_on(c.commit(&nobody(&l.chain()), q)).map_err(cp)?;
    done(format!("{path}\n{}\n", r.uri), obj(vec![("uri", r.uri.to_json()), ("path", s(&path)), ("version_id", s(&r.version_id))]))
}

fn lint(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["tier"], &[])?;
    a.at_most(1)?;
    let what = a.need(0, "path")?;
    let b = fs::read(what).map_err(|e| io_problem(&format!("`{what}` cannot be read."), e))?;
    let (_, rel, m) = mounted(l, what)?;
    let (domain, path) = match rel.split_once('/') {
        Some((d, p)) if m.domain_prefixed => (d.to_owned(), p.to_owned()),
        _ => (m.domains.first().cloned().unwrap_or_default(), rel),
    };
    let mut q = vec![("domain", s(&domain)), ("path", s(&path)), ("content_base64", s(&base64::encode(&b)))];
    q.extend(a.get("tier").map(|t| ("tier", s(t))));
    let j = l.client()?.post("/v1/documents/check", &obj(q)).map_err(cp)?;
    let get = |k: &str| j.get(k).and_then(|v| Vec::<ErrorPayload>::from_json(v).ok()).unwrap_or_default();
    crate::lint_output(what, &get("errors"), &get("warnings"))
}

fn promote(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, crate::PROMOTE, &["derived", "attest-trust"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri")?;
    let c = l.client()?;
    if let Some(why) = a.get("reject") {
        let j = c.post("/v1/documents/reject", &obj(vec![("what", s(what)), ("reason", s(why))])).map_err(cp)?;
        return done(format!("Rejected {what}\n"), j);
    }
    if a.flag("attest-trust") && a.get("version").is_none() {
        let (d, new) = fetch(l, what, None)?;
        let old = a.get("into").map(|w| fetch(l, w, None)).transpose()?;
        let version = old.iter().fold(d.current_version_id.clone(), |v, o| format!("{v}.{}", o.0.current_version_id));
        return crate::read_first(&a, what, &version, &new, old.as_ref().map(|o| &o.1[..]));
    }
    if let Some(into) = a.get("into") {
        let j = c
            .post(
                "/v1/documents/accept",
                &obj(vec![
                    ("what", s(what)),
                    ("into", s(into)),
                    ("version", a.get("version").map(str::to_owned).to_json()),
                    ("attest_trust", Json::Bool(a.flag("attest-trust"))),
                ]),
            )
            .map_err(cp)?;
        return crate::done_with(format!("Updated {into} from the proposal\n"), into, j);
    }
    let (d, _) = fetch(l, what, None)?;
    let r = block_on(c.promote(&nobody(&l.chain()), crate::promote_request(&a, &d)?)).map_err(cp)?;
    crate::promote_output(&r)
}

fn pin(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &[], &["off"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri")?;
    let j = l.client()?.post("/v1/documents/pin", &obj(vec![("what", s(what)), ("off", Json::Bool(a.flag("off")))])).map_err(cp)?;
    done(format!("{} {what}\n", if a.flag("off") { "Unpinned" } else { "Pinned" }), j)
}

fn hold(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &[], &["off"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri|path")?;
    let j = l.client()?.post("/v1/documents/hold", &obj(vec![("what", s(what)), ("off", Json::Bool(a.flag("off")))])).map_err(cp)?;
    crate::hold_output(what, text(&j, "uri"), !a.flag("off"))
}

fn share(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["with", "version"], &["write", "recursive", "yes", "dry-run", "link"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri|path|folder")?;
    let mut with: Vec<String> = a.all("with").into_iter().map(str::to_owned).collect();
    if a.flag("link") {
        with.push("link".into());
    }
    let recursive = a.flag("recursive");
    let apply = !a.flag("dry-run") && (!recursive || a.flag("yes"));
    let q = vec![
        ("what", s(what)),
        ("with", with.to_json()),
        ("write", Json::Bool(a.flag("write"))),
        ("recursive", Json::Bool(recursive)),
        ("apply", Json::Bool(apply)),
        ("version", a.get("version").map_or(Json::Null, s)),
    ];
    let j = l.client()?.post("/v1/share", &obj(q)).map_err(cp)?;
    let r: ShareReport = as_report(j.get("report").unwrap_or(&Json::Null))?;
    let mut o = share_output(&r, if apply { "shared" } else { "would share" }, !apply);
    let more = if recursive { " --recursive" } else { "" };
    if let Some(u) = j.get("link").and_then(Json::as_str) {
        o.text.push_str(&format!("Link: {u}\nAnyone who has this link can read it, without signing in. It is shown only now.\n"));
    }
    if apply && !r.changed.is_empty() {
        o.text.push_str(&format!("Revoke it with: ord unshare \"{what}\"{more}\n"));
    } else if !apply {
        o.text.push_str(if recursive && !a.flag("dry-run") {
            "Nothing was shared yet. Add --yes to share these documents.\n"
        } else {
            "Nothing was shared.\n"
        });
    }
    if let Json::Obj(f) = &mut o.json {
        f.push(("link".into(), j.get("link").cloned().unwrap_or(Json::Null)));
    }
    Ok(o)
}

fn unshare(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["with", "version"], &["recursive", "dry-run", "link"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri|path|folder")?;
    let mut with: Vec<String> = a.all("with").into_iter().map(str::to_owned).collect();
    if a.flag("link") {
        with.push("link".into());
    }
    let apply = !a.flag("dry-run");
    let q = vec![
        ("what", s(what)),
        ("with", with.to_json()),
        ("recursive", Json::Bool(a.flag("recursive"))),
        ("apply", Json::Bool(apply)),
        ("version", a.get("version").map_or(Json::Null, s)),
    ];
    let j = l.client()?.post("/v1/unshare", &obj(q)).map_err(cp)?;
    let r: ShareReport = as_report(j.get("report").unwrap_or(&Json::Null))?;
    Ok(crate::unshare_output(&r, what, apply))
}

fn shares(raw: &[String], l: &Link) -> Out {
    Args::parse(raw, &[], &[])?.at_most(0)?;
    let all: Vec<SharedDocument> = as_report(&l.client()?.get("/v1/shares", &[]).map_err(cp)?)?;
    crate::shares_output(&all)
}

impl crate::ask::Requests for Link {
    fn config(&self) -> Option<&ordinatio_config::Config> {
        None
    }
    fn ask(&self, command: &[String], why: &str, domain: Option<&str>) -> Result<(String, RequestView), Fail> {
        let j = self
            .client()?
            .post("/v1/requests", &obj(vec![("command", command.to_vec().to_json()), ("why", s(why)), ("domain", domain.map(str::to_owned).to_json())]))
            .map_err(cp)?;
        Ok((text(&j, "path").to_owned(), as_report(j.get("request").unwrap_or(&Json::Null))?))
    }
    fn all(&self) -> Result<Vec<RequestView>, Fail> {
        as_report(&self.client()?.get("/v1/requests", &[]).map_err(cp)?)
    }
    fn one(&self, what: &str) -> Result<RequestView, Fail> {
        as_report(&self.client()?.get("/v1/requests", &[("what", what)]).map_err(cp)?)
    }
    fn approve(&self, what: &str, version: &str, note: Option<&str>) -> Result<RequestView, Fail> {
        as_report(
            &self
                .client()?
                .post("/v1/requests/approve", &obj(vec![("what", s(what)), ("version", s(version)), ("note", note.map_or(Json::Null, s))]))
                .map_err(cp)?,
        )
    }
}

fn digest(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["format"], &["all"])?;
    a.at_most(0)?;
    let q: &[_] = if a.flag("all") { &[("all", "true")] } else { &[] };
    let d: Digest = as_report(&l.client()?.get("/v1/digest", q).map_err(cp)?)?;
    crate::packs::digest_output(&d, a.get("format"))
}

fn graph(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["format", "slice"], &[])?;
    a.at_most(1)?;
    if a.need(0, "export")? != "export" {
        return Err(usage("The only graph command is `export`.", "ord graph export --format <format>"));
    }
    let mut q = vec![("format", a.get("format").unwrap_or("jsonl"))];
    q.extend(a.get("slice").map(|x| ("slice", x)));
    let j = l.client()?.get("/v1/graph", &q).map_err(cp)?;
    done(text(&j, "content").to_owned(), j.clone())
}

fn blob(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["out"], &[])?;
    a.at_most(2)?;
    if a.need(0, "fetch")? != "fetch" {
        return Err(usage("The only blob command is `fetch`.", "ord blob fetch <uri> [--out <file>]"));
    }
    let (d, b) = fetch(l, a.need(1, "uri")?, None)?;
    crate::blob_output(&d, &b, a.get("out"))
}

fn apply(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &[], &["dry-run"])?;
    a.at_most(0)?;
    let dry = a.flag("dry-run");
    let r: PackReport = as_report(&l.client()?.post("/v1/packs/apply", &obj(vec![("dry_run", Json::Bool(dry))])).map_err(cp)?)?;
    Ok(crate::packs::apply_output(&r, dry))
}

fn purge(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["version"], &["confirm"])?;
    a.at_most(1)?;
    let what = a.need(0, "uri|path")?;
    if !a.flag("confirm") {
        return Err(problem(
            "NeedsConfirmation",
            format!("`{what}` was not erased."),
            "Erasing removes every version for good. Nothing can bring them back.",
            format!("ord purge {what} --confirm"),
        ));
    }
    let j = l.client()?.post("/v1/documents/purge", &obj(vec![("what", s(what)), ("version", a.get("version").map_or(Json::Null, s))])).map_err(cp)?;
    done(format!("Erased {}\n", text(&j, "purged")), j)
}

fn validate(raw: &[String], l: &Link) -> Out {
    let graph = |slice: Option<&str>| {
        let mut q = vec![("format", "jsonl")];
        q.extend(slice.map(|x| ("slice", x)));
        Ok(text(&l.client()?.get("/v1/graph", &q).map_err(cp)?, "content").to_owned())
    };
    crate::validate::run(raw, None, &graph)
}

fn transfer(raw: &[String], l: &Link) -> Out {
    let export = |w: &crate::transfer::Wanted| {
        let q = vec![
            ("documents", w.documents.to_json()),
            ("project", w.project.to_json()),
            ("domain", w.domain.to_json()),
            ("strip_private", Json::Bool(w.strip)),
        ];
        as_report(&l.client()?.post("/v1/transfer/export", &obj(q)).map_err(cp)?)
    };
    let import = |b: &ordinatio_engine::Bundle, domain: Option<&str>| {
        let c = l.client()?;
        let me = c.get("/v1/me", &[]).map_err(cp)?;
        let all = me.get("domains").and_then(|v| Vec::<String>::from_json(v).ok()).unwrap_or_default();
        let domain = crate::transfer::only(domain, &all)?;
        as_report(&c.post("/v1/transfer/import", &obj(vec![("bundle", b.to_json()), ("domain", s(&domain))])).map_err(cp)?)
    };
    crate::transfer::run(raw, &export, &import)
}

/// Scheduled agents: claim a run, work in its slice, report the result.
fn agent_run(raw: &[String], l: &Link) -> Out {
    let a = Args::parse(raw, &["window", "dir", "status", "model", "tokens-in", "tokens-out", "cost", "limit", "env"], &[])?;
    a.at_most(2)?;
    let c = l.client()?;
    let num = |k: &str| a.get(k).map_or(Ok(0i64), |v| v.parse().map_err(|_| usage(format!("--{k} needs a number."), "ord run finish --tokens-in 1200")));
    let result = |status: &str| -> Result<Json, Fail> {
        let cost = a.get("cost").map_or(Ok(0.0), |v| v.parse::<f64>().map_err(|_| usage("--cost needs a number.", "--cost 0.25")))?;
        Ok(obj(vec![
            ("status", s(status)),
            ("model", a.get("model").map(str::to_owned).to_json()),
            ("prompt_sha256", Json::Null),
            ("uris_read", Json::Arr(vec![])),
            ("tokens_in", Json::Int(num("tokens-in")?)),
            ("tokens_out", Json::Int(num("tokens-out")?)),
            ("cost_micro_usd", Json::Int((cost * 1e6).round() as i64)),
        ]))
    };
    match a.need(0, "claim|exec|finish|list")? {
        "list" => {
            let j = c.get("/v1/runs", &[("limit", a.get("limit").unwrap_or("20"))]).map_err(cp)?;
            let Json::Arr(rows) = &j else { return done("", j) };
            let line = |r: &Json| format!("{}  {:<10} {:<10} {}\n", text(r, "started_at"), text(r, "role_id"), text(r, "status"), text(r, "run_id"));
            done(rows.iter().map(line).collect::<String>(), j.clone())
        }
        "finish" => {
            let j = c.post("/v1/runs/finish", &result(a.get("status").unwrap_or("succeeded"))?).map_err(cp)?;
            done("Reported.\n", j)
        }
        what @ ("claim" | "exec") => {
            let mut q = vec![("role", s(a.need(1, "role")?))];
            q.extend(a.get("window").map(|w| ("window", s(w))));
            let j = c.post("/v1/runs/claim", &obj(q)).map_err(cp)?;
            if j.get("claimed") != Some(&Json::Bool(true)) {
                return done("There is nothing to do: this run is taken or done.\n", j);
            }
            if what == "claim" {
                return done(format!("{}\n", text(&j, "access_token")), j);
            }
            // Mounts the role's slice, runs the command there, and reports how it went.
            let Some((prog, args)) = a.rest.split_first() else { return Err(usage("The command is missing.", "ord run exec <role> -- <command>")) };
            let dir = a.get("dir").map_or_else(|| std::env::temp_dir().join(format!("ord-run-{}", text(&j, "run_id"))), PathBuf::from);
            fs::create_dir_all(&dir).map_err(|e| io_problem("The folder cannot be created.", e))?;
            let own = Link {
                data: l.data.clone(),
                r: Remote { url: l.r.url.clone(), principal: text(&j, "agent").to_owned(), provider: String::new() },
                acting: None,
                fixed: Some(text(&j, "access_token").to_owned()),
                agent_token: RefCell::default(),
            };
            let work = || -> Result<(bool, ordinatio_gateway_core::Report), Fail> {
                let state = MountState { dreaming: j.get("dreaming") == Some(&Json::Bool(true)), ..MountState::new(text(&j, "slice"), &[text(&j, "agent")]) };
                with_gateway(&own, &dir, state, |g| block_on(g.hydrate()))?;
                let mut c = Command::new(prog);
                crate::clean::clean(&mut c, &a.all("env"));
                let st = c
                    .args(args)
                    .current_dir(&dir)
                    .env("ORD_SERVER", &l.r.url)
                    .env("ORD_TOKEN", text(&j, "access_token"))
                    .env("ORD_RUN", text(&j, "run_id"))
                    .env(crate::ACTING, text(&j, "agent"))
                    .stdout(Stdio::from(std::io::stderr()))
                    .status()
                    .map_err(|e| io_problem(&format!("`{prog}` cannot be started."), e))?;
                let (root, _, m) = mounted(&own, &dir.to_string_lossy())?;
                Ok((st.success(), with_gateway(&own, &root, m, |g| block_on(g.push(false)))?))
            };
            let r = work();
            let good = matches!(&r, Ok((true, x)) if x.errors.is_empty() && x.conflicts.is_empty());
            own.client()?.post("/v1/runs/finish", &result(if good { "succeeded" } else { "failed" })?).map_err(cp)?;
            let (ok, r) = r?;
            let mut o = gateway_output(&r);
            if good && a.get("dir").is_none() {
                let root = dir.canonicalize().unwrap_or_else(|_| dir.clone());
                crate::remove_folder(&root, &StateFile::new(&own.data, &root), &r, &mut o)?;
            } else if !good {
                o.text.push_str(&format!("The run failed{}. Its folder is {}\n", if ok { "" } else { " in its command" }, dir.display()));
                o.code = 1;
            }
            Ok(o)
        }
        x => Err(usage(format!("There is no command `ord run {x}`."), "ord run claim, exec, finish or list")),
    }
}
