#![allow(dead_code)]
use ordinatio_client::HttpControlPlaneClient;
use ordinatio_config::Config;
use ordinatio_core::base64::encode_url;
use ordinatio_core::json::Json;
use ordinatio_core::*;
use ordinatio_crypto::Key;
use ordinatio_engine::{desired_identities, system_clock};
use ordinatio_net::Request;
use ordinatio_pg::Connection;
use ordinatio_server::http::{self, Handler, Response};
use ordinatio_server::run::Settings;
use ordinatio_server::token::Ring;
use ordinatio_store::iam::{Actor, IamAdmin};
use ordinatio_store::postgres::migrate_schema;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static N: AtomicU32 = AtomicU32::new(0);
static SETUP: Mutex<()> = Mutex::new(());

pub fn s(x: &str) -> Json {
    Json::Str(x.to_owned())
}
pub fn obj(f: Vec<(&str, Json)>) -> Json {
    Json::Obj(f.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}
pub fn text<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(Json::as_str).unwrap_or_else(|| panic!("{k} in {j}"))
}
pub fn secs() -> i64 {
    system_clock().0 / 1000
}
pub fn s256(x: &str) -> String {
    let h = sha256::sha256_hex(x.as_bytes());
    encode_url(&(0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>())
}

/// A sign-in service. It approves everyone at once and is as strict as a real one about
/// codes, PKCE and client secrets.
pub struct Idp {
    pub url: String,
    pub state: Arc<Mutex<IdpState>>,
}
pub struct IdpState {
    pub key: Key,
    pub kid: String,
    /// Claims for the next sign-in; they replace the usual ones.
    pub claims: Vec<(String, Json)>,
    codes: HashMap<String, (String, String)>,
    pub jwks_reads: u32,
}

impl IdpState {
    pub fn sign(&self, alg: &str, claims: Json) -> String {
        let head = obj(vec![("alg", s(alg)), ("kid", s(&self.kid))]);
        let t = format!("{}.{}", encode_url(head.to_string().as_bytes()), encode_url(claims.to_string().as_bytes()));
        format!("{t}.{}", encode_url(&self.key.sign(t.as_bytes()).unwrap()))
    }
}

struct IdpHandler(Arc<Mutex<IdpState>>, String);
impl Handler for IdpHandler {
    fn handle(&self, r: http::Request) -> Response {
        let mut st = self.0.lock().unwrap();
        let ok = |j: Json| Response::new(200, "application/json", j.to_string());
        let (me, get) = (&self.1, |k: &str| r.param(k).unwrap_or("").to_owned());
        match r.path.as_str() {
            "/.well-known/openid-configuration" => ok(obj(vec![
                ("issuer", s(me)),
                ("authorization_endpoint", s(&format!("{me}/authorize"))),
                ("token_endpoint", s(&format!("{me}/token"))),
                ("jwks_uri", s(&format!("{me}/keys"))),
            ])),
            "/keys" => {
                st.jwks_reads += 1;
                let (x, y) = st.key.p256_point().unwrap();
                let k = obj(vec![("kty", s("EC")), ("crv", s("P-256")), ("kid", s(&st.kid)), ("x", s(&encode_url(&x))), ("y", s(&encode_url(&y)))]);
                ok(obj(vec![("keys", Json::Arr(vec![k]))]))
            }
            "/authorize" => {
                assert_eq!((get("response_type").as_str(), get("code_challenge_method").as_str(), get("client_id").as_str()), ("code", "S256", "ord-test"));
                let code = format!("c{}", N.fetch_add(1, Ordering::Relaxed));
                st.codes.insert(code.clone(), (get("code_challenge"), get("nonce")));
                Response::new(302, "text/plain", "").with("Location", format!("{}?code={code}&state={}", get("redirect_uri"), get("state")))
            }
            "/token" => {
                let f: HashMap<_, _> = r.form().into_iter().collect();
                let Some((challenge, nonce)) = st.codes.remove(&f["code"]) else {
                    return Response::new(400, "application/json", "{\"error\":\"invalid_grant\"}");
                };
                if s256(&f["code_verifier"]) != challenge || f["client_secret"] != "s3cret" {
                    return Response::new(400, "application/json", "{\"error\":\"invalid_client\"}");
                }
                let mut c = vec![
                    ("iss".to_owned(), s(me)),
                    ("aud".to_owned(), s("ord-test")),
                    ("sub".to_owned(), s("1001")),
                    ("sid".to_owned(), s("idp-session-1")),
                    ("nonce".to_owned(), s(&nonce)),
                    ("exp".to_owned(), Json::Int(secs() + 300)),
                    ("email".to_owned(), s("me@example.com")),
                ];
                for (k, v) in std::mem::take(&mut st.claims) {
                    c.retain(|x| x.0 != k);
                    c.push((k, v));
                }
                ok(obj(vec![("id_token", s(&st.sign("ES256", Json::Obj(c)))), ("access_token", s("gho_x"))]))
            }
            // GitHub's `GET /user`
            "/user" => {
                assert_eq!(r.header("authorization"), Some("Bearer gho_x"));
                ok(obj(vec![("login", s("octocat")), ("id", Json::Int(583_231))]))
            }
            p => panic!("the sign-in service has no {p}"),
        }
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Idp {
    fn start(stop: &Arc<AtomicBool>) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let state =
            Arc::new(Mutex::new(IdpState { key: Key::generate_es256().unwrap(), kid: "idp-1".into(), claims: vec![], codes: HashMap::new(), jwks_reads: 0 }));
        let (h, stop): (Arc<dyn Handler>, _) = (Arc::new(IdpHandler(state.clone(), url.clone())), stop.clone());
        std::thread::spawn(move || http::serve(&l, &h, &http_limits(), &stop));
        Idp { url, state }
    }
    pub fn next(&self, k: &str, v: Json) {
        self.state.lock().unwrap().claims.push((k.into(), v));
    }
    pub fn sign(&self, claims: Vec<(&str, Json)>) -> String {
        self.state.lock().unwrap().sign("ES256", obj(claims))
    }
}

pub fn http_limits() -> http::Limits {
    http::Limits { max_connections: 64, max_body: 1 << 20, read: Duration::from_secs(5), write: Duration::from_secs(5) }
}

/// A program beside the server. It ends with the test, also with one that fails early.
struct Helper(Child);
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A complete installation: database, sign-in service, storage and server.
pub struct World {
    pub dir: PathBuf,
    pub url: String,
    pub db: String,
    pub idp: Idp,
    pub stop: Arc<AtomicBool>,
    pub cfg: Config,
    pub settings: Settings,
    helpers: Vec<Helper>,
    server: Option<std::thread::JoinHandle<()>>,
    pub tokens: Mutex<HashMap<Vec<String>, String>>,
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let t = to.join(e.file_name());
        if e.path().is_dir() { copy(&e.path(), &t) } else { fs::write(t, fs::read(e.path()).unwrap()).unwrap() }
    }
}

impl World {
    /// `None` without a database to test with. `more` is added to the settings.
    pub fn start(s3: bool, more: &str) -> Option<World> {
        let Ok(admin) = std::env::var("ORD_TEST_PG") else {
            eprintln!("skipped: set ORD_TEST_PG");
            return None;
        };
        let _one = SETUP.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let name = format!("ordtest_srv_{}_{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(&name);
        let stop = Arc::new(AtomicBool::new(false));
        let idp = Idp::start(&stop);

        let repo = dir.join("config");
        copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/scriptorium-personal"), &repo);
        let program = "#!/bin/sh\necho \"$1\" >> \"$HOME/ran\"\n";
        fs::create_dir_all(repo.join("actions")).unwrap();
        fs::write(repo.join("actions/release.sh"), program).unwrap();
        let hash = ordinatio_core::sha256::sha256_hex(program.as_bytes());
        let all = fs::read_to_string(repo.join("scriptorium.toml")).unwrap();
        let action = format!("\n[[actions]]\nid = \"release\"\ndescription = \"Publishes a version\"\nrun = \"actions/release.sh sha256:{hash}\"\n");
        fs::write(repo.join("scriptorium.toml"), all + &action).unwrap();
        let edit = |f: &str, pairs: &[(&str, String)]| {
            let mut t = fs::read_to_string(repo.join(f)).unwrap();
            for (a, b) in pairs {
                assert!(t.contains(a), "{a}");
                t = t.replacen(a, b, 1);
            }
            fs::write(repo.join(f), t).unwrap();
        };
        let id = |who: &str, more: &str| (format!("  - id: \"{who}\"\n"), format!("  - id: \"{who}\"\n{more}"));
        let me = id(
            "user:me",
            "    capabilities: [\"admin:iam\", \"admin:audit\", \"doc:delete_hard\", \"dream:read_coextent\", \"dream:write_proposal\"]\n    identities:\n      - { provider: idp, sub: \"1001\" }\n      - { provider: hub, sub: \"583231\" }\n",
        );
        let guest = id("user:guest", "    identities:\n      - { provider: idp, sub: \"2002\" }\n      - { provider: entra, sub: \"T1:O1\" }\n");
        let helper = id("agent:helper", "    tools: [\"github:get_*\", \"linear:search\"]\n    identities:\n      - { provider: ci, sub: \"repo:org/x\" }\n");
        edit("identities/iam.yaml", &[(&me.0, me.1.clone()), (&guest.0, guest.1.clone()), (&helper.0, helper.1.clone())]);
        edit("scriptorium.toml", &[("[policy]\n", "[policy]\npublic_links = true\n".into())]);
        let u = &idp.url;
        let oidc = format!("issuer: \"{u}\", client_id: ord-test, client_secret_env: ORD_TEST_CLIENT_SECRET");
        fs::write(
            repo.join("identities/providers.yaml"),
            format!(
                "providers:\n  - {{ id: idp, kind: oidc, {oidc} }}\n  - {{ id: entra, kind: oidc, {oidc}, subject: \"tid:oid\" }}\n  \
                 - {{ id: corp, kind: oidc, {oidc}, allowed_hosted_domains: [\"example.com\"] }}\n  \
                 - {{ id: hub, kind: oauth2, {oidc}, authorize_url: \"{u}/authorize\", token_url: \"{u}/token\", user_url: \"{u}/user\" }}\n  \
                 - {{ id: ci, kind: workload_jwt, issuer: \"{u}\", audiences: [\"ordinatio\"] }}\n"
            ),
        )
        .unwrap();
        fs::write(
            repo.join("roles/nightly.yaml"),
            "id: nightly\nprincipal: \"agent:helper\"\nslice: work\nschedule: \"* * * * *\"\nmax_proposals: 2\nmax_failures: 2\n",
        )
        .or_else(|_| {
            fs::create_dir_all(repo.join("roles")).unwrap();
            fs::write(
                repo.join("roles/nightly.yaml"),
                "id: nightly\nprincipal: \"agent:helper\"\nslice: work\nschedule: \"0 0 1 1 *\"\nmax_proposals: 2\nmax_failures: 2\n",
            )
        })
        .unwrap();
        let cfg = Config::load(&repo).unwrap();

        let mut c = Connection::connect(&admin).unwrap();
        c.exec(&format!("CREATE DATABASE {name}")).unwrap();
        migrate_schema(&format!("{admin} dbname={name}")).unwrap();
        for (u, r) in [("ord_app", "scr_runtime"), ("ord_maint", "scr_maintenance"), ("ord_admin", "scr_admin"), ("ord_auth", "scr_auth")] {
            c.exec(&format!("DO $$ BEGIN CREATE ROLE {u} LOGIN IN ROLE {r}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$")).unwrap();
        }
        let host = admin.split(' ').find(|p| p.starts_with("host=")).unwrap_or("").to_owned();
        let db = format!("{host} dbname={name}");
        IamAdmin::connect(&format!("{db} user=ord_admin"))
            .unwrap()
            .apply(&desired_identities(&cfg), &Actor { id: "user:me", event_id: "first", now: system_clock() })
            .unwrap();

        let mut helpers = Vec::new();
        let mut helper = |script: &str, arg: &str| {
            let mut child = Command::new("python3").arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(script)).arg(arg).stdout(Stdio::piped()).spawn().unwrap();
            let mut l = String::new();
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut l).unwrap();
            helpers.push(Helper(child));
            l
        };
        // With a socket folder at hand, the server also gets a pooler between it and the
        // database, like in a real installation.
        let pooled = match host.strip_prefix("host=").filter(|h| h.starts_with('/')) {
            Some(h) => format!("host=127.0.0.1 port={} dbname={name}", helper("tests/fake_pooler.py", h).trim()),
            None => db.clone(),
        };
        let storage = if s3 {
            let l = helper("../../crates/ordinatio-objects/tests/fake_s3.py", "0");
            let t = format!(
                "kind = \"s3\"\ndirect_downloads = true\nendpoint = \"http://127.0.0.1:{}\"\nregion = \"eu-test-1\"\nbucket = \"docs\"\nprefix = \"team/\"\naccess_key = \"TESTKEY\"\nsecret_key = \"test/secret+key\"\n",
                l.trim()
            );
            t
        } else {
            fs::write(dir.join("object-keys"), ordinatio_objects::InstanceKeys::new_line("k1").unwrap()).unwrap();
            "kind = \"folder\"\npath = \"objects\"\nkey_file = \"object-keys\"\n".to_owned()
        };
        let port = free_port();
        // The test of the limits uses the usual ones.
        let open = if more.is_empty() { "open_requests_per_second = 100\n" } else { "" };
        let url = format!("http://127.0.0.1:{port}");
        let t = format!(
            "listen = \"127.0.0.1:{port}\"\npublic_url = \"{url}\"\nconfig = \"config\"\ndata = \"data\"\n{more}\n[database]\nruntime = \"{pooled} user=ord_app\"\n\
             maintenance = \"{pooled} user=ord_maint\"\nauth = \"{pooled} user=ord_auth\"\nconnections = 6\n[storage]\n{storage}[limits]\nrequests_per_second = 1000\n{open}"
        );
        fs::write(dir.join("server.toml"), t).unwrap();
        let settings = Settings::load(&dir.join("server.toml")).unwrap();
        fs::create_dir_all(dir.join("data/secrets")).unwrap();
        fs::write(dir.join("data/secrets/ORD_TEST_CLIENT_SECRET"), "s3cret\n").unwrap();
        Ring::add_key(&settings.keys_dir(), system_clock()).unwrap();
        let mut w = World { dir, url, db, idp, stop, cfg, settings, helpers, server: None, tokens: Mutex::default() };
        w.launch();
        Some(w)
    }

    fn launch(&mut self) {
        let (s, stop) = (self.settings.clone(), self.stop.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        self.server = Some(std::thread::spawn(move || s.run(&stop, |_| tx.send(()).unwrap()).unwrap()));
        rx.recv_timeout(Duration::from_secs(20)).expect("the server starts");
    }

    pub fn client(&self, token: &str) -> HttpControlPlaneClient {
        HttpControlPlaneClient::new(&self.url, token)
    }
    pub fn admin(&self) -> IamAdmin {
        IamAdmin::connect(&format!("{} user=ord_admin", self.db)).unwrap()
    }
    pub fn sql(&self, q: &str) -> String {
        let r = Connection::connect(&format!("{} user=postgres", self.db)).unwrap().query(q, &[]).unwrap();
        r.into_iter().map(|r| r.into_iter().map(|v| v.unwrap_or_default()).collect::<Vec<_>>().join("|")).collect::<Vec<_>>().join("\n")
    }

    /// Follows the browser's part of a sign-in. Returns the last answer.
    pub fn browse(&self, first: &str) -> (u32, String, String) {
        let (mut url, mut cookie) = (first.to_owned(), String::new());
        for _ in 0..6 {
            let r = Request::new("GET", &url).header("Cookie", &cookie).header("Accept", "text/html").send().unwrap();
            if let Some(c) = r.header("set-cookie") {
                cookie = c.split(';').next().unwrap().to_owned();
            }
            match r.header("location") {
                Some(l) if l.starts_with(&self.url) || l.starts_with(&self.idp.url) => url = l.to_owned(),
                Some(l) => return (r.status, l.to_owned(), String::new()),
                None => return (r.status, url, String::from_utf8_lossy(&r.body).into_owned()),
            }
        }
        panic!("too many redirects");
    }

    /// Follows a device's sign-in to the question, and returns its page and the cookie.
    pub fn device_question(&self, user_code: &str) -> (String, String) {
        let b = format!("code={user_code}");
        let form = Request::new("POST", format!("{}/device", self.url)).header("Content-Type", "application/x-www-form-urlencoded");
        let r = form.body(b.as_bytes()).send().unwrap();
        let cookie = r.header("set-cookie").unwrap().split(';').next().unwrap().to_owned();
        let at = Request::new("GET", r.header("location").unwrap()).send().unwrap();
        let page = Request::new("GET", at.header("location").unwrap()).header("Cookie", &cookie).send().unwrap();
        assert_eq!(page.status, 200);
        (String::from_utf8(page.body).unwrap(), cookie)
    }
    /// Clicks the button on that page.
    pub fn agree(&self, page: &str, cookie: &str, site: &str) -> (u32, String) {
        let secret = page.split("name=confirm value=\"").nth(1).unwrap().split('"').next().unwrap();
        let r = Request::new("POST", format!("{}/v1/auth/confirm", self.url))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Cookie", cookie)
            .header("Sec-Fetch-Site", site)
            .body(format!("confirm={secret}").as_bytes())
            .send()
            .unwrap();
        (r.status as u32, String::from_utf8_lossy(&r.body).into_owned())
    }

    /// Signs in like `ord login`. `Err` holds what the browser shows.
    pub fn sign_in(&self, provider: &str) -> Result<Json, String> {
        let verifier = "v".repeat(43);
        let q = format!(
            "provider={provider}&redirect_uri=http://127.0.0.1:9/cb&state={}&code_challenge={}&code_challenge_method=S256",
            "s".repeat(20),
            s256(&verifier)
        );
        let (status, to, page) = self.browse(&format!("{}/v1/auth/login?{q}", self.url));
        if status != 302 {
            return Err(page);
        }
        let q = http::pairs(to.strip_prefix("http://127.0.0.1:9/cb?").unwrap()).unwrap();
        assert_eq!(q[1], ("state".to_owned(), "s".repeat(20)));
        let j = obj(vec![("grant_type", s("authorization_code")), ("code", s(&q[0].1)), ("code_verifier", s(&verifier))]);
        self.client("").post("/v1/auth/token", &j).map_err(|e| e.to_string())
    }

    /// A token for a chain, kept for the whole test.
    pub fn token(&self, chain: &[&str]) -> String {
        let key: Vec<String> = chain.iter().map(|x| (*x).to_owned()).collect();
        if let Some(t) = self.tokens.lock().unwrap().get(&key) {
            return t.clone();
        }
        let t = match chain {
            [who] => {
                self.idp.next(
                    "sub",
                    s(match *who {
                        "user:me" => "1001",
                        "user:guest" => "2002",
                        x => panic!("{x} has no account"),
                    }),
                );
                text(&self.sign_in("idp").unwrap(), "access_token").to_owned()
            }
            [agent, rest @ ..] => {
                let j = obj(vec![("agent", s(agent))]);
                text(&self.client(&self.token(rest)).post("/v1/tokens", &j).unwrap(), "access_token").to_owned()
            }
            [] => panic!("empty chain"),
        };
        self.tokens.lock().unwrap().insert(key, t.clone());
        t
    }
    pub fn as_(&self, chain: &[&str]) -> HttpControlPlaneClient {
        self.client(&self.token(chain))
    }

    pub fn save(&self, who: &[&str], path: &str, body: &str) -> Json {
        let (d, p) = path.split_once('/').unwrap();
        let q = obj(vec![
            ("domain", s(d)),
            ("path", s(p)),
            ("content_base64", s(&base64::encode(body.as_bytes()))),
            ("base_version_id", Json::Null),
            ("mime_type", Json::Null),
        ]);
        self.as_(who).post("/v1/documents/commit", &q).unwrap_or_else(|e| panic!("{path}: {e:?}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.server.take() {
            let _ = t.join();
        }
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}
