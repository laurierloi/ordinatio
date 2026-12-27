//! Settings, start-up, and the work that runs beside the requests.

use crate::api::{App, Front, Presign};
use crate::http::{Handler, Limits, Request, Response, serve};
use crate::limits::Rate;
use crate::login::Metadata;
use crate::metrics::Metrics;
use crate::people::People;
use crate::token::Ring;
use ordinatio_config::{packs, toml};
use ordinatio_core::Timestamp;
use ordinatio_engine::{Engine, Team, TeamEngine, Unused, system_clock};
use ordinatio_objects::{Folder, InstanceKeys, Objects, S3, S3Config};
use ordinatio_parser::yaml::Value;
use ordinatio_store::{BlobStore, PostgresStore};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// The file `server.toml`. A value such as `env:NAME` is taken from the environment, so
/// that no secret has to be written into the file.
#[derive(Clone, Debug)]
pub struct Settings {
    pub listen: String,
    pub metrics_listen: Option<String>,
    pub public_url: String,
    pub config: PathBuf,
    /// Keys and fetched packs.
    pub data: PathBuf,
    pub behind_tls_proxy: bool,
    pub runtime: String,
    pub maintenance: String,
    pub auth: String,
    pub connections: usize,
    pub storage: Storage,
    /// File with the instance keys. Without it, objects are stored as they are.
    pub key_file: Option<PathBuf>,
    /// Whether clients can reach the storage themselves, with links that end soon.
    pub direct_downloads: bool,
    pub max_connections: usize,
    pub max_streams: i64,
    pub requests_per_second: f64,
    /// For requests without a caller, by network address.
    pub open_requests_per_second: f64,
    /// Hours that an unused object is kept.
    pub garbage_hours: i64,
    pub otlp_endpoint: Option<String>,
}

#[derive(Clone)]
pub enum Storage {
    Folder(PathBuf),
    S3(S3Config),
}
impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Storage::Folder(p) => write!(f, "Folder({})", p.display()),
            Storage::S3(c) => write!(f, "S3({}/{})", c.endpoint, c.bucket),
        }
    }
}

struct Section<'a> {
    name: &'a str,
    m: &'a [(String, Value)],
    env: &'a dyn Fn(&str) -> Option<String>,
}
impl Section<'_> {
    fn at(&self, k: &str) -> String {
        if self.name.is_empty() { format!("`{k}`") } else { format!("`{}.{k}`", self.name) }
    }
    fn value(&self, k: &str) -> Option<&Value> {
        self.m.iter().find(|x| x.0 == k).map(|x| &x.1)
    }
    fn text(&self, k: &str) -> Result<Option<String>, String> {
        let Some(v) = self.value(k) else { return Ok(None) };
        let t = v.scalar().ok_or_else(|| format!("{} must be text", self.at(k)))?;
        match t.strip_prefix("env:") {
            Some(n) => (self.env)(n).map(Some).ok_or_else(|| format!("{} needs the environment variable {n}", self.at(k))),
            None => Ok(Some(t)),
        }
    }
    fn need(&self, k: &str) -> Result<String, String> {
        self.text(k)?.filter(|t| !t.is_empty()).ok_or_else(|| format!("{} must be set", self.at(k)))
    }
    fn num(&self, k: &str, default: i64) -> Result<i64, String> {
        match self.text(k)? {
            None => Ok(default),
            Some(t) => t.parse().ok().filter(|n| *n > 0).ok_or_else(|| format!("{} must be a whole number above 0", self.at(k))),
        }
    }
    fn flag(&self, k: &str) -> Result<bool, String> {
        match self.value(k) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("{} must be true or false", self.at(k))),
        }
    }
    fn known(&self, keys: &[&str]) -> Result<(), String> {
        match self.m.iter().find(|x| !keys.contains(&x.0.as_str())) {
            Some(x) => Err(format!("{} is not a known setting", self.at(&x.0))),
            None => Ok(()),
        }
    }
}

impl Settings {
    pub fn load(file: &Path) -> Result<Self, String> {
        let t = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let base = std::path::absolute(file).ok().and_then(|f| f.parent().map(Path::to_owned)).unwrap_or_default();
        Self::parse(&t, &base, &|n| std::env::var(n).ok()).map_err(|e| format!("{}: {e}", file.display()))
    }

    pub fn parse(text: &str, base: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let m = toml::parse(text).map_err(|e| format!("line {}: {}", e.line, e.message))?;
        let empty = Vec::new();
        let section = |name: &'static str| -> Result<Section<'_>, String> {
            match m.iter().find(|x| x.0 == name).map(|x| &x.1) {
                None => Ok(Section { name, m: &empty, env }),
                Some(Value::Map(v)) => Ok(Section { name, m: v, env }),
                Some(_) => Err(format!("`{name}` must be a section")),
            }
        };
        let top = Section { name: "", m: &m, env };
        top.known(&["listen", "metrics_listen", "public_url", "config", "data", "behind_tls_proxy", "otlp_endpoint", "database", "storage", "limits"])?;
        let (db, st, li) = (section("database")?, section("storage")?, section("limits")?);
        db.known(&["runtime", "maintenance", "auth", "connections"])?;
        st.known(&[
            "kind",
            "path",
            "endpoint",
            "region",
            "bucket",
            "prefix",
            "access_key",
            "secret_key",
            "session_token",
            "ca_file",
            "key_file",
            "garbage_hours",
            "direct_downloads",
        ])?;
        li.known(&["connections", "event_streams", "requests_per_second", "open_requests_per_second"])?;
        let path = |p: String| base.join(p);
        let storage = match st.need("kind")?.as_str() {
            "folder" => Storage::Folder(path(st.need("path")?)),
            "s3" => Storage::S3(S3Config {
                endpoint: st.need("endpoint")?,
                region: st.need("region")?,
                bucket: st.need("bucket")?,
                prefix: st.text("prefix")?.unwrap_or_default(),
                access_key: st.need("access_key")?,
                secret_key: st.need("secret_key")?,
                session_token: st.text("session_token")?,
                ca_file: st.text("ca_file")?.map(|p| path(p).to_string_lossy().into_owned()),
            }),
            x => return Err(format!("`storage.kind` must be `folder` or `s3`, not `{x}`")),
        };
        let direct_downloads = st.flag("direct_downloads")?;
        let s = Settings {
            listen: top.text("listen")?.unwrap_or_else(|| "127.0.0.1:8420".into()),
            metrics_listen: top.text("metrics_listen")?,
            public_url: top.need("public_url")?.trim_end_matches('/').to_owned(),
            config: path(top.need("config")?),
            data: path(top.need("data")?),
            behind_tls_proxy: top.flag("behind_tls_proxy")?,
            runtime: db.need("runtime")?,
            maintenance: db.need("maintenance")?,
            auth: db.need("auth")?,
            connections: db.num("connections", 16)? as usize,
            storage,
            key_file: st.text("key_file")?.map(path),
            direct_downloads,
            max_connections: li.num("connections", 512)? as usize,
            max_streams: li.num("event_streams", 200)?,
            requests_per_second: li.num("requests_per_second", 50)? as f64,
            open_requests_per_second: li.num("open_requests_per_second", 2)? as f64,
            garbage_hours: st.num("garbage_hours", 24)?,
            otlp_endpoint: top.text("otlp_endpoint")?.or_else(|| env("OTEL_EXPORTER_OTLP_ENDPOINT")).filter(|e| !e.is_empty()),
        };
        // Tokens would travel in the open.
        let local = |a: &str| a.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback());
        if !local(&s.listen) && !s.behind_tls_proxy {
            return Err(format!(
                "`listen` is {}, which other computers can reach, but this server has no TLS. Put a proxy with TLS in front of it and set `behind_tls_proxy = true`",
                s.listen
            ));
        }
        if !ordinatio_net::is_safe_url(&s.public_url) {
            return Err("`public_url` must start with https://".into());
        }
        Ok(s)
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.data.join("keys")
    }

    pub fn blobs(&self, store: &PostgresStore) -> Result<Box<dyn BlobStore>, String> {
        let keys = match &self.key_file {
            Some(f) => {
                Some(InstanceKeys::parse(&fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?).map_err(|e| format!("{}: {e}", f.display()))?)
            }
            None => None,
        };
        if let Storage::S3(S3Config { ca_file: Some(f), .. }) = &self.storage {
            fs::File::open(f).map_err(|e| format!("{f}: {e}"))?; // clearer than what libcurl says
        }
        let table = || Box::new(store.clone());
        Ok(match (&self.storage, keys) {
            (Storage::Folder(p), None) => Box::new(Objects::plain(Folder(p.clone()))),
            (Storage::Folder(p), Some(k)) => Box::new(Objects::sealed(Folder(p.clone()), k, table())),
            (Storage::S3(c), None) => Box::new(Objects::plain(S3::new(c.clone())?)),
            (Storage::S3(c), Some(k)) => Box::new(Objects::sealed(S3::new(c.clone())?, k, table())),
        })
    }

    pub fn store(&self) -> Result<PostgresStore, String> {
        PostgresStore::connect_with(&self.runtime, &self.maintenance, self.connections).map_err(|e| e.to_string())
    }

    pub fn engine(&self) -> Result<TeamEngine, String> {
        let cfg = packs::load(&self.config, &self.data.join("packs")).map_err(|e| {
            let p = e.payload();
            format!("{} {}", p.what, p.why)
        })?;
        let store = self.store()?;
        let blobs = self.blobs(&store)?;
        Ok(Engine::new(cfg, store, blobs, Team { machine: "server".into() }))
    }

    /// Copies a synced folder with its whole history into this server's database and
    /// storage, and changes nothing in the folder. It can be repeated.
    pub fn import(&self, folder: &Path) -> Result<ordinatio_engine::Migrated, String> {
        let team = self.engine()?;
        // The index of the folder is only needed until everything is copied.
        let index = self.data.join(format!("import-{}", std::process::id()));
        let r = Engine::open(team.cfg.clone(), folder, &index, "server-import").and_then(|e| e.migrate_to(&team.store, &team.blobs)).map_err(|e| e.to_string());
        let _ = fs::remove_dir_all(index);
        r
    }

    pub fn app(&self, stop: Arc<AtomicBool>) -> Result<Arc<App>, String> {
        let engine = self.engine()?;
        let presign: Option<Presign> = match (&self.storage, &self.key_file) {
            // Encrypted objects make no sense without this server.
            (Storage::S3(c), None) if self.direct_downloads => {
                let s3 = S3::new(c.clone())?;
                Some(Box::new(move |sha| s3.presigned(&format!("sha256/{}/{sha}", &sha[..2]), 300)))
            }
            _ => None,
        };
        let newest = ordinatio_store::SharedStore::latest_seq(&engine.store).map_err(|e| e.to_string())?;
        Ok(Arc::new(App {
            people: People::connect(&self.auth, engine.cfg.max_delegation_depth).map_err(|e| e.to_string())?,
            engine: Arc::new(engine),
            ring: RwLock::new(Ring::load(&self.keys_dir())?),
            public_url: self.public_url.clone(),
            secrets: self.data.join("secrets"),
            metadata: Metadata::default(),
            metrics: Metrics::default(),
            rate: Rate::new(self.requests_per_second, self.requests_per_second * 4.0),
            open_rate: Rate::new(self.open_requests_per_second, self.open_requests_per_second * 20.0),
            behind_proxy: self.behind_tls_proxy,
            presign,
            max_streams: self.max_streams,
            newest: AtomicI64::new(newest),
            stop,
        }))
    }

    /// Runs until `stop` is set.
    pub fn run(&self, stop: &Arc<AtomicBool>, ready: impl FnOnce(SocketAddr)) -> Result<(), String> {
        let app = self.app(stop.clone())?;
        let l = TcpListener::bind(&self.listen).map_err(|e| format!("{}: {e}", self.listen))?;
        let mut others = background(&app, self);
        if let Some(a) = &self.metrics_listen {
            let l = TcpListener::bind(a).map_err(|e| format!("{a}: {e}"))?;
            let (h, stop): (Arc<dyn Handler>, _) = (Arc::new(Counters(app.clone())), stop.clone());
            others.push(std::thread::spawn(move || {
                let _ = serve(&l, &h, &limits(16, 1024), &stop);
            }));
        }
        ready(l.local_addr().map_err(|e| e.to_string())?);
        // Base64 needs a third more room, and the JSON around it a little.
        let body = app.engine.cfg.assets.max_blob_bytes as usize / 3 * 4 + (1 << 20);
        let h: Arc<dyn Handler> = Arc::new(Front(app));
        serve(&l, &h, &limits(self.max_connections, body), stop).map_err(|e| e.to_string())?;
        for t in others {
            let _ = t.join();
        }
        Ok(())
    }
}

fn limits(max_connections: usize, max_body: usize) -> Limits {
    Limits { max_connections, max_body, read: Duration::from_secs(30), write: Duration::from_secs(10) }
}

struct Counters(Arc<App>);
impl Handler for Counters {
    fn handle(&self, r: Request) -> Response {
        if r.path == "/metrics" {
            Response::new(200, "text/plain; version=0.0.4", self.0.metrics.page())
        } else {
            Response::new(404, "text/plain", "not found\n")
        }
    }
}

/// Runs `f` every `every`, until the server stops.
fn regularly(app: &Arc<App>, every: Duration, mut f: impl FnMut(&App) + Send + 'static) -> std::thread::JoinHandle<()> {
    let app = app.clone();
    std::thread::spawn(move || {
        while !app.stop.load(Ordering::Relaxed) {
            f(&app);
            let until = Instant::now() + every;
            while Instant::now() < until && !app.stop.load(Ordering::Relaxed) {
                std::thread::sleep(every.min(Duration::from_millis(100)));
            }
        }
    })
}

fn background(app: &Arc<App>, s: &Settings) -> Vec<std::thread::JoinHandle<()>> {
    let log = |what: &str, e: &dyn std::fmt::Display| eprintln!("{what}: {e}");
    let mut seen = Unused::new();
    let (grace, keys) = (s.garbage_hours * 3_600_000, s.keys_dir());
    let mut v = vec![
        regularly(app, Duration::from_millis(250), |a| {
            if let Ok(n) = ordinatio_store::SharedStore::latest_seq(&a.engine.store) {
                a.newest.store(n, Ordering::Relaxed);
            }
        }),
        regularly(app, Duration::from_secs(60), move |a| match a.engine.reap() {
            Ok(x) => a.metrics.count("expired", x.len() as u64),
            Err(e) => log("expiry", &e),
        }),
        regularly(app, Duration::from_secs(3600), move |a| match a.engine.collect_garbage(&mut seen, grace) {
            Ok(n) => a.metrics.count("objects_deleted", n as u64),
            Err(e) => log("clean-up", &e),
        }),
        // A new key file takes part without a restart.
        regularly(app, Duration::from_secs(60), move |a| match Ring::load(&keys) {
            Ok(r) => *a.ring.write().unwrap_or_else(PoisonError::into_inner) = r,
            Err(e) => log("keys", &e),
        }),
    ];
    if let Some(e) = s.otlp_endpoint.clone() {
        let start: Timestamp = system_clock();
        v.push(regularly(app, Duration::from_secs(30), move |a| {
            if let Err(why) = a.metrics.send(&e, start, system_clock()) {
                log("telemetry", &why);
            }
        }));
    }
    v
}
