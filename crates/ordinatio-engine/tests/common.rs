#![allow(dead_code)]
use ordinatio_config::Config;
use ordinatio_core::*;
use ordinatio_engine::*;
use ordinatio_protocol::*;
use ordinatio_store::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

pub const T0: i64 = 1_798_070_400_000;
static N: AtomicU64 = AtomicU64::new(0);

pub struct Rng(pub u64);
impl Rng {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

pub fn config() -> Config {
    Config::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/scriptorium-personal")).unwrap()
}

/// One machine with its own copy of the folder. Removed when dropped.
pub struct Pc {
    pub name: String,
    pub dir: PathBuf,
    pub clock: Arc<AtomicI64>,
    pub e: Engine,
}

impl Pc {
    pub fn new(name: &str) -> Pc {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ord-engine-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sync")).unwrap();
        Engine::init(&config(), &dir.join("sync")).unwrap();
        let clock = Arc::new(AtomicI64::new(T0));
        let e = open(&dir, name, &clock);
        Pc { name: name.into(), dir, clock, e }
    }
    pub fn root(&self) -> PathBuf {
        self.dir.join("sync")
    }
    pub fn reopen(&mut self) {
        self.e = open(&self.dir, &self.name, &self.clock);
    }
    pub fn tick(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::Relaxed);
    }
    pub fn me(&self) -> CallerContext {
        self.ctx(&["user:me"])
    }
    pub fn ctx(&self, chain: &[&str]) -> CallerContext {
        self.e.cfg.context(chain, self.e.now()).unwrap()
    }
    pub fn write(&self, rel: &str, text: &str) {
        let p = self.root().join("files").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    pub fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.root().join("files").join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }
    pub fn exists(&self, rel: &str) -> bool {
        self.root().join("files").join(rel).exists()
    }
    pub fn delete(&self, rel: &str) {
        fs::remove_file(self.root().join("files").join(rel)).unwrap();
    }
    pub fn rename(&self, a: &str, b: &str) {
        let f = self.root().join("files");
        fs::create_dir_all(f.join(b).parent().unwrap()).unwrap();
        fs::rename(f.join(a), f.join(b)).unwrap();
    }
    pub fn sync(&self) -> SyncReport {
        self.tick(1000);
        self.e.sync(&self.me(), false).unwrap()
    }
    /// Syncs and expects no reported problem.
    pub fn clean_sync(&self) -> SyncReport {
        let r = self.sync();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        r
    }
    pub fn doc(&self, rel: &str) -> Document {
        let (d, p) = rel.split_once('/').unwrap();
        self.e.store.path_holder(d, &nfc::nfc_lower(p)).unwrap().unwrap_or_else(|| panic!("no document at {rel}"))
    }
    pub fn versions(&self, rel: &str) -> usize {
        self.e.store.versions(&self.me(), &self.doc(rel).uri).unwrap().len()
    }
    /// The index must equal one built from the journal, with nothing broken.
    pub fn check(&self) {
        let bad: Vec<_> = self.e.fsck(false).unwrap().into_iter().filter(|f| f.severity == Severity::Error).collect();
        assert!(bad.is_empty(), "{bad:?}");
    }
    pub fn commit(&self, ctx: &CallerContext, domain: &str, path: &str, text: &str, base: Option<&str>) -> CpResult<CommitResponse> {
        self.tick(1000);
        block_on(self.e.commit(
            ctx,
            CommitRequest {
                domain: domain.into(),
                path: path.into(),
                content_base64: base64::Bytes(text.as_bytes().to_vec()),
                base_version_id: base.map(str::to_owned),
                mime_type: None,
            },
        ))
    }
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn open(dir: &Path, name: &str, clock: &Arc<AtomicI64>) -> Engine {
    let mut e = Engine::open(config(), &dir.join("sync"), &dir.join("data"), name).unwrap();
    let c = clock.clone();
    e.clock = Box::new(move || Timestamp(c.load(Ordering::Relaxed)));
    e
}

pub fn tree(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    out
}

pub fn code(e: &ControlPlaneError) -> &str {
    &e.error.code
}

/// All synchronized tables of a store.
pub fn dump(e: &Engine) -> String {
    e.store.dump().unwrap()
}
