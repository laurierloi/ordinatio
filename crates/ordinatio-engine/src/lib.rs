//! The control plane for a synced folder, and the logic it shares with the server.
//!
//! Every write follows one order (INV-10): scan and heal, blob, journal, database,
//! then the visible file. A crash between any two steps is repaired by the next
//! command, because each step can be repeated from the one before.

mod asset;
pub mod author;
mod backend;
mod care;
mod commit;
pub mod graph;
mod history;
mod maintain;
#[cfg(feature = "postgres")]
mod migrate;
mod promote;
mod request;
mod share;
mod sync;
#[cfg(feature = "postgres")]
mod team;
mod transfer;
mod views;
mod wish;

pub use backend::{Backend, Change, Local};
pub use care::{Digest, DigestItem, DigestSection, MigrationReport, PackReport};
pub use commit::{Checked, SaveOptions, Saved, body_start};
pub use history::{History, HistoryEntry};
pub use maintain::{Finding, Severity};
#[cfg(feature = "postgres")]
pub use migrate::Migrated;
pub use ordinatio_parser::ignore;
pub use promote::Resolution;
pub use request::{REQUESTABLE, RequestView, command_line, documents_of};
pub use share::{Grantee, ShareItem, ShareReport, SharedDocument, Skipped};
pub use sync::SyncReport;
#[cfg(feature = "postgres")]
pub use team::{Team, TeamEngine, Unused, desired_identities};
pub use transfer::{Bundle, BundleEntry, BundleFile, BundleManifest, ExportReport, ImportReport, Selection, parse_manifest};
pub use wish::not_erasable;

use ordinatio_config::Config;
use ordinatio_core::*;
use ordinatio_parser::{DomainDefaults, HealContext, HealError, HealResult, auto_heal};
use ordinatio_policy::Denial;
use ordinatio_protocol::*;
use ordinatio_store::*;
use std::collections::HashMap;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Points between the write steps, for fault injection in tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Checked,
    BlobStored,
    Journaled,
    Indexed,
    /// The new text of a visible file is ready, but the old one is still in place.
    Replacing,
    FileWritten,
}

pub type Hook = Box<dyn Fn(Step) -> Result<(), StoreError> + Send + Sync>;

pub struct Engine<B: Backend = Local> {
    pub cfg: Config,
    pub store: B::Store,
    pub blobs: B::Blobs,
    /// The host. Its fields can be used as if they were the engine's own.
    pub host: B,
    pub clock: Box<dyn Fn() -> Timestamp + Send + Sync>,
    pub hook: Hook,
    rendered: Mutex<Rendered>,
}

/// Texts made for one caller, kept until they are fetched. The oldest go first.
#[derive(Default)]
struct Rendered {
    texts: HashMap<(String, String), Vec<u8>>,
    order: std::collections::VecDeque<(String, String)>,
    bytes: usize,
}

impl Rendered {
    const LIMIT: usize = 64 << 20;

    fn put(&mut self, key: (String, String), text: Vec<u8>) {
        self.bytes += text.len();
        if let Some(old) = self.texts.insert(key.clone(), text) {
            self.bytes -= old.len();
        } else {
            self.order.push_back(key);
        }
        while self.bytes > Self::LIMIT && self.order.len() > 1 {
            if let Some(t) = self.order.pop_front().and_then(|k| self.texts.remove(&k)) {
                self.bytes -= t.len();
            }
        }
    }
}

impl<B: Backend> std::ops::Deref for Engine<B> {
    type Target = B;
    fn deref(&self) -> &B {
        &self.host
    }
}

pub fn system_clock() -> Timestamp {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    Timestamp(d.as_millis() as i64)
}

/// 80 random bits. `RandomState` is seeded by the operating system.
fn random80() -> u128 {
    static N: AtomicU64 = AtomicU64::new(0);
    let part = || {
        let mut h = std::hash::RandomState::new().build_hasher();
        h.write_u64(N.fetch_add(1, Ordering::Relaxed));
        h.write_u32(std::process::id());
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos());
        u128::from(h.finish())
    };
    (part() << 64) | part()
}

pub fn new_id(at: Timestamp) -> Ulid {
    Ulid::from_parts(at.0.max(0) as u64, random80())
}

pub(crate) fn unprocessable(code: &str, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::unprocessable(ErrorPayload::new(code, what, why, fix))
}

pub(crate) fn denied(d: &Denial) -> ControlPlaneError {
    ControlPlaneError::forbidden(d.payload())
}

pub(crate) fn hidden() -> ControlPlaneError {
    ControlPlaneError::conflict(ErrorPayload::conflict_or_denied())
}

/// Whether the whole domain may know the name of a document. Its marker outlives the
/// document and has no limits of its own.
pub(crate) fn open_to_domain(d: &Document) -> bool {
    d.visibility == Visibility::Shared && d.model_policy != ModelPolicy::None && d.upstream_acl_json.is_none()
}

pub(crate) fn store_error(e: StoreError) -> ControlPlaneError {
    match e {
        StoreError::Conflict { current } => stale(current.as_deref()),
        StoreError::PathTaken | StoreError::NotFound => hidden(),
        StoreError::Denied(_) => ControlPlaneError::forbidden(ErrorPayload::new(
            "Forbidden",
            "This change is not allowed.",
            "Your rights do not cover it.",
            "Ask someone who manages this domain",
        )),
        e => ControlPlaneError::internal(ErrorPayload::new("StorageError", "The storage could not complete the operation.", format!("{e}."), "ord fsck")),
    }
}

pub(crate) fn stale(current: Option<&str>) -> ControlPlaneError {
    let details = json::Json::Obj(vec![("current_version_id".into(), current.map_or(json::Json::Null, |c| json::Json::Str(c.into())))]);
    ControlPlaneError::conflict(
        ErrorPayload::new(
            "VersionConflict",
            "A newer version of this document exists.",
            "Your copy was based on an older version, so saving it would overwrite the newer changes. Nothing was lost.",
            "ord diff <path>, then ord resolve <path> --ours, --theirs or --merged",
        )
        .with_details(details),
    )
}

/// Compares paths without requiring that they exist.
fn is_inside(inner: &Path, outer: &Path) -> bool {
    let full = |p: &Path| {
        let mut p = std::path::absolute(p).unwrap_or_else(|_| p.to_owned());
        let mut tail = Vec::new();
        loop {
            if let Ok(c) = p.canonicalize() {
                return tail.iter().rev().fold(c, |a, t: &std::ffi::OsString| a.join(t));
            }
            match (p.file_name().map(ToOwned::to_owned), p.parent().map(ToOwned::to_owned)) {
                (Some(n), Some(up)) => {
                    tail.push(n);
                    p = up;
                }
                _ => return p,
            }
        }
    };
    full(inner).starts_with(full(outer))
}

/// Raised when [`Engine::derive`] makes something else of the same text.
const DERIVE: u32 = 2;

impl Engine {
    /// Opens an existing instance and finishes whatever an earlier run left undone.
    pub fn open(cfg: Config, root: &Path, data: &Path, machine: &str) -> StoreResult<Engine> {
        if is_inside(data, root) {
            return Err(StoreError::Io(format!("the local index must stay outside the synced folder, but {} is inside {}", data.display(), root.display())));
        }
        if !uri::is_slug(machine) {
            return Err(StoreError::Io(format!("`{machine}` is not a valid machine name")));
        }
        let meta = root.join(".ordinatio");
        if !meta.join("journal").is_dir() {
            return Err(StoreError::Io(format!("{} is not an Ordinatio folder; run `ord init` first", root.display())));
        }
        fs::create_dir_all(data)?;
        let store = SqliteStore::open(&data.join("index.sqlite"))?;
        let e = Engine::new(
            cfg,
            store,
            LocalBlobs::new(&meta.join("objects")),
            Local { journal: Journal::new(&meta.join("journal"), machine), root: root.to_owned(), data: data.to_owned() },
        );
        let _lock = e.lock()?;
        e.catch_up(false)?;
        let digest = e.derive_digest();
        if e.store.state("derive_config")?.as_deref() != Some(&digest) {
            e.with_derive(|d| e.store.rederive(d))?;
            e.store.set_state("derive_config", &digest)?;
        }
        Ok(e)
    }

    /// Creates the folder layout of section 5.1. Existing files are kept.
    pub fn init(cfg: &Config, root: &Path) -> StoreResult<()> {
        for d in ["objects/sha256", "journal", "snapshots"] {
            fs::create_dir_all(root.join(".ordinatio").join(d))?;
        }
        for d in cfg.domains.keys() {
            fs::create_dir_all(root.join("files").join(d))?;
        }
        let ig = root.join(".ordignore");
        if !ig.exists() {
            fs::write(ig, ignore::default_file(&cfg.default_ignore))?;
        }
        Ok(())
    }

    pub(crate) fn next_seq(&self) -> StoreResult<i64> {
        let n = self.store.state("next_seq")?.and_then(|v| v.parse().ok()).unwrap_or(1);
        self.store.set_state("next_seq", &(n + 1).to_string())?;
        Ok(n)
    }

    fn derive_digest(&self) -> String {
        let c = &self.cfg;
        sha256::sha256_hex(format!("{:?}{:?}{}{DERIVE}", c.prefix_map, c.assets.passthrough_globs, env!("CARGO_PKG_VERSION")).as_bytes())
    }

    pub(crate) fn with_derive<T>(&self, f: impl FnOnce(&Derive<'_>) -> T) -> T {
        let blob = |s: &str| self.blobs.get(s).ok().flatten();
        let derive = |r: &UpsertRecord, b: &[u8]| self.derive(r, b);
        f(&Derive { blob: &blob, derive: &derive })
    }
}

impl<B: Backend> Engine<B> {
    pub fn new(cfg: Config, store: B::Store, blobs: B::Blobs, host: B) -> Self {
        Engine { cfg, store, blobs, host, clock: Box::new(system_clock), hook: Box::new(|_| Ok(())), rendered: Mutex::default() }
    }

    pub(crate) fn lock(&self) -> StoreResult<B::Guard> {
        self.host.guard()
    }

    pub fn now(&self) -> Timestamp {
        (self.clock)()
    }

    /// The time for a new record: never earlier than any record seen so far, so that
    /// a slow clock cannot make a new version look old.
    pub(crate) fn next_ts(&self) -> StoreResult<Timestamp> {
        Ok(Timestamp(self.now().0.max(B::newest(self)?.0 + 1)))
    }

    pub(crate) fn is_markdown(&self, path: &str) -> bool {
        path.ends_with(".md") && !self.cfg.is_passthrough(path)
    }

    pub(crate) fn heal(&self, raw: &[u8], at: &HealAt<'_>) -> Result<HealResult, HealError> {
        let fallback;
        let defaults = match self.cfg.domains.get(at.domain) {
            Some(d) => &d.defaults,
            None => {
                fallback = DomainDefaults { doc_type: "unknown".into(), tier: Tier::Session, visibility: Visibility::Private, model_policy: ModelPolicy::None };
                &fallback
            }
        };
        auto_heal(
            raw,
            &HealContext {
                path: at.path,
                display_path: at.display_path,
                domain: at.domain,
                project: at.project,
                caller_id: at.caller_id,
                caller_kind: at.caller_kind,
                existing_uri: at.existing,
                path_rules: &self.cfg.path_rules,
                prefix_map: &self.cfg.prefix_map,
                defaults,
                default_session_ttl_days: self.cfg.default_session_ttl_days,
                minted_ulid: at.minted,
            },
        )
    }

    /// Quads, link targets and search text of a stored version. Live commits and
    /// replay both use this, so they cannot disagree.
    pub(crate) fn derive(&self, r: &UpsertRecord, bytes: &[u8]) -> Derived {
        if let Some(asset) = self.described(&r.path) {
            return self.derive_description(r, &asset, bytes);
        }
        if !self.is_markdown(&r.path) {
            return Derived::default();
        }
        let at = HealAt {
            path: &r.path,
            display_path: r.display_path.as_deref(),
            domain: &r.domain,
            project: r.project.as_deref(),
            caller_id: &r.owner_id,
            caller_kind: PrincipalKind::Human,
            existing: Some(&r.uri),
            minted: r.uri.ulid(),
        };
        match self.heal(bytes, &at) {
            Ok(h) => Derived {
                quads: h.document.quads,
                link_targets: h.document.link_targets,
                title: h.document.title,
                // A description says best what a document is for, so it is found and comes first.
                fts_unconditional_text: Some(match ordinatio_parser::peek(bytes, "description").and_then(|v| v.scalar()) {
                    Some(d) if !d.trim().is_empty() => format!("{}\n{}", d.split_whitespace().collect::<Vec<_>>().join(" "), h.document.fts_unconditional_text),
                    _ => h.document.fts_unconditional_text,
                }),
                tags: h.document.frontmatter.tags.join(" "),
            },
            Err(_) => Derived::default(),
        }
    }

    pub(crate) fn step(&self, s: Step) -> Result<(), StoreError> {
        (self.hook)(s)
    }

    /// The document that now carries an address, following aliases.
    pub(crate) fn current(&self, ctx: &CallerContext, uri: &str) -> StoreResult<Option<Document>> {
        if let Some(d) = self.store.any(ctx, uri)? {
            return Ok(Some(d));
        }
        let Some(u) = Uri::parse(uri) else { return Ok(None) };
        Ok(self.store.get_by_uri(ctx, &u, self.now())?.document())
    }
}

pub(crate) struct HealAt<'a> {
    pub path: &'a str,
    pub display_path: Option<&'a str>,
    pub domain: &'a str,
    pub project: Option<&'a str>,
    pub caller_id: &'a str,
    pub caller_kind: PrincipalKind,
    pub existing: Option<&'a Uri>,
    pub minted: Ulid,
}

/// Runs a future that never waits, which is true of every [`Engine`] operation.
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

impl<B: Backend> ControlPlane for Engine<B> {
    async fn get_slice_manifest(&self, ctx: &CallerContext, req: SliceManifestRequest) -> CpResult<SliceManifest> {
        self.manifest(ctx, &req)
    }
    async fn get_blobs(&self, ctx: &CallerContext, req: GetBlobsRequest) -> CpResult<GetBlobsResponse> {
        self.blobs_for(ctx, &req)
    }
    async fn commit(&self, ctx: &CallerContext, req: CommitRequest) -> CpResult<CommitResponse> {
        let _l = self.lock().map_err(store_error)?;
        let opts = SaveOptions { mime_type: req.mime_type.clone(), ..Default::default() };
        let s = self.save(ctx, &req.domain, &req.path, &req.content_base64.0, req.base_version_id.as_deref(), opts)?;
        Ok(s.response)
    }
    async fn delete(&self, ctx: &CallerContext, req: DeleteRequest) -> CpResult<DeleteResponse> {
        let _l = self.lock().map_err(store_error)?;
        self.remove(ctx, &req.uri, &req.base_version_id).map(|seq| DeleteResponse { seq })
    }
    async fn promote(&self, ctx: &CallerContext, req: PromoteRequest) -> CpResult<PromoteResponse> {
        let _l = self.lock().map_err(store_error)?;
        self.promote_document(ctx, &req)
    }
    async fn events_since(&self, ctx: &CallerContext, req: EventsSinceRequest) -> CpResult<Vec<SequencedEvent>> {
        let slice = self.slice(&req.slice_id)?;
        let e = self.store.list_events_since(ctx, &slice.domains, req.since_seq, self.now()).map_err(store_error)?;
        Ok(e.into_iter().map(|(seq, event)| SequencedEvent { seq, event }).collect())
    }
    async fn search(&self, ctx: &CallerContext, req: SearchRequest) -> CpResult<SearchResponse> {
        self.search_documents(ctx, &req, None)
    }
}
