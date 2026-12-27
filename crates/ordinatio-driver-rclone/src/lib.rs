//! Exchanges a synced folder with any storage that `rclone` can reach, in place of the
//! desktop program of a sync service (FR-20 to FR-22).
//!
//! A general two-way sync would have to guess what a change means. Here the journal
//! says it. Each part travels in the way that suits it:
//!
//! - **Objects** never change, so missing ones are copied in either direction.
//! - **Journals** have one writer each. This machine sends its own and fetches the others.
//!   A journal is replaced only by a longer one that starts with the same lines.
//! - **Visible files** follow from the journals. A file on the remote that no journal
//!   explains was edited there by a person, for example on a phone. It is taken in like an
//!   edit on this machine, or as a concurrent version if both changed.
//!
//! What is sent goes in the order objects, journal, files. So whoever sees a file or a
//! journal line finds everything that explains it.

mod rclone;
mod state;

use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::nfc::nfc_lower;
use ordinatio_core::sha256::{is_sha256_hex, sha256_hex};
use ordinatio_core::{CallerContext, ErrorPayload, PathValidator, json_struct, uri};
use ordinatio_driver_sync::DiskWorkspace;
use ordinatio_engine::{Backend, Engine, SyncReport};
use ordinatio_gateway_core::Workspace;
use ordinatio_parser::ignore::{Ignore, is_generated};
use ordinatio_store::blob::write_atomic;
use ordinatio_store::{BlobStore, JournalRecord, MirrorEntry, StoreError, split_tag};
use rclone::{Entry, Rclone, join, sha_mark};
use state::{Seen, StateJson};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub type Fail = Box<ErrorPayload>;

const JOURNALS: &str = ".ordinatio/journal/";
const OBJECTS: &str = ".ordinatio/objects/sha256/";
/// Says which instance the remote belongs to.
const LABEL: &str = ".ordinatio/instance.json";

pub(crate) fn problem(code: &str, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> Fail {
    ErrorPayload::new(code, what, why, fix).boxed()
}

pub(crate) fn io_problem(what: &str, e: impl std::fmt::Display) -> Fail {
    problem("FileError", what, format!("{e}."), "Check the free space and the permissions of the local data folder")
}

fn st(e: StoreError) -> Fail {
    problem("StorageError", "The storage could not complete the operation.", format!("{e}."), "ord fsck")
}

json_struct! {
    /// Where to exchange. Each machine has its own, because rclone's names are local.
    pub struct Remote {
        pub remote: String,
        /// Whether the storage tells the SHA-256 of a file without reading it.
        pub sha256: bool,
    }
}

#[derive(Default)]
struct State {
    files: BTreeMap<String, Seen>,
    journals: BTreeMap<String, Seen>,
}

#[derive(Debug, Default)]
pub struct Exchange {
    /// Files that were edited or added on the remote.
    pub fetched: Vec<String>,
    /// Files that were deleted on the remote, and now here too.
    pub removed: Vec<String>,
    /// Files updated on the remote.
    pub sent: Vec<String>,
    /// Files removed from the remote, because they were deleted or moved here.
    pub withdrawn: Vec<String>,
    pub errors: Vec<(String, ErrorPayload)>,
}

impl Exchange {
    pub fn is_quiet(&self) -> bool {
        self.fetched.is_empty() && self.removed.is_empty() && self.sent.is_empty() && self.withdrawn.is_empty() && self.errors.is_empty()
    }
}

/// `rclone.json` and the folder `rclone/` in the local data folder of an instance.
struct Places(PathBuf);

impl Places {
    fn settings(&self) -> PathBuf {
        self.0.join("rclone.json")
    }
    fn dir(&self) -> PathBuf {
        self.0.join("rclone")
    }
    fn state(&self) -> PathBuf {
        self.dir().join("state.json")
    }
}

impl Remote {
    pub fn load(data: &Path) -> Result<Option<Remote>, Fail> {
        let Ok(t) = fs::read_to_string(Places(data.to_owned()).settings()) else { return Ok(None) };
        Json::parse(&t)
            .and_then(|j| Remote::from_json(&j))
            .map(Some)
            .map_err(|e| problem("FileError", "The settings of the remote are damaged.", format!("{e}."), "ord remote set <remote:folder>"))
    }

    /// Checks that `remote` can be reached and is free or belongs to this instance, and
    /// uses it from now on. Nothing is copied yet.
    pub fn set(data: &Path, instance: &str, remote: &str) -> Result<Remote, Fail> {
        if remote.starts_with('-') || remote.contains('\n') || !(remote.contains(':') || Path::new(remote).is_absolute()) {
            return Err(problem(
                "NoRemote",
                format!("`{remote}` is not the name of a remote."),
                "It has the form <remote>:<folder>, as in `gdrive:Scriptorium`.",
                "`rclone config` sets up an account, and `rclone listremotes` shows those there are",
            ));
        }
        let r = Remote { remote: remote.to_owned(), sha256: rclone::knows_sha256(remote)? };
        let p = Places(data.to_owned());
        fs::create_dir_all(p.dir()).map_err(|e| io_problem("The local data folder cannot be used.", e))?;
        let _l = lock(&p)?;
        let work = Work::new(&p)?;
        let rc = r.rclone();
        if rc.list_these(&[LABEL], &work.0)?.iter().any(|e| e.path == LABEL) {
            r.check_label(instance, &work)?;
        }
        let same = Remote::load(data).ok().flatten().is_some_and(|o| o.remote == r.remote);
        if !same {
            let _ = fs::remove_file(p.state());
        }
        write_atomic(&p.settings(), format!("{}\n", r.to_json()).as_bytes()).map_err(|e| io_problem("The settings cannot be saved.", e))?;
        Ok(r)
    }

    /// Stops exchanging. Nothing is deleted on either side.
    pub fn forget(data: &Path) -> Result<(), Fail> {
        let p = Places(data.to_owned());
        let _ = fs::remove_dir_all(p.dir());
        match fs::remove_file(p.settings()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_problem("The settings cannot be removed.", e)),
            _ => Ok(()),
        }
    }

    fn rclone(&self) -> Rclone<'_> {
        Rclone { remote: &self.remote, hashes: self.sha256 }
    }

    fn check_label(&self, instance: &str, work: &Work) -> Result<(), Fail> {
        let dir = work.fresh("label")?;
        self.rclone().fetch(&[LABEL], &dir, &work.0)?;
        let text = fs::read_to_string(dir.join(LABEL)).unwrap_or_default();
        let id = Json::parse(&text).ok().and_then(|j| j.get("instance").and_then(Json::as_str).map(str::to_owned));
        if id.as_deref() == Some(instance) {
            return Ok(());
        }
        Err(problem(
            "OtherInstance",
            format!("`{}` belongs to the instance `{}`.", self.remote, id.unwrap_or_else(|| "unknown".into())),
            format!("This one is `{instance}`, and mixing them would damage both."),
            "Choose another folder: ord remote set <remote:folder>",
        ))
    }
}

fn lock(p: &Places) -> Result<fs::File, Fail> {
    let f = fs::File::options().create(true).truncate(false).write(true).open(p.dir().join("lock")).map_err(|e| io_problem("The exchange cannot start.", e))?;
    f.lock().map_err(|e| io_problem("The exchange cannot start.", e))?;
    Ok(f)
}

/// A folder for files on their way, on the local disk and outside the synced folder.
struct Work(PathBuf);

impl Work {
    fn new(p: &Places) -> Result<Work, Fail> {
        let d = p.dir().join("work");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).map_err(|e| io_problem("The exchange cannot be prepared.", e))?;
        Ok(Work(d))
    }
    fn fresh(&self, name: &str) -> Result<PathBuf, Fail> {
        let d = self.0.join(name);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).map_err(|e| io_problem("The exchange cannot be prepared.", e))?;
        Ok(d)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put(dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), Fail> {
    let f = dir.join(rel);
    f.parent().map_or(Ok(()), fs::create_dir_all).and_then(|()| fs::write(f, bytes)).map_err(|e| io_problem("The exchange cannot be prepared.", e))
}

fn object_path(sha: &str) -> String {
    format!("{OBJECTS}{}/{sha}", &sha[..2])
}

/// One path as `mirror` and the journals name it, without a generated tag.
fn plain(rel: &str) -> String {
    nfc_lower(&split_tag(rel).map_or_else(|| rel.to_owned(), |x| x.0))
}

/// The name under which the engine takes a file in as a concurrent version.
fn copy_name(rel: &str, n: usize) -> String {
    let cut = rel.rfind('/').map_or(0, |i| i + 1);
    let dot = rel[cut..].rfind('.').filter(|&i| i > 0).map_or(rel.len(), |i| cut + i);
    let tail = if n > 1 { format!(" {n}") } else { String::new() };
    format!("{} (conflicted copy from the remote{tail}){}", &rel[..dot], &rel[dot..])
}

/// Adds the report of a later run.
pub fn merge(all: &mut SyncReport, r: SyncReport) {
    all.received += r.received;
    all.saved.extend(r.saved);
    all.refreshed.extend(r.refreshed);
    all.deleted.extend(r.deleted);
    all.expired.extend(r.expired);
    // These describe the state now, so the last ones count.
    (all.conflicts, all.errors, all.waiting) = (r.conflicts, r.errors, r.waiting);
    all.warnings.extend(r.warnings);
}

struct Listing {
    objects: BTreeMap<String, i64>,
    journals: BTreeMap<String, Entry>,
    files: BTreeMap<String, Entry>,
    /// Paths that exist more than once, which Google Drive allows.
    doubled: BTreeSet<String>,
    label: bool,
}

struct Round<'a> {
    e: &'a Engine,
    ctx: &'a CallerContext,
    r: &'a Remote,
    rc: Rclone<'a>,
    places: Places,
    work: Work,
    state: State,
    sync: SyncReport,
    out: Exchange,
    /// Files that look deleted on the remote, until a person confirms it.
    held: BTreeSet<String>,
}

/// Stores local edits, fetches what is new on the remote, and sends what is new here.
/// `confirm_deletes` allows removing many files at once.
pub fn exchange(e: &Engine, ctx: &CallerContext, r: &Remote, confirm_deletes: bool) -> Result<(SyncReport, Exchange), Fail> {
    let places = Places(e.data.clone());
    fs::create_dir_all(places.dir()).map_err(|x| io_problem("The local data folder cannot be used.", x))?;
    let _l = lock(&places)?;
    let state = load_state(&places, r);
    let work = Work::new(&places)?;
    let mut x = Round { e, ctx, r, rc: r.rclone(), places, work, state, sync: SyncReport::default(), out: Exchange::default(), held: BTreeSet::new() };
    let l = x.list()?;
    x.label(&l)?;
    x.fetch_history(&l.journals)?;
    x.run_sync(confirm_deletes)?;
    x.fetch_edits(&l, confirm_deletes)?;
    x.send(&l)?;
    Ok((x.sync, x.out))
}

fn load_state(p: &Places, r: &Remote) -> State {
    let read = || StateJson::from_json(&Json::parse(&fs::read_to_string(p.state()).ok()?).ok()?).ok();
    // Without it, both sides are compared from the start, and nothing is deleted.
    let Some(s) = read().filter(|s| s.remote == r.remote) else { return State::default() };
    let map = |v: Vec<Seen>| v.into_iter().map(|s| (s.path.clone(), s)).collect();
    State { files: map(s.files), journals: map(s.journals) }
}

impl Round<'_> {
    fn save(&self) -> Result<(), Fail> {
        let s = StateJson {
            remote: self.r.remote.clone(),
            files: self.state.files.values().cloned().collect(),
            journals: self.state.journals.values().cloned().collect(),
        };
        write_atomic(&self.places.state(), s.to_json().to_string().as_bytes()).map_err(|e| io_problem("The state of the exchange cannot be saved.", e))
    }

    /// What a file on the remote looks like after sending `sha`, if that is certain.
    fn mark_of(&self, sha: &str) -> Option<String> {
        self.r.sha256.then(|| sha_mark(sha))
    }

    fn saw_file(&mut self, path: &str, sha: &str, mark: Option<String>) {
        self.state.files.insert(path.to_owned(), Seen { path: path.to_owned(), sha256: sha.to_owned(), mark });
    }

    fn saw_journal(&mut self, name: &str, bytes: &[u8], mark: Option<String>) {
        self.state.journals.insert(name.to_owned(), Seen { path: name.to_owned(), sha256: sha256_hex(bytes), mark });
    }

    fn list(&mut self) -> Result<Listing, Fail> {
        let mut l = Listing { objects: BTreeMap::new(), journals: BTreeMap::new(), files: BTreeMap::new(), doubled: BTreeSet::new(), label: false };
        for e in self.rc.list_all()? {
            if e.path == LABEL {
                l.label = true;
            } else if let Some(o) = e.path.strip_prefix(OBJECTS) {
                if let Some((_, sha)) = o.split_once('/').filter(|(_, s)| is_sha256_hex(s)) {
                    l.objects.insert(sha.to_owned(), e.size);
                }
            } else if let Some(f) = e.path.strip_prefix("files/") {
                let f = f.to_owned();
                if l.files.insert(f.clone(), e).is_some() {
                    l.doubled.insert(f);
                }
            } else {
                self.add_journal(&mut l.journals, e);
            }
        }
        for f in &l.doubled {
            l.files.remove(f);
            self.out.errors.push((
                f.clone(),
                ErrorPayload::new(
                    "DoubledFile",
                    "The remote has several files with this name.",
                    "It is not clear which one counts, so none was changed.",
                    "Rename or delete the extra ones there, then run: ord sync",
                ),
            ));
        }
        Ok(l)
    }

    fn add_journal(&mut self, to: &mut BTreeMap<String, Entry>, e: Entry) {
        let Some(m) = e.path.strip_prefix(JOURNALS).and_then(|n| n.strip_suffix(".jsonl")).filter(|m| uri::is_slug(m)).map(str::to_owned) else { return };
        if to.insert(m.clone(), e).is_some() {
            let dir = join(&self.r.remote, JOURNALS.trim_end_matches('/'));
            self.out.errors.push((
                format!("{m}.jsonl"),
                ErrorPayload::new(
                    "DoubledFile",
                    "The remote has several journals with this name.",
                    "Only one of them can be read.",
                    format!("rclone dedupe --dedupe-mode largest \"{dir}\""),
                ),
            ));
        }
    }

    /// Marks an unused remote as ours, and refuses one that is not, or that was emptied.
    fn label(&mut self, l: &Listing) -> Result<(), Fail> {
        let new = self.state.files.is_empty() && self.state.journals.is_empty();
        match (l.label, new) {
            (true, false) => Ok(()),
            (true, true) => self.r.check_label(&self.e.cfg.instance_id, &self.work),
            (false, false) => Err(problem(
                "RemoteGone",
                format!("The Scriptorium is no longer in `{}`.", self.r.remote),
                "The folder may have been moved, renamed or emptied, so nothing was changed.",
                format!("Restore it, or fill it again from this machine: ord remote off, then ord remote set \"{}\"", self.r.remote),
            )),
            (false, true) => {
                let dir = self.work.fresh("label")?;
                let j = Json::Obj(vec![("instance".into(), Json::Str(self.e.cfg.instance_id.clone()))]);
                put(&dir, LABEL, format!("{j}\n").as_bytes())?;
                self.rc.send(&dir, &[LABEL], &self.work.0)
            }
        }
    }

    fn run_sync(&mut self, confirm: bool) -> Result<(), Fail> {
        let r = self.e.sync(self.ctx, confirm).map_err(st)?;
        merge(&mut self.sync, r);
        Ok(())
    }

    fn journal_file(&self, machine: &str) -> PathBuf {
        self.e.root.join(JOURNALS).join(format!("{machine}.jsonl"))
    }

    /// Takes over longer journals and the objects they need. Returns whether any came.
    fn fetch_history(&mut self, there: &BTreeMap<String, Entry>) -> Result<bool, Fail> {
        let changed: Vec<(&String, &Entry)> =
            there.iter().filter(|(m, e)| self.state.journals.get(*m).is_none_or(|s| s.mark.as_ref() != Some(&e.mark))).collect();
        let dir = self.work.fresh("journals")?;
        self.rc.fetch(&changed.iter().map(|(_, e)| e.path.as_str()).collect::<Vec<_>>(), &dir, &self.work.0)?;
        let mut any = false;
        for (m, e) in changed {
            // It may have been replaced since it was listed; then the next exchange gets it.
            let Ok(theirs) = fs::read(dir.join(&e.path)) else { continue };
            let file = self.journal_file(m);
            let mine = fs::read(&file).unwrap_or_default();
            let own = m == self.e.journal.machine();
            if theirs.len() > mine.len() && theirs.starts_with(&mine) {
                // The own journal gets longer here only if this machine was set up again.
                write_atomic(&file, &theirs).map_err(|x| io_problem("A journal cannot be saved.", x))?;
                any = true;
            } else if own && !mine.starts_with(&theirs) {
                return Err(problem(
                    "MachineNameTaken",
                    format!("Another computer also calls itself `{m}`."),
                    "Both would write to one journal, and one would lose its history. Nothing was sent.",
                    format!("Give this one a new name: ord init \"{}\" --config \"{}\" --machine <name>", self.e.root.display(), self.e.cfg.root.display()),
                ));
            } else if !mine.starts_with(&theirs) {
                self.out.errors.push((
                    format!("{m}.jsonl"),
                    ErrorPayload::new(
                        "JournalDiffers",
                        format!("The journal of `{m}` on the remote is not a continuation of the one here."),
                        "Journals only ever grow, so the copy here was kept.",
                        "Check on that computer that `ord fsck` finds no problem. Two computers may share this name",
                    ),
                ));
                continue;
            }
            self.saw_journal(m, &theirs, Some(e.mark.clone()));
        }
        self.fetch_objects()?;
        self.save()?;
        Ok(any)
    }

    /// Fetches the objects that some journal names and this machine lacks.
    fn fetch_objects(&mut self) -> Result<(), Fail> {
        let mut need = BTreeSet::new();
        for m in self.e.journal.machines().map_err(st)? {
            for (r, _) in self.e.journal.read_from(&m, 0).map_err(st)?.records {
                if let JournalRecord::Upsert(u) = r
                    && !self.e.blobs.exists(&u.sha256)
                {
                    need.insert(u.sha256);
                }
            }
        }
        let paths: Vec<String> = need.iter().map(|s| object_path(s)).collect();
        let dir = self.work.fresh("objects")?;
        self.rc.fetch(&paths.iter().map(String::as_str).collect::<Vec<_>>(), &dir, &self.work.0)?;
        for (sha, p) in need.iter().zip(&paths) {
            // A missing one makes the engine wait for the machine that has it.
            let Ok(b) = fs::read(dir.join(p)) else { continue };
            if sha256_hex(&b) == *sha {
                self.e.blobs.put(&b).map_err(st)?;
            } else {
                self.out.errors.push((
                    p.clone(),
                    ErrorPayload::new(
                        "DamagedObject",
                        "An object on the remote does not have the content that its name says.",
                        "It was not taken over.",
                        "Delete this file on the remote, then run `ord sync` on the computer that made the change",
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Whether a file of the remote can be a document here. Says so if a person should know.
    fn accepts(&mut self, ig: &Ignore, path: &str, size: i64) -> bool {
        let Some((d, p)) = path.split_once('/') else { return false };
        if ig.matches(path) || is_generated(p) {
            return false;
        }
        let mut no = |code: &str, what: &str, why: String, fix: &str| {
            self.out.errors.push((path.to_owned(), ErrorPayload::new(code, what, why, fix)));
            false
        };
        if !self.e.cfg.domains.contains_key(d) {
            return no(
                "UnknownDomain",
                "This file on the remote was not fetched.",
                format!("`{d}` is not a configured domain."),
                "Move it into a domain folder there",
            );
        }
        if let Err(e) = PathValidator::validate(d, p) {
            let e = e.payload(p);
            return no(&e.code, "This file on the remote was not fetched.", format!("{} {}", e.what, e.why), "Rename it there");
        }
        if size > i64::try_from(self.e.cfg.assets.max_blob_bytes).unwrap_or(i64::MAX) {
            return no("TooLarge", "This file on the remote was not fetched.", format!("It has {size} bytes."), "Keep it elsewhere, or raise `max_blob_bytes`");
        }
        true
    }

    /// Every text that some machine recorded for a path. A remote file with such a text
    /// was sent by a machine and is not an edit.
    fn recorded(&self) -> Result<HashSet<(String, String)>, Fail> {
        let mut out = HashSet::new();
        for m in self.e.journal.machines().map_err(st)? {
            for (r, _) in self.e.journal.read_from(&m, 0).map_err(st)?.records {
                if let JournalRecord::Upsert(u) = r {
                    out.insert((plain(&format!("{}/{}", u.domain, u.path)), u.sha256));
                }
            }
        }
        Ok(out)
    }

    /// Takes in what people changed on the remote itself.
    fn fetch_edits(&mut self, l: &Listing, confirm: bool) -> Result<(), Fail> {
        let ig = Ignore::new(&fs::read_to_string(self.e.root.join(".ordignore")).unwrap_or_default());
        let mut changed: Vec<&Entry> = Vec::new();
        for (p, e) in &l.files {
            if self.state.files.get(p).is_none_or(|s| s.mark.as_ref() != Some(&e.mark)) && self.accepts(&ig, p, e.size) {
                changed.push(e);
            }
        }
        // Where the storage tells hashes, most files need no download.
        let mirror = self.e.store.mirror().map_err(st)?;
        let name = |e: &Entry| e.path["files/".len()..].to_owned();
        changed.retain(|e| {
            let p = name(e);
            let same = e.sha.is_some() && mirror.get(&p).map(|m| &m.sha256) == e.sha.as_ref();
            if let (true, Some(sha)) = (same, &e.sha) {
                self.saw_file(&p, sha, Some(e.mark.clone()));
            }
            !same
        });
        let dir = self.work.fresh("files")?;
        self.rc.fetch(&changed.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), &dir, &self.work.0)?;
        let mut got: Vec<(String, Vec<u8>, String, String)> = Vec::new();
        for e in changed {
            // Gone or replaced by something else in the meantime: the next exchange sees it.
            if let Ok(b) = fs::read(dir.join(&e.path)) {
                let sha = sha256_hex(&b);
                got.push((name(e), b, sha, e.mark.clone()));
            }
        }
        for again in [false, true] {
            let mirror = self.e.store.mirror().map_err(st)?;
            let recorded = if got.is_empty() { HashSet::new() } else { self.recorded()? };
            got.retain(|(p, _, sha, mark)| {
                let known = mirror.get(p).is_some_and(|m| m.sha256 == *sha) || recorded.contains(&(plain(p), sha.clone()));
                if known {
                    self.saw_file(p, sha, Some(mark.clone()));
                }
                !known
            });
            let gone = self.gone(l, &mirror);
            if got.is_empty() && gone.is_empty() {
                break;
            }
            if !again {
                // Another machine may have sent these after the journals were read. Files
                // come last, so by now the journals explain them.
                let mut there = BTreeMap::new();
                for e in self.rc.list_journals()? {
                    self.add_journal(&mut there, e);
                }
                if self.fetch_history(&there)? {
                    self.run_sync(confirm)?;
                }
                continue;
            }
            self.take_in(&got, &gone, &mirror, confirm)?;
            self.save()?;
            self.run_sync(confirm)?;
        }
        self.save()
    }

    /// Files that were on the remote and are not there any more, though they are here.
    fn gone(&mut self, l: &Listing, mirror: &BTreeMap<String, MirrorEntry>) -> Vec<String> {
        let mut out = Vec::new();
        self.state.files.retain(|p, s| {
            if l.files.contains_key(p) || l.doubled.contains(p) {
                return true;
            }
            // Unless it changed here meanwhile, or never arrived: then it is sent again.
            let same = s.mark.is_some() && mirror.get(p).is_some_and(|m| m.sha256 == s.sha256 && m.pending.is_none());
            if same {
                out.push(p.clone());
            }
            same
        });
        out
    }

    fn take_in(
        &mut self,
        got: &[(String, Vec<u8>, String, String)],
        gone: &[String],
        mirror: &BTreeMap<String, MirrorEntry>,
        confirm: bool,
    ) -> Result<(), Fail> {
        let bad = |e: std::io::Error| io_problem("A file from the remote cannot be saved.", e);
        // Other commands of `ord` wait meanwhile.
        let _l = self.e.guard().map_err(st)?;
        let disk = DiskWorkspace::new(&self.e.files_dir()).map_err(bad)?;
        let sha_of = |p: &str| disk.read(p).ok().map(|b| sha256_hex(&b));
        for (p, bytes, sha, mark) in got {
            let now = sha_of(p);
            let clean = match (mirror.get(p), &now) {
                (None, None) => true,
                (Some(m), Some(d)) => m.sha256 == *d && m.pending.is_none() && self.state.files.get(p).is_some_and(|s| s.sha256 == *d),
                _ => false,
            };
            if now.as_ref() != Some(sha) {
                let to = if clean {
                    p.clone()
                } else {
                    // Both sides changed it, so both texts are kept.
                    (1..).map(|n| copy_name(p, n)).find(|c| sha_of(c).is_none_or(|s| s == *sha)).unwrap_or_default()
                };
                let was = if clean { now } else { sha_of(&to) };
                match disk.replace(&to, bytes, false, was.as_deref()) {
                    Ok(true) => {}
                    // Someone saved it here at this very moment. The next exchange sees both texts.
                    Ok(false) => continue,
                    Err(x) => {
                        self.out.errors.push((
                            p.clone(),
                            ErrorPayload::new("FileError", "This file from the remote cannot be saved.", format!("{x}."), "Correct this, then run: ord sync"),
                        ));
                        continue;
                    }
                }
            }
            self.out.fetched.push(p.clone());
            self.saw_file(p, sha, Some(mark.clone()));
        }
        let all = self.state.files.len();
        if !confirm && gone.len() > 1 && (gone.len() == all || (gone.len() > 10 && gone.len() * 2 > all)) {
            for p in gone {
                self.out.errors.push((
                    p.clone(),
                    ErrorPayload::new(
                        "ManyFilesMissing",
                        "This file is missing on the remote, together with most others.",
                        "Someone may have moved or emptied the folder, so nothing was deleted here.",
                        "Restore the files there, or accept the deletion: ord sync --confirm-deletes",
                    ),
                ));
            }
            self.held.extend(gone.iter().cloned());
            return Ok(());
        }
        for p in gone {
            // An edit made this very moment wins over the deletion.
            if sha_of(p) == mirror.get(p).map(|m| m.sha256.clone()) {
                disk.remove(p).map_err(bad)?;
                self.out.removed.push(p.clone());
            }
            self.state.files.remove(p);
        }
        Ok(())
    }

    /// Sends objects, then the journal, then the files.
    fn send(&mut self, l: &Listing) -> Result<(), Fail> {
        // Read in the opposite order: whatever a file shows is in the journal read after
        // it, and whatever the journal names is among the objects listed after that.
        let mirror = self.e.store.mirror().map_err(st)?;
        let me = self.e.journal.machine().to_owned();
        let mut journal = fs::read(self.journal_file(&me)).unwrap_or_default();
        journal.truncate(journal.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1));
        self.send_objects(l)?;

        let sent = self.state.journals.get(&me).is_some_and(|s| s.sha256 == sha256_hex(&journal)) && l.journals.contains_key(&me);
        if !sent && !journal.is_empty() {
            let name = format!("{JOURNALS}{me}.jsonl");
            let dir = self.work.fresh("journal")?;
            put(&dir, &name, &journal)?;
            self.rc.send(&dir, &[&name], &self.work.0)?;
            let mark = self.mark_of(&sha256_hex(&journal));
            self.saw_journal(&me, &journal, mark);
            self.save()?;
        }
        self.send_files(l, &mirror)
    }

    fn send_objects(&mut self, l: &Listing) -> Result<(), Fail> {
        let dir = self.work.fresh("objects")?;
        let mut paths = Vec::new();
        for sha in self.e.blobs.list().map_err(st)? {
            let len = fs::metadata(self.e.root.join(object_path(&sha))).map_or(-1, |m| i64::try_from(m.len()).unwrap_or(-1));
            if l.objects.get(&sha) == Some(&len) {
                continue;
            }
            match self.e.blobs.get(&sha) {
                Ok(Some(b)) => {
                    put(&dir, &object_path(&sha), &b)?;
                    paths.push(object_path(&sha));
                }
                Ok(None) => {}
                Err(StoreError::Corrupt(why)) => {
                    self.out
                        .errors
                        .push((object_path(&sha), ErrorPayload::new("DamagedObject", "An object was not sent.", format!("{why}."), "ord fsck --fix-safe")));
                }
                Err(e) => return Err(st(e)),
            }
        }
        self.rc.send(&dir, &paths.iter().map(String::as_str).collect::<Vec<_>>(), &self.work.0)
    }

    fn send_files(&mut self, l: &Listing, mirror: &BTreeMap<String, MirrorEntry>) -> Result<(), Fail> {
        let files = self.e.files_dir();
        let agreed = |s: Option<&Seen>, e: Option<&Entry>| match (s, e) {
            (_, None) => true,
            (Some(s), Some(e)) => s.mark.as_ref() == Some(&e.mark),
            (None, Some(_)) => false,
        };
        let known = &self.state.files;
        let old: Vec<String> = known
            .iter()
            .filter(|(p, s)| !mirror.contains_key(*p) && !files.join(p).exists() && !l.doubled.contains(*p) && agreed(Some(s), l.files.get(*p)))
            .map(|(p, _)| p.clone())
            .collect();
        let dir = self.work.fresh("files")?;
        let mut new: Vec<(String, String)> = Vec::new();
        for (p, m) in mirror {
            let there = l.files.get(p);
            let done = there.is_some() && known.get(p).is_some_and(|s| s.sha256 == m.sha256);
            if done || m.pending.is_some() || self.held.contains(p) || l.doubled.contains(p) || !agreed(known.get(p), there) {
                continue;
            }
            // Only stored texts leave this machine, never one that was refused, for
            // example because it holds a password.
            if !fs::read(files.join(p)).is_ok_and(|b| sha256_hex(&b) == m.sha256) {
                continue;
            }
            if let Some(b) = self.e.blobs.get(&m.sha256).map_err(st)? {
                put(&dir, &format!("files/{p}"), &b)?;
                new.push((p.clone(), m.sha256.clone()));
            }
        }
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }
        // Someone may have edited a file there since the start. Look again, and leave
        // such a file to the next exchange.
        let full: Vec<String> = old.iter().chain(new.iter().map(|(p, _)| p)).map(|p| format!("files/{p}")).collect();
        let now = self.rc.list_these(&full.iter().map(String::as_str).collect::<Vec<_>>(), &self.work.0)?;
        let now: BTreeMap<&str, &Entry> = now.iter().map(|e| (&e.path["files/".len()..], e)).collect();
        let same = |p: &str| now.get(p).map(|e| &e.mark) == l.files.get(p).map(|e| &e.mark);
        let old: Vec<String> = old.into_iter().filter(|p| same(p)).collect();
        new.retain(|(p, _)| same(p));

        // Deleting comes first: some storages do not tell `Plan.md` from `plan.md`.
        let there: Vec<String> = old.iter().filter(|p| l.files.contains_key(*p)).map(|p| format!("files/{p}")).collect();
        self.rc.delete(&there.iter().map(String::as_str).collect::<Vec<_>>(), &self.work.0)?;
        for p in &old {
            self.state.files.remove(p);
        }
        self.out.withdrawn.extend(there.iter().map(|p| p["files/".len()..].to_owned()));
        self.save()?;

        let full: Vec<String> = new.iter().map(|(p, _)| format!("files/{p}")).collect();
        self.rc.send(&dir, &full.iter().map(String::as_str).collect::<Vec<_>>(), &self.work.0)?;
        for (p, sha) in new {
            let mark = self.mark_of(&sha);
            self.saw_file(&p, &sha, mark);
            self.out.sent.push(p);
        }
        self.save()
    }
}
