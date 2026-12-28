//! Keeps a mounted folder in step with a control plane.
//!
//! This crate knows neither the transport nor the disk: it works on a [`ControlPlane`]
//! and a [`Workspace`]. Its state lives outside the mounted folder (INV-04).

use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::nfc::nfc_lower;
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_parser::ignore::{Ignore, conflict_name, is_settings_path};
use ordinatio_parser::peek_uri;
use ordinatio_protocol::*;
use std::collections::{BTreeMap, BTreeSet};

/// The mounted folder. Paths use forward slashes and are relative to it.
pub trait Workspace {
    /// Every file with its SHA-256. `skip` names folders that need not be read.
    fn list(&self, skip: &dyn Fn(&str) -> bool) -> std::io::Result<BTreeMap<String, String>>;
    fn read(&self, path: &str) -> std::io::Result<Vec<u8>>;
    fn write(&self, path: &str, bytes: &[u8], read_only: bool) -> std::io::Result<()>;
    /// Writes only if the file still has the hash `was`, or still does not exist. Checks
    /// that as late as possible, because a person may save the file at any time.
    fn replace(&self, path: &str, bytes: &[u8], read_only: bool, was: Option<&str>) -> std::io::Result<bool>;
    fn set_read_only(&self, path: &str, read_only: bool) -> std::io::Result<()>;
    fn remove(&self, path: &str) -> std::io::Result<()>;
}

json_struct! {
    /// What was last delivered for one file.
    pub struct FileState {
        pub path: String,
        pub uri: Uri,
        pub version_id: String,
        pub sha256: String,
        pub read_only: bool,
        pub stub: bool,
        /// The newer remote version that a push ran into.
        pub conflict: Option<String>,
    }
}
json_struct! {
    pub struct MountState {
        pub slice_id: String,
        pub principal: Vec<String>,
        /// Whether the mount is for a dreaming run, which reads and writes less.
        pub dreaming: bool,
        pub seq: i64,
        pub domains: Vec<String>,
        pub domain_prefixed: bool,
        pub files: Vec<FileState>,
        /// Generated files that were written.
        pub synthesized: Vec<String>,
    }
}

impl MountState {
    pub fn new(slice_id: &str, principal: &[&str]) -> Self {
        Self {
            slice_id: slice_id.into(),
            principal: principal.iter().map(|s| (*s).to_owned()).collect(),
            dreaming: false,
            seq: 0,
            domains: vec![],
            domain_prefixed: false,
            files: vec![],
            synthesized: vec![],
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        Self::from_json(&Json::parse(text).ok()?).ok()
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub written: Vec<String>,
    pub removed: Vec<String>,
    pub pushed: Vec<String>,
    pub deleted: Vec<String>,
    /// Files with local edits that were not overwritten.
    pub kept: Vec<String>,
    /// Files that stay in the folder, since their names start with a dot.
    pub local: Vec<String>,
    pub conflicts: Vec<String>,
    pub errors: Vec<(String, ErrorPayload)>,
    pub warnings: Vec<(String, ErrorPayload)>,
    pub truncated: bool,
}

#[derive(Debug)]
pub enum GatewayError {
    Remote(ControlPlaneError),
    Io(std::io::Error),
}
impl From<ControlPlaneError> for GatewayError {
    fn from(e: ControlPlaneError) -> Self {
        Self::Remote(e)
    }
}
impl From<std::io::Error> for GatewayError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl GatewayError {
    pub fn payload(self) -> ErrorPayload {
        match self {
            Self::Remote(e) => *e.error,
            Self::Io(e) => {
                ErrorPayload::new("FileError", "A file could not be read or written.", format!("{e}."), "Check the folder and its permissions, then try again")
            }
        }
    }
}

type Res<T> = Result<T, GatewayError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// The local file, including any merge done by hand.
    Ours,
    Theirs,
}

pub struct GatewayCore<'a, C: ControlPlane, W: Workspace> {
    pub control: &'a C,
    pub workspace: &'a W,
    pub ctx: &'a CallerContext,
    pub state: MountState,
    pub ignore: Ignore,
}

const BATCH: usize = 256;
const SIDECAR: &[u8] = b"<!-- ordinatio:sidecar";

fn is_generated_root(p: &str) -> bool {
    p == "_index.md" || p == "_tombstones.jsonl" || p.starts_with("_graph/") || p.starts_with("_templates/")
}

impl<C: ControlPlane, W: Workspace> GatewayCore<'_, C, W> {
    fn list(&self) -> Res<BTreeMap<String, String>> {
        Ok(self.workspace.list(&|d| self.ignore.skips_dir(d) && !is_generated_root(&format!("{d}/")) && d != "_errors")?)
    }

    /// Brings the folder up to date. Files with local edits are left alone.
    pub async fn hydrate(&mut self) -> Res<Report> {
        let mut r = Report::default();
        let disk = self.list()?;
        self.refresh(&disk, &mut r).await?;
        Ok(r)
    }

    async fn refresh(&mut self, disk: &BTreeMap<String, String>, r: &mut Report) -> Res<()> {
        let q = SliceManifestRequest { slice_id: self.state.slice_id.clone(), budget: None, index_mode: None };
        let m = self.control.get_slice_manifest(self.ctx, q).await?;
        r.truncated = m.truncated;
        self.state.files.retain(|f| !f.path.is_empty());
        let old: BTreeMap<String, FileState> = self.state.files.iter().map(|f| (f.uri.to_string(), f.clone())).collect();
        let by_path: BTreeMap<&str, &FileState> = self.state.files.iter().map(|f| (f.path.as_str(), f)).collect();
        // A file counts as edited unless it is exactly what was delivered to its path.
        let edited = |p: &str| disk.get(p).is_some_and(|s| by_path.get(p).is_none_or(|f| f.sha256 != *s));
        let mut files = Vec::new();
        let mut need: BTreeSet<String> = BTreeSet::new();
        let mut writes: Vec<(String, String, bool)> = Vec::new();
        let mut wanted: BTreeSet<String> = BTreeSet::new();
        for e in &m.entries {
            let path = e.display_path.clone().unwrap_or_else(|| e.path.clone());
            let read_only = e.mode == FileMode::ReadOnly;
            let prev = old.get(&e.uri.to_string());
            let here = prev.map_or(path.as_str(), |p| p.path.as_str()).to_owned();
            let gone = prev.is_some() && !disk.contains_key(&here);
            let changed = edited(&here) || (here != path && edited(&path));
            let same = disk.get(&here).is_some_and(|s| *s == e.blob_sha256) && here == path;
            if (changed || gone) && !same {
                // The person's change waits for a push, against the version it started from.
                r.kept.push(here.clone());
                wanted.insert(here.clone());
                files.push(prev.cloned().unwrap_or_else(|| FileState {
                    path: here,
                    uri: e.uri.clone(),
                    version_id: e.version_id.clone(),
                    sha256: e.blob_sha256.clone(),
                    read_only,
                    stub: false,
                    conflict: None,
                }));
                continue;
            }
            if same {
                if prev.is_none_or(|p| p.read_only != read_only) {
                    self.workspace.set_read_only(&path, read_only)?;
                }
            } else {
                need.insert(e.blob_sha256.clone());
                writes.push((path.clone(), e.blob_sha256.clone(), read_only));
            }
            wanted.insert(path.clone());
            files.push(FileState {
                path,
                uri: e.uri.clone(),
                version_id: e.version_id.clone(),
                sha256: e.blob_sha256.clone(),
                read_only,
                stub: e.materialization == Materialization::Stub,
                conflict: None,
            });
        }
        let mut have: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let list: Vec<String> = need.into_iter().collect();
        for part in list.chunks(BATCH) {
            for b in self.control.get_blobs(self.ctx, GetBlobsRequest { sha256s: part.to_vec() }).await?.blobs {
                // Never write anything but what the manifest promised.
                if let Some(c) = b.content_base64.filter(|c| sha256_hex(&c.0) == b.sha256) {
                    have.insert(b.sha256, c.0);
                }
            }
        }
        let mut failed: BTreeSet<String> = BTreeSet::new();
        // The folder was listed before the server was asked. Whatever a person saved since
        // then stays, and waits for the next push.
        let now = |p: &str| self.workspace.read(p).ok().map(|b| sha256_hex(&b));
        for f in &self.state.files {
            if !wanted.contains(&f.path) && disk.get(&f.path) == Some(&f.sha256) && now(&f.path).as_ref() == Some(&f.sha256) {
                self.workspace.remove(&f.path)?;
                r.removed.push(f.path.clone());
            }
        }
        for (path, sha, read_only) in writes {
            match have.get(&sha) {
                Some(b) if self.workspace.replace(&path, b, read_only, disk.get(&path).map(String::as_str))? => r.written.push(path),
                Some(_) => {
                    r.kept.push(path.clone());
                    // The edit started from what was delivered here before.
                    match by_path.get(path.as_str()).filter(|old| files.iter().any(|f| f.path == path && f.uri.ulid() == old.uri.ulid())) {
                        Some(old) => files.iter_mut().filter(|f| f.path == path).for_each(|f| f.clone_from(old)),
                        None => _ = failed.insert(path),
                    }
                }
                None => {
                    // It changed after the manifest was made. The next run gets it.
                    failed.insert(path);
                }
            }
        }
        files.retain(|f| !failed.contains(&f.path));
        for s in &m.synthesized {
            if disk.get(&s.path) != Some(&sha256_hex(s.content.as_bytes())) {
                self.workspace.write(&s.path, s.content.as_bytes(), true)?;
            }
        }
        let now: Vec<String> = m.synthesized.iter().map(|s| s.path.clone()).collect();
        for p in self.state.synthesized.iter().filter(|p| !now.contains(p) && disk.contains_key(*p)) {
            self.workspace.remove(p)?;
        }
        self.state.synthesized = now;
        self.state.files = files;
        self.state.seq = m.seq;
        self.state.domains = m.domains;
        self.state.domain_prefixed = m.domain_prefixed;
        Ok(())
    }

    /// Domain and domain-relative path of a new file.
    fn place(&self, path: &str) -> Option<(String, String)> {
        if self.state.domain_prefixed {
            let (d, p) = path.split_once('/')?;
            return self.state.domains.iter().any(|x| x == d).then(|| (d.to_owned(), p.to_owned()));
        }
        match &self.state.domains[..] {
            [d] => Some((d.clone(), path.to_owned())),
            _ => None,
        }
    }

    fn placed_for(&self, f: &FileState, path: &str) -> (String, String) {
        self.place(path).filter(|(d, _)| d == f.uri.domain()).unwrap_or_else(|| {
            let p = path.strip_prefix(&format!("{}/", f.uri.domain())).unwrap_or(path);
            (f.uri.domain().to_owned(), p.to_owned())
        })
    }

    /// Sends local changes, writes notes about problems, and refreshes the folder.
    pub async fn push(&mut self, confirm_deletes: bool) -> Res<Report> {
        let mut r = Report::default();
        let disk = self.list()?;
        let known: BTreeMap<String, usize> = self.state.files.iter().enumerate().map(|(i, f)| (f.path.clone(), i)).collect();
        let mut fresh: Vec<&String> = Vec::new();
        for (path, sha) in &disk {
            if is_generated_root(path) || self.ignore.matches(path) {
                continue;
            }
            // Settings are local: a folder neither gets them from the Scriptorium nor adds any.
            if is_settings_path(path) {
                r.local.push(path.clone());
                continue;
            }
            let Some(&i) = known.get(path) else {
                fresh.push(path);
                continue;
            };
            if self.state.files[i].sha256 != *sha {
                self.send(path, Some(i), &mut r).await?;
            }
        }
        // A description comes before its file, which must never be seen without it.
        fresh.sort_by_key(|p| !p.ends_with(".meta.yaml"));
        let missing: Vec<usize> = known.iter().filter(|(p, _)| !disk.contains_key(*p)).map(|(_, &i)| i).collect();
        let mut moved = BTreeSet::new();
        for path in fresh {
            let bytes = self.workspace.read(path)?;
            let uri = peek_uri(&bytes);
            let from = missing.iter().copied().find(|&i| {
                let f = &self.state.files[i];
                !moved.contains(&i) && (uri.as_ref() == Some(&f.uri) || (uri.is_none() && disk[path] == f.sha256))
            });
            if let Some(i) = from {
                moved.insert(i);
            }
            self.send(path, from, &mut r).await?;
        }
        // Whatever was moved under such a name is not deleted. It comes back where it was.
        for path in &r.local {
            let uri = peek_uri(&self.workspace.read(path)?);
            for &i in &missing {
                let f = &self.state.files[i];
                if !moved.contains(&i) && (uri.as_ref() == Some(&f.uri) || (uri.is_none() && disk[path] == f.sha256)) {
                    moved.insert(i);
                    r.warnings.push((
                        f.path.clone(),
                        ErrorPayload::new(
                            "NotDeleted",
                            format!("`{}` was not deleted, and is here again.", f.path),
                            format!("`{path}` is the same document, so it may only have been moved. Such names are not stored."),
                            "To delete the document, delete that file as well",
                        ),
                    ));
                    self.state.files[i].path.clear();
                    break;
                }
            }
        }
        let gone: Vec<usize> = missing.into_iter().filter(|i| !moved.contains(i)).collect();
        let suspicious = gone.len() > 10 && gone.len() * 2 > known.len();
        for i in gone {
            let f = self.state.files[i].clone();
            if suspicious && !confirm_deletes {
                r.errors.push((
                    f.path,
                    ErrorPayload::new(
                        "ManyFilesMissing",
                        "This file is missing, together with most others.",
                        "Nothing was deleted, because the folder may be incomplete.",
                        "Mount the slice again, or run: ord push <dir> --confirm-deletes",
                    ),
                ));
                continue;
            }
            if f.read_only || f.stub {
                // Removing a read-only file only affects the local copy; it comes back.
                self.forget(i);
                continue;
            }
            match self.control.delete(self.ctx, DeleteRequest { uri: f.uri.clone(), base_version_id: f.version_id.clone() }).await {
                Ok(_) => {
                    r.deleted.push(f.path);
                    self.forget(i);
                }
                Err(e) if e.status >= 500 => return Err(e.into()),
                Err(e) => {
                    r.errors.push((f.path, *e.error));
                    self.forget(i);
                }
            }
        }
        let after = self.list()?;
        let mut kept = Report::default();
        self.refresh(&after, &mut kept).await?;
        r.written = kept.written;
        r.removed = kept.removed;
        r.truncated = kept.truncated;
        r.conflicts = self.state.files.iter().filter(|f| f.conflict.is_some()).map(|f| f.path.clone()).collect();
        self.notes(&r)?;
        Ok(r)
    }

    /// Makes the next refresh deliver the file again. The entry stays until then, so
    /// that the positions of the others do not change.
    fn forget(&mut self, i: usize) {
        self.state.files[i].path.clear();
    }

    async fn send(&mut self, path: &str, from: Option<usize>, r: &mut Report) -> Res<()> {
        let bytes = self.workspace.read(path)?;
        let f = from.map(|i| self.state.files[i].clone());
        if let Some(f) = f.as_ref().filter(|f| f.read_only || f.stub) {
            r.errors.push((
                path.to_owned(),
                ErrorPayload::new(
                    "ReadOnly",
                    format!("`{}` is read-only for you, so the change was not sent.", f.path),
                    "The document needs a review before it changes, or it has parts you cannot see.",
                    "Copy your text into a proposal, then delete this file to get the original back",
                ),
            ));
            return Ok(());
        }
        let Some((domain, rel)) = f.as_ref().map(|f| self.placed_for(f, path)).or_else(|| self.place(path)) else {
            r.errors.push((
                path.to_owned(),
                ErrorPayload::new(
                    "UnknownDomain",
                    format!("`{path}` is not inside a domain folder."),
                    "This slice has several domains, and the first folder names one.",
                    format!("Move the file into one of: {}", self.state.domains.join(", ")),
                ),
            ));
            return Ok(());
        };
        let q = CommitRequest {
            domain,
            path: rel,
            content_base64: base64::Bytes(bytes.clone()),
            base_version_id: f.as_ref().map(|f| f.version_id.clone()),
            mime_type: None,
        };
        match self.control.commit(self.ctx, q).await {
            Ok(c) => {
                r.warnings.extend(c.warnings.iter().map(|w| (path.to_owned(), w.clone())));
                r.pushed.push(path.to_owned());
                let stored = match c.normalized_base64 {
                    // Do not touch a file that was saved again in the meantime.
                    Some(n) if self.workspace.read(path)? == bytes => {
                        self.workspace.write(path, &n.0, false)?;
                        c.blob_sha256
                    }
                    Some(_) => sha256_hex(&bytes),
                    None => c.blob_sha256,
                };
                let s =
                    FileState { path: path.to_owned(), uri: c.uri, version_id: c.version_id, sha256: stored, read_only: false, stub: false, conflict: None };
                match from {
                    Some(i) => self.state.files[i] = s,
                    None => self.state.files.push(s),
                }
            }
            Err(e) if e.status >= 500 => return Err(e.into()),
            Err(e) => {
                let current = e.error.details.as_ref().and_then(|d| d.get("current_version_id")).and_then(Json::as_str).map(str::to_owned);
                match (from, current) {
                    (Some(i), Some(c)) if e.status == 409 => self.state.files[i].conflict = Some(c),
                    _ => r.errors.push((path.to_owned(), *e.error)),
                }
            }
        }
        Ok(())
    }

    /// Rewrites `_errors/` and conflict notes to match the last push.
    fn notes(&self, r: &Report) -> Res<()> {
        let mut want: BTreeMap<String, String> = r.errors.iter().map(|(p, e)| (format!("_errors/{p}.err.md"), e.to_error_sidecar())).collect();
        for f in &self.state.files {
            let Some(remote) = &f.conflict else { continue };
            let p = &f.path;
            let e = ErrorPayload::new(
                "VersionConflict",
                format!("`{p}` was not sent, because a newer version `{remote}` exists."),
                format!("Your copy is based on version `{}`, so sending it would overwrite the newer changes. Neither text was lost.", f.version_id),
                format!(
                    "1. Compare them: `ord diff {p}`\n2. Keep yours: `ord resolve {p} --ours`\n3. Keep the other: `ord resolve {p} --theirs`\n4. Combine them: edit `{p}`, then run `ord resolve {p} --merged`"
                ),
            );
            want.insert(conflict_name(p, "remote", 1), e.to_conflict_sidecar(&f.version_id, remote));
        }
        let have = self.workspace.list(&|d| d != "_errors" && !d.starts_with("_errors/") && self.ignore.skips_dir(d))?;
        for p in have.keys().filter(|p| (p.contains(".conflict.") || p.starts_with("_errors/")) && !want.contains_key(*p)) {
            if self.workspace.read(p)?.starts_with(SIDECAR) {
                self.workspace.remove(p)?;
            }
        }
        for (p, t) in &want {
            if have.get(p) != Some(&sha256_hex(t.as_bytes())) {
                self.workspace.write(p, t.as_bytes(), false)?;
            }
        }
        Ok(())
    }

    fn index_of(&self, path: &str) -> Res<usize> {
        let k = nfc_lower(path);
        self.state.files.iter().position(|f| nfc_lower(&f.path) == k).ok_or_else(|| {
            GatewayError::Remote(ControlPlaneError {
                status: 404,
                error: ErrorPayload::new(
                    "NotFound",
                    format!("`{path}` is not a file of this mount."),
                    "Only delivered files can be compared or resolved.",
                    "See `_index.md` for the files in this slice",
                )
                .boxed(),
            })
        })
    }

    /// The remote entry for a file, with its text.
    async fn remote(&self, i: usize) -> Res<(ManifestEntry, Vec<u8>)> {
        let q = SliceManifestRequest { slice_id: self.state.slice_id.clone(), budget: None, index_mode: None };
        let m = self.control.get_slice_manifest(self.ctx, q).await?;
        let id = self.state.files[i].uri.ulid();
        let missing = || GatewayError::Remote(ControlPlaneError::conflict(ErrorPayload::conflict_or_denied()));
        let e = m.entries.into_iter().find(|e| e.uri.ulid() == id).ok_or_else(missing)?;
        let b = self.control.get_blobs(self.ctx, GetBlobsRequest { sha256s: vec![e.blob_sha256.clone()] }).await?;
        let b = b.blobs.into_iter().next().and_then(|b| b.content_base64).ok_or_else(missing)?;
        Ok((e, b.0))
    }

    /// Local and remote text of a file.
    pub async fn compare(&self, path: &str) -> Res<(Vec<u8>, Vec<u8>)> {
        let i = self.index_of(path)?;
        Ok((self.workspace.read(&self.state.files[i].path)?, self.remote(i).await?.1))
    }

    /// Settles a conflict, then pushes and refreshes.
    pub async fn resolve(&mut self, path: &str, keep: Keep) -> Res<Report> {
        let i = self.index_of(path)?;
        let (e, bytes) = self.remote(i).await?;
        let f = &mut self.state.files[i];
        if keep == Keep::Theirs {
            self.workspace.write(&f.path, &bytes, e.mode == FileMode::ReadOnly)?;
            f.sha256.clone_from(&e.blob_sha256);
        } else {
            // The next push must see a change, whatever the file holds.
            f.sha256.clear();
        }
        f.version_id = e.version_id;
        f.uri = e.uri;
        f.conflict = None;
        self.push(false).await
    }
}
