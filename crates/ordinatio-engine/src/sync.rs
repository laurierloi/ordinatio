//! Reconciles the journal, the index and the visible files (FR-21, FR-22).
//!
//! For each file the mirror table remembers what was last known to be on disk. That
//! tells apart the three ways in which a file and the index can differ: the person
//! edited the file, another machine's change arrived, or both.

use crate::*;
use ordinatio_core::nfc::nfc_lower;
use ordinatio_parser::ignore::{self, Ignore, conflict_name};
use ordinatio_parser::{peek_uri, set_fields};
use ordinatio_store::blob::{replace_atomic, write_atomic};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::ErrorKind;

#[derive(Debug, Default)]
pub struct SyncReport {
    /// Journal records received from any machine.
    pub received: usize,
    /// Files whose edits were stored.
    pub saved: Vec<String>,
    /// Files updated or removed because the index was ahead.
    pub refreshed: Vec<String>,
    pub deleted: Vec<String>,
    pub expired: Vec<String>,
    /// Files that have an unresolved concurrent version.
    pub conflicts: Vec<String>,
    pub errors: Vec<(String, ErrorPayload)>,
    pub warnings: Vec<(String, ErrorPayload)>,
    /// Machines whose content files have not arrived yet.
    pub waiting: Vec<String>,
}

struct DiskFile {
    /// Path below `files/` exactly as on disk.
    rel: String,
    sha: String,
}

fn key(rel: &str) -> String {
    nfc_lower(rel)
}

/// The original name inside a sync service's `(... conflicted copy ...)` name.
pub(crate) fn original_of_copy(rel: &str) -> Option<String> {
    let low = rel.to_lowercase();
    if low.len() != rel.len() {
        return None;
    }
    let mark = low.find("conflicted copy")?;
    let open = rel[..mark].rfind(" (")?;
    let close = mark + rel[mark..].find(')')?;
    (!rel[open..close].contains('/')).then(|| format!("{}{}", &rel[..open], &rel[close + 1..]))
}

impl Engine {
    pub fn files_dir(&self) -> PathBuf {
        self.root.join("files")
    }

    /// Applies journal lines that the index has not seen. With `lenient`, records whose
    /// content is missing are applied anyway; otherwise that machine waits.
    pub(crate) fn catch_up(&self, lenient: bool) -> StoreResult<(usize, Vec<String>)> {
        let (mut n, mut waiting) = (0, Vec::new());
        for m in self.journal.machines()? {
            let from = self.store.journal_offset(&m)?;
            if self.journal.len(&m) == from {
                continue;
            }
            let b = self.journal.read_from(&m, from)?;
            let mut records = Vec::new();
            let mut end = b.end;
            let mut last = from.min(b.end);
            for (r, after) in b.records {
                if let JournalRecord::Upsert(u) = &r
                    && !lenient
                    && u.deleted_at.is_none()
                    && !self.blobs.exists(&u.sha256)
                {
                    end = last;
                    waiting.push(m.clone());
                    break;
                }
                last = after;
                records.push(r);
            }
            n += records.len();
            self.with_derive(|d| self.store.apply(&records, &[(m, end)], d))?;
        }
        Ok((n, waiting))
    }

    fn disk_sha(&self, rel: &str) -> Option<String> {
        fs::read(self.files_dir().join(rel)).ok().map(|b| sha256::sha256_hex(&b))
    }

    /// Brings the visible file of a document in line with the index. A file that holds
    /// anything unexpected is left alone, because the next sync treats it as an edit.
    /// `disk` is a file that was just read and stored, with its hash.
    pub(crate) fn show(&self, uri: &str, before: Option<&str>, disk: Option<&(PathBuf, String)>) -> StoreResult<bool> {
        let dir = self.files_dir();
        let entry = match self.store.mirror_of(before.unwrap_or(uri))? {
            None => self.store.mirror_of(uri)?,
            e => e,
        };
        let read_rel = disk.and_then(|(p, _)| Some(p.strip_prefix(&dir).ok()?.to_string_lossy().replace('\\', "/")));
        let known = |rel: &str| {
            let mut v: Vec<String> = Vec::new();
            if let Some((f, e)) = &entry
                && f == rel
            {
                v.push(e.sha256.clone());
                v.extend(e.pending.clone());
            }
            if let (Some(r), Some((_, sha))) = (&read_rel, disk)
                && r == rel
            {
                v.push(sha.clone());
            }
            v
        };
        let discard = |rel: &str| -> StoreResult<()> {
            if let Some(s) = self.disk_sha(rel)
                && known(rel).contains(&s)
            {
                fs::remove_file(dir.join(rel))?;
                // Leave no empty folders behind, but keep the domain's own folder.
                let mut up = dir.join(rel).parent().map(Path::to_owned);
                while let Some(p) = up.filter(|p| p.parent().is_some_and(|q| q != dir && q.starts_with(&dir))) {
                    if fs::remove_dir(&p).is_err() {
                        break;
                    }
                    up = p.parent().map(Path::to_owned);
                }
            }
            Ok(())
        };
        let Some(d) = self.store.get_unchecked(uri)?.filter(|d| d.deleted_at.is_none()) else {
            if let Some((f, _)) = &entry {
                discard(f)?;
                self.store.set_mirror(f, None)?;
            }
            return Ok(true);
        };
        let want = format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path));
        let sources: BTreeSet<String> = entry.iter().map(|(f, _)| f.clone()).chain(read_rel.clone()).collect();
        for old in sources.iter().filter(|o| **o != want) {
            if key(old) == key(&want) && !dir.join(&want).exists() {
                fs::rename(dir.join(old), dir.join(&want))?;
            } else if key(old) != key(&want) {
                discard(old)?;
            }
        }
        if let Some((f, _)) = entry.as_ref().filter(|(f, _)| *f != want) {
            self.store.set_mirror(f, None)?;
        }
        let bytes = self.blobs.get(&d.blob_sha256)?.ok_or_else(|| StoreError::Corrupt(format!("object {} is missing", d.blob_sha256)))?;
        let on_disk = self.disk_sha(&want);
        let done = MirrorEntry { uri: uri.to_owned(), sha256: d.blob_sha256.clone(), version: d.current_version_id.clone(), pending: None };
        // If someone edits the file while this runs, the next sync has to know which text
        // the edit started from: the one last seen here, or the one that was just stored.
        let seen = match (&entry, disk) {
            (Some((_, e)), _) => Some(e.clone()),
            (None, Some((_, sha))) if read_rel.as_ref() == Some(&want) => Some(MirrorEntry { sha256: sha.clone(), ..done.clone() }),
            _ => None,
        };
        match &on_disk {
            Some(s) if *s == d.blob_sha256 => {
                self.store.set_mirror(&want, Some(&done))?;
                return Ok(true);
            }
            Some(s) => {
                let from_rename = sources.iter().any(|o| known(o).contains(s));
                if !from_rename {
                    if seen.is_some() {
                        self.store.set_mirror(&want, seen.as_ref())?;
                    }
                    return Ok(false);
                }
            }
            None => {}
        }
        let old = MirrorEntry {
            sha256: on_disk.clone().unwrap_or_default(),
            version: entry.map_or_else(|| d.current_version_id.clone(), |(_, e)| e.version),
            pending: Some(d.blob_sha256.clone()),
            ..done.clone()
        };
        self.store.set_mirror(&want, Some(&old))?;
        let written = replace_atomic(&dir.join(&want), &bytes, || {
            self.step(Step::Replacing).map_err(std::io::Error::other)?;
            Ok(self.disk_sha(&want) == on_disk)
        })?;
        if !written {
            // Someone saved it at this very moment. The next sync takes that in.
            self.store.set_mirror(&want, seen.as_ref())?;
            return Ok(false);
        }
        self.store.set_mirror(&want, Some(&done))?;
        Ok(true)
    }

    fn scan(&self, r: &mut SyncReport) -> StoreResult<(BTreeMap<String, DiskFile>, Vec<String>)> {
        let ig = Ignore::new(&fs::read_to_string(self.root.join(".ordignore")).unwrap_or_default());
        let (mut out, mut copies) = (BTreeMap::new(), Vec::new());
        let mut todo = vec![String::new()];
        while let Some(rel) = todo.pop() {
            for e in fs::read_dir(self.files_dir().join(&rel))? {
                let e = e?;
                let Ok(name) = e.file_name().into_string() else {
                    let shown = e.file_name().to_string_lossy().into_owned();
                    r.errors.push((
                        format!("{rel}{shown}"),
                        ErrorPayload::new("InvalidPath", "This file name is not valid Unicode.", "It cannot be stored on every system.", "Rename the file"),
                    ));
                    continue;
                };
                let path = format!("{rel}{name}");
                let t = e.file_type()?;
                if t.is_dir() {
                    if rel.is_empty() && !self.cfg.domains.contains_key(&name) {
                        if !ig.skips_dir(&name) {
                            r.errors.push((
                                path,
                                ErrorPayload::new(
                                    "UnknownDomain",
                                    format!("`files/{name}` is not a configured domain."),
                                    "The first folder below `files/` must be a domain.",
                                    format!("Move the files, or add `domains/{name}.yaml` to the configuration"),
                                ),
                            ));
                        }
                    } else if !ig.skips_dir(&path) && !path.split_once('/').is_some_and(|(_, p)| ignore::is_generated(&format!("{p}/x"))) {
                        todo.push(format!("{path}/"));
                    }
                    continue;
                }
                if original_of_copy(&path).is_some() {
                    copies.push(path);
                    continue;
                }
                if ig.matches(&path) || path.split_once('/').is_some_and(|(_, p)| ignore::is_generated(p)) {
                    continue;
                }
                if t.is_symlink() {
                    r.errors.push((
                        path,
                        ErrorPayload::new(
                            "SymbolicLink",
                            "This file is a symbolic link.",
                            "A link could point outside the synced folder.",
                            "Replace the link with a copy of the file",
                        ),
                    ));
                    continue;
                }
                if rel.is_empty() {
                    r.errors.push((
                        path,
                        ErrorPayload::new(
                            "UnknownDomain",
                            "This file is outside every domain folder.",
                            "The first folder below `files/` must be a domain.",
                            "Move the file into a domain folder",
                        ),
                    ));
                    continue;
                }
                let sha = match fs::read(e.path()) {
                    Ok(b) => sha256::sha256_hex(&b),
                    Err(x) if x.kind() == ErrorKind::NotFound => continue,
                    Err(x) => return Err(x.into()),
                };
                let k = key(&path);
                if let Some(DiskFile { rel: other, .. }) = out.get(&k) {
                    r.errors.push((
                        path,
                        ErrorPayload::new(
                            "PathNormalizationCollision",
                            format!("This name differs from `{other}` only in capitals or accents."),
                            "Some systems cannot keep both files.",
                            "Rename one of them",
                        ),
                    ));
                    continue;
                }
                out.insert(k, DiskFile { rel: path, sha });
            }
        }
        copies.sort();
        Ok((out, copies))
    }

    fn store_file(&self, ctx: &CallerContext, rel: &str, base: Option<&str>, opts: SaveOptions, r: &mut SyncReport) -> StoreResult<()> {
        let file = self.files_dir().join(rel);
        let bytes = fs::read(&file)?;
        self.store_bytes(ctx, rel, &file, &bytes, base, opts, r)
    }

    #[allow(clippy::too_many_arguments)]
    fn store_bytes(
        &self,
        ctx: &CallerContext,
        rel: &str,
        file: &Path,
        bytes: &[u8],
        base: Option<&str>,
        mut opts: SaveOptions,
        r: &mut SyncReport,
    ) -> StoreResult<()> {
        let Some((domain, path)) = rel.split_once('/') else {
            return Ok(());
        };
        opts.source_file = Some(file.to_owned());
        // The text may have been corrected after it was read from the file.
        let on_disk = opts.disk_sha.clone().unwrap_or_else(|| sha256::sha256_hex(bytes));
        match self.save(ctx, domain, path, bytes, base, opts) {
            Ok(s) => {
                r.warnings.extend(s.response.warnings.iter().map(|w| (rel.to_owned(), w.clone())));
                if s.changed {
                    r.saved.push(rel.to_owned());
                } else {
                    let disk = (file.to_owned(), on_disk);
                    self.show(&s.response.uri.to_string(), None, Some(&disk))?;
                }
                Ok(())
            }
            // A storage failure must stop the run, not look like a problem with the file.
            Err(e) if e.status == 500 => Err(StoreError::Io(e.error.why)),
            Err(e) => {
                r.errors.push((rel.to_owned(), *e.error));
                Ok(())
            }
        }
    }

    /// One full reconciliation. `confirm_deletes` allows removing many files at once.
    pub fn sync(&self, ctx: &CallerContext, confirm_deletes: bool) -> StoreResult<SyncReport> {
        let _l = self.lock()?;
        let mut r = SyncReport::default();
        if !self.files_dir().is_dir() {
            return Err(StoreError::Io(format!("{} is missing; is the synced folder available?", self.files_dir().display())));
        }
        (r.received, r.waiting) = self.catch_up(false)?;
        r.refreshed.extend(self.refresh_access(ctx)?);
        r.refreshed.extend(self.refresh_descriptions(ctx)?);
        let (disk, copies) = self.scan(&mut r)?;
        let mirror = self.store.mirror()?;
        let live = |uri: &str| -> StoreResult<Option<Document>> { Ok(self.store.get_unchecked(uri)?.filter(|d| d.deleted_at.is_none())) };

        let mut handled: HashSet<String> = HashSet::new();
        let mut missing: Vec<(&String, &MirrorEntry)> = Vec::new();
        for (f, e) in &mirror {
            let Some(x) = disk.get(&key(f)) else {
                missing.push((f, e));
                continue;
            };
            handled.insert(key(f));
            let doc = self.current(ctx, &e.uri)?;
            let same_name = x.rel == *f;
            let untouched = x.sha == e.sha256 || Some(&x.sha) == e.pending.as_ref();
            let current = doc.as_ref().is_some_and(|d| d.blob_sha256 == x.sha && key(&format!("{}/{}", d.domain, d.path)) == key(f));
            if untouched || current {
                if !same_name {
                    // Only the capitals changed. Store that as a rename.
                    self.store_file(ctx, &x.rel, Some(&e.version), SaveOptions::default(), &mut r)?;
                    continue;
                }
                let settled = doc.as_ref().is_some_and(|d| d.current_version_id == e.version) && current && e.pending.is_none();
                if !settled {
                    if !current {
                        r.refreshed.push(f.clone());
                    }
                    let uri = doc.map_or_else(|| e.uri.clone(), |d| d.uri.to_string());
                    self.show(&uri, Some(&e.uri), Some(&(self.files_dir().join(&x.rel), x.sha.clone())))?;
                }
            } else {
                let file = self.files_dir().join(&x.rel);
                let mut bytes = fs::read(&file)?;
                let foreign = peek_uri(&bytes).is_some_and(|u| Uri::parse(&e.uri).is_some_and(|o| o.ulid() != u.ulid()));
                if foreign {
                    let owner = match key(f).split_once('/') {
                        Some((d, p)) => self.store.path_holder(d, p)?,
                        None => None,
                    };
                    if owner.is_some_and(|d| d.uri.to_string() == e.uri) {
                        // Another document's text was pasted over this one.
                        bytes = set_fields(&bytes, &[("uri", Some(e.uri.clone()))]).unwrap_or(bytes);
                    } else {
                        // The sync service put another document's file here. This one
                        // appears again at its own path.
                        self.store.set_mirror(f, None)?;
                        handled.remove(&key(f));
                        continue;
                    }
                }
                let fork = doc.as_ref().is_none_or(|d| d.current_version_id != e.version);
                // If the document moved while the file stayed, the edit follows it.
                let here = doc.as_ref().filter(|d| d.deleted_at.is_none()).map(|d| format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path)));
                let target = here.filter(|h| key(h) != key(&x.rel)).unwrap_or_else(|| x.rel.clone());
                let me = doc.as_ref().map(|d| d.uri.ulid()).or_else(|| Uri::parse(&e.uri).map(|u| u.ulid()));
                let target = self.free_place(&target, me.unwrap_or_else(|| new_id(self.now())))?;
                let opts = SaveOptions { fork, disk_sha: Some(x.sha.clone()), target: Uri::parse(&e.uri), ..Default::default() };
                self.store_bytes(ctx, &target, &file, &bytes, Some(&e.version), opts, &mut r)?;
            }
        }

        // A file that vanished in one place and appeared in another was moved.
        let mut fresh: Vec<(&String, &DiskFile)> = disk.iter().filter(|(k, _)| !handled.contains(*k)).collect();
        // A description comes before its file, which must never be seen without it.
        fresh.sort_by_key(|(k, _)| k.split_once('/').is_none_or(|(_, p)| self.described(p).is_none()));
        let mut gone = Vec::new();
        let mut moved: HashSet<&String> = HashSet::new();
        for (f, e) in missing {
            let named = fresh.iter().find(|(k, x)| {
                !moved.contains(k) && fs::read(self.files_dir().join(&x.rel)).ok().and_then(|b| peek_uri(&b)).is_some_and(|u| u.to_string() == e.uri)
            });
            let same = || fresh.iter().find(|(k, x)| !moved.contains(k) && x.sha == e.sha256);
            match named.or_else(same) {
                Some((k, x)) => {
                    moved.insert(k);
                    let doc = self.current(ctx, &e.uri)?;
                    let fork = doc.as_ref().is_none_or(|d| d.current_version_id != e.version);
                    let me = doc.as_ref().map(|d| d.uri.ulid()).or_else(|| Uri::parse(&e.uri).map(|u| u.ulid()));
                    let target = self.free_place(&x.rel, me.unwrap_or_else(|| new_id(self.now())))?;
                    let file = self.files_dir().join(&x.rel);
                    let bytes = fs::read(&file)?;
                    self.store_bytes(
                        ctx,
                        &target,
                        &file,
                        &bytes,
                        Some(&e.version),
                        SaveOptions { fork, target: Uri::parse(&e.uri), ..Default::default() },
                        &mut r,
                    )?;
                }
                None => gone.push((f, e)),
            }
        }
        // An unmounted or half-synced folder looks like a mass deletion.
        let suspicious = gone.len() > 10 && gone.len() * 2 > mirror.len();
        for (f, e) in gone {
            let doc = self.current(ctx, &e.uri)?.filter(|d| d.deleted_at.is_none());
            match doc {
                Some(d) if d.current_version_id == e.version && e.pending.is_none() => {
                    if suspicious && !confirm_deletes {
                        r.errors.push((
                            f.clone(),
                            ErrorPayload::new(
                                "ManyFilesMissing",
                                "This file is missing, together with most others.",
                                "The folder may not be fully available, so nothing was deleted.",
                                "Restore the folder, or run: ord sync --confirm-deletes",
                            ),
                        ));
                        continue;
                    }
                    match self.remove(ctx, &d.uri, &d.current_version_id) {
                        Ok(_) => r.deleted.push(f.clone()),
                        Err(x) if x.status == 500 => return Err(StoreError::Io(x.error.why)),
                        Err(x) => {
                            r.errors.push((f.clone(), *x.error));
                            self.store.set_mirror(f, None)?;
                            self.show(&d.uri.to_string(), None, None)?;
                        }
                    }
                }
                // Newer content arrived, or a crash cut the write short: put it back.
                Some(d) => {
                    self.store.set_mirror(f, None)?;
                    self.show(&d.uri.to_string(), None, None)?;
                    r.refreshed.push(f.clone());
                }
                None => self.store.set_mirror(f, None)?,
            }
        }

        for (k, x) in fresh.into_iter().filter(|(k, _)| !moved.contains(k)) {
            let holder = match k.split_once('/') {
                Some((d, p)) => self.store.path_holder(d, p)?,
                None => None,
            };
            let file = self.files_dir().join(&x.rel);
            let bytes = fs::read(&file)?;
            let named = peek_uri(&bytes);
            if let Some(d) = &holder {
                if self.store.versions(ctx, &d.uri)?.iter().any(|v| v.blob_sha256 == x.sha) {
                    // The file is a stored version that the mirror forgot, or a late sync.
                    self.show(&d.uri.to_string(), None, Some(&(file, x.sha.clone())))?;
                    continue;
                }
                if named.as_ref() == Some(&d.uri) {
                    self.store_bytes(ctx, &x.rel, &file, &bytes, Some(&d.current_version_id), SaveOptions::default(), &mut r)?;
                    continue;
                }
            }
            let known = match &named {
                Some(u) => self.current(ctx, &u.to_string())?,
                None => None,
            };
            match (named, known) {
                (_, Some(d)) if d.deleted_at.is_some() || self.store.mirror_of(&d.uri.to_string())?.is_none() => {
                    // A deleted document came back, or its file was moved before the first sync.
                    let target = self.free_place(&x.rel, d.uri.ulid())?;
                    self.store_bytes(ctx, &target, &file, &bytes, Some(&d.current_version_id), SaveOptions::default(), &mut r)?;
                }
                (Some(_), Some(_)) => self.store_copy(ctx, x, &file, &bytes, &mut r)?,
                (Some(u), None) if self.is_retired(&u)? => self.store_copy(ctx, x, &file, &bytes, &mut r)?,
                (named, None) => {
                    // Another machine may have created a file with this name as well.
                    let id = named.map_or_else(|| new_id(self.now()), |u| u.ulid());
                    let target = self.free_place(&x.rel, id)?;
                    self.store_bytes(ctx, &target, &file, &bytes, None, SaveOptions { minted: Some(id), ..Default::default() }, &mut r)?;
                }
                (None, Some(_)) => {}
            }
        }

        for c in copies {
            self.recover_copy(ctx, &c, &mut r)?;
        }
        for d in self.store.all_documents()? {
            if live(&d.uri.to_string())?.is_some() && self.store.mirror_of(&d.uri.to_string())?.is_none() {
                self.show(&d.uri.to_string(), None, None)?;
                r.refreshed.push(format!("{}/{}", d.domain, d.path));
            }
        }
        r.refreshed.extend(self.refresh_access(ctx)?);
        r.refreshed.extend(self.refresh_descriptions(ctx)?);
        r.expired = self.reap_locked()?;
        self.write_sidecars(&mut r)?;
        r.refreshed.sort();
        r.refreshed.dedup();
        Ok(r)
    }

    /// `rel`, or a similar free name when another document already has that path.
    fn free_place(&self, rel: &str, me: Ulid) -> StoreResult<String> {
        // A name generated for another document falls back to the plain name.
        let rel = if owns_tag(rel, me) { rel.to_owned() } else { split_tag(rel).map_or_else(|| rel.to_owned(), |x| x.0) };
        let k = key(&rel);
        let Some((d, p)) = k.split_once('/') else { return Ok(rel) };
        Ok(match self.store.path_holder(d, p)? {
            Some(h) if h.uri.ulid() != me => displaced(&rel, me),
            _ => rel,
        })
    }

    fn is_retired(&self, u: &Uri) -> StoreResult<bool> {
        let sql = "SELECT 1 FROM uri_aliases WHERE alias_uri = ?1 UNION SELECT 1 FROM document_tombstones WHERE uri = ?1";
        Ok(!self.store.raw(sql, &[u.to_string().into()])?.is_empty())
    }

    /// Stores a duplicated file as a document of its own.
    fn store_copy(&self, ctx: &CallerContext, x: &DiskFile, file: &Path, bytes: &[u8], r: &mut SyncReport) -> StoreResult<()> {
        let id = new_id(self.now());
        let target = self.free_place(&x.rel, id)?;
        let opts = SaveOptions { disk_sha: Some(x.sha.clone()), minted: Some(id), ..Default::default() };
        self.store_bytes(ctx, &target, file, &reminted(bytes), None, opts, r)
    }

    /// Takes in a sync service's "conflicted copy" as a concurrent version.
    fn recover_copy(&self, ctx: &CallerContext, rel: &str, r: &mut SyncReport) -> StoreResult<()> {
        let Some(orig) = original_of_copy(rel) else {
            return Ok(());
        };
        let file = self.files_dir().join(rel);
        let bytes = fs::read(&file)?;
        // The address in the text says whose copy it is; the name is only a hint.
        let named = match peek_uri(&bytes) {
            Some(u) => self.current(ctx, &u.to_string())?,
            None => None,
        };
        let doc = match (named, key(&orig).split_once('/')) {
            (Some(d), _) => Some(d),
            (None, Some((d, p))) => self.store.path_holder(d, p)?,
            (None, None) => None,
        };
        let Some(d) = doc else {
            r.errors.push((
                rel.to_owned(),
                ErrorPayload::new(
                    "OrphanedCopy",
                    "This conflicted copy has no original.",
                    format!("`{orig}` does not exist."),
                    "Rename the file to keep it, or delete it",
                ),
            ));
            return Ok(());
        };
        let versions = self.store.versions(ctx, &d.uri)?;
        let sha = sha256::sha256_hex(&bytes);
        if !versions.iter().any(|v| v.blob_sha256 == sha) {
            let parent = versions.iter().find(|v| v.version_id == d.current_version_id).and_then(|v| v.parent_version_id.clone());
            let base = parent.unwrap_or_else(|| d.current_version_id.clone());
            let opts = SaveOptions { recovered: true, target: Some(d.uri.clone()), ..Default::default() };
            match self.save(ctx, &d.domain, d.display_path.as_deref().unwrap_or(&d.path), &bytes, Some(&base), opts) {
                Ok(s) => r.warnings.extend(s.response.warnings.into_iter().map(|w| (rel.to_owned(), w))),
                Err(e) => {
                    r.errors.push((rel.to_owned(), *e.error));
                    return Ok(());
                }
            }
        }
        // Its text is stored now, so the extra file can go.
        fs::remove_file(file)?;
        Ok(())
    }

    /// Expires documents whose time is up. The caller holds the lock (T4-05).
    pub(crate) fn reap_locked(&self) -> StoreResult<Vec<String>> {
        let now = self.now();
        let mut out = Vec::new();
        for d in self.store.all_documents()? {
            if !d.is_expired(now) {
                continue;
            }
            let uri = d.uri.to_string();
            let ts = self.next_ts()?;
            let open = open_to_domain(&d);
            let rec = [JournalRecord::Tombstone(TombstoneRecord {
                event_id: new_id(ts).to_string(),
                ts,
                machine: self.journal.machine().to_owned(),
                uri: d.uri.clone(),
                domain: d.domain.clone(),
                doc_type: d.doc_type.clone(),
                // Markers are visible to the whole domain, so private ones say nothing.
                title: open.then(|| d.display_path.clone().unwrap_or_else(|| d.path.clone())),
                author_id: open.then(|| d.owner_id.clone()),
                act_as_id: None,
                summary_hint: None,
                last_version_id: Some(d.current_version_id.clone()),
                last_blob_sha256: Some(d.blob_sha256.clone()),
                reason: TombstoneReason::TtlExpired,
                expired_at: d.expires_at.unwrap_or(ts),
                keep_stub: self.store.is_cited(&uri, &self.cfg.prefix_map.derived_from_predicate)?,
            })];
            let end = self.journal.append(&rec, self.next_seq()?)?;
            let m = self.journal.machine().to_owned();
            self.with_derive(|x| self.store.apply(&rec, &[(m, end)], x))?;
            self.show(&uri, None, None)?;
            out.push(format!("{}/{}", d.domain, d.path));
        }
        Ok(out)
    }

    /// Rewrites the generated conflict notes and error reports to match the state.
    fn write_sidecars(&self, r: &mut SyncReport) -> StoreResult<()> {
        let dir = self.files_dir();
        let mut want: BTreeMap<String, String> = BTreeMap::new();
        for f in self.store.forks()? {
            let Some(d) = self.store.get_unchecked(&f.uri)? else {
                continue;
            };
            let rel = format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path));
            let name = (1..).map(|n| conflict_name(&rel, &f.author_id, n)).find(|n| !want.contains_key(n)).unwrap_or_default();
            let note = ErrorPayload::new(
                "Conflict",
                format!(
                    "`{rel}` was changed in two places at the same time. The file shows the later change, and the version by `{}` is kept as `{}`.",
                    f.author_id, f.version_id
                ),
                "Neither version contains the other's changes. Nothing was lost.",
                format!(
                    "1. Compare them: `ord diff {rel}`\n2. Keep the file as it is: `ord resolve {rel} --ours`\n3. Take the other version: `ord resolve {rel} --theirs`\n4. Combine them: edit `{rel}`, then run `ord resolve {rel} --merged`"
                ),
            );
            want.insert(name, note.to_conflict_sidecar(&d.current_version_id, &f.version_id));
            r.conflicts.push(rel);
        }
        r.conflicts.dedup();
        for (f, e) in &r.errors {
            want.insert(format!("_errors/{f}.err.md"), e.to_error_sidecar());
        }
        let mut have = Vec::new();
        let mut todo = vec![String::new()];
        while let Some(rel) = todo.pop() {
            for e in fs::read_dir(dir.join(&rel))?.flatten() {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                let p = format!("{rel}{name}");
                if e.file_type()?.is_dir() {
                    todo.push(format!("{p}/"));
                } else if (name.contains(".conflict.") && name.ends_with(".md")) || p.starts_with("_errors/") {
                    have.push(p);
                }
            }
        }
        for h in have.iter().filter(|h| !want.contains_key(*h)) {
            // Only notes that Ordinatio wrote; a person may use such a name too.
            if fs::read_to_string(dir.join(h)).is_ok_and(|t| t.starts_with("<!-- ordinatio:sidecar")) {
                fs::remove_file(dir.join(h))?;
            }
        }
        for (name, text) in &want {
            if fs::read_to_string(dir.join(name)).ok().as_ref() != Some(text) {
                write_atomic(&dir.join(name), text.as_bytes())?;
            }
        }
        if !want.keys().any(|k| k.starts_with("_errors/")) {
            let _ = fs::remove_dir_all(dir.join("_errors"));
        }
        Ok(())
    }
}

fn reminted(bytes: &[u8]) -> Vec<u8> {
    set_fields(bytes, &[("uri", None)]).unwrap_or_else(|_| bytes.to_vec())
}
