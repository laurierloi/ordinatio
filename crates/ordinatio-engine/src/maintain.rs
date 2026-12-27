//! Rebuilding, snapshots and integrity checks (T4-07, T4-09).

use crate::*;
use ordinatio_store::blob::write_atomic;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    pub what: String,
    pub fix: String,
}

impl<B: Backend> Engine<B> {
    /// Rights that are allowed, but rarely meant.
    pub(crate) fn cautions(&self) -> impl Iterator<Item = Finding> {
        let fix = "Remove them under `identities/`, or accept the risk";
        self.cfg.cautions().into_iter().map(|what| Finding { severity: Severity::Warning, code: "UnusualCapability", what, fix: fix.into() })
    }
}

impl Engine {
    /// Writes a copy of the index into the synced folder, with a checksum.
    pub fn snapshot(&self) -> StoreResult<PathBuf> {
        let _l = self.lock()?;
        self.catch_up(false)?;
        let dir = self.root.join(".ordinatio/snapshots");
        fs::create_dir_all(&dir)?;
        let name = format!("{:013}-{}.sqlite", self.now().0, self.journal.machine());
        // SQLite must not work inside the synced folder, so copy the finished file.
        let tmp = self.data.join("snapshot.tmp");
        let _ = fs::remove_file(&tmp);
        self.store.snapshot_to(&tmp)?;
        let bytes = fs::read(&tmp)?;
        fs::remove_file(&tmp)?;
        write_atomic(&dir.join(&name), &bytes)?;
        write_atomic(&dir.join(format!("{name}.sha256")), sha256::sha256_hex(&bytes).as_bytes())?;
        Ok(dir.join(name))
    }

    /// Rebuilds the index from the newest good snapshot plus later journal lines, or
    /// from the whole journal. Returns the engine and what was noteworthy.
    pub fn reindex(cfg: Config, root: &Path, data: &Path, machine: &str, use_snapshot: bool) -> StoreResult<(Engine, Vec<String>)> {
        let mut notes = Vec::new();
        // Another process may be writing.
        fs::create_dir_all(data)?;
        let lock = fs::File::options().create(true).truncate(false).write(true).open(data.join("lock"))?;
        lock.lock()?;
        for f in ["index.sqlite", "index.sqlite-wal", "index.sqlite-shm"] {
            let _ = fs::remove_file(data.join(f));
        }
        let mut snaps: Vec<PathBuf> = fs::read_dir(root.join(".ordinatio/snapshots"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "sqlite"))
            .collect();
        snaps.sort();
        for s in snaps.iter().rev().filter(|_| use_snapshot) {
            let sum = fs::read_to_string(format!("{}.sha256", s.display())).unwrap_or_default();
            let bytes = fs::read(s)?;
            if sha256::sha256_hex(&bytes) != sum.trim() {
                notes.push(format!("the snapshot {} is damaged and was skipped", s.display()));
                continue;
            }
            fs::write(data.join("index.sqlite"), bytes)?;
            let st = SqliteStore::open(&data.join("index.sqlite"))?;
            // What a snapshot says about files is true only for the machine that made it.
            st.raw_execute("DELETE FROM mirror", &[])?;
            st.raw_execute("DELETE FROM sync_state WHERE key = 'next_seq'", &[])?;
            break;
        }
        drop(lock);
        let e = Engine::open(cfg, root, data, machine)?;
        let _l = e.lock()?;
        let (_, _) = e.catch_up(true)?;
        for m in e.journal.machines()? {
            for (at, why) in e.journal.read_from(&m, 0)?.damaged {
                notes.push(format!("journal {m}.jsonl has a damaged line at byte {at}: {why}"));
            }
        }
        drop(_l);
        Ok((e, notes))
    }

    /// Checks that database, objects, journal and files agree. With `fix_safe` it
    /// repairs what can be repaired without losing anything.
    pub fn fsck(&self, fix_safe: bool) -> StoreResult<Vec<Finding>> {
        let _l = self.lock()?;
        let mut out = Vec::new();
        let mut add = |severity, code, what: String, fix: &str| out.push(Finding { severity, code, what, fix: fix.into() });
        let mut used = BTreeSet::new();
        for m in self.journal.machines()? {
            let b = self.journal.read_from(&m, 0)?;
            for (at, why) in b.damaged {
                add(Severity::Error, "DamagedJournalLine", format!("{m}.jsonl, byte {at}: {why}"), "Restore the file from the sync service's version history");
            }
            for (r, _) in b.records {
                if let JournalRecord::Upsert(u) = r {
                    used.insert(u.sha256.clone());
                }
            }
        }
        let current: BTreeSet<String> = self.store.all_documents()?.into_iter().filter(|d| d.deleted_at.is_none()).map(|d| d.blob_sha256).collect();
        for sha in &used {
            let state = match self.blobs.get(sha) {
                Ok(Some(_)) => continue,
                Ok(None) => "is missing",
                Err(StoreError::Corrupt(_)) => "is damaged",
                Err(e) => return Err(e),
            };
            if fix_safe && self.repair_blob(sha)? {
                add(Severity::Warning, "ObjectRestored", format!("object {sha} {state}; it was restored from its visible file"), "Nothing needs to be done");
                continue;
            }
            let severity = if current.contains(sha) { Severity::Error } else { Severity::Warning };
            add(severity, "MissingObject", format!("object {sha} {state}"), "Let the sync service finish, or restore the file from its version history");
        }
        for sha in self.blobs.list()?.iter().filter(|s| !used.contains(*s)) {
            add(
                Severity::Warning,
                "UnusedObject",
                format!("no journal refers to object {sha}"),
                "Another machine's journal may still arrive; otherwise ord fsck --confirm-purge",
            );
        }
        let missing = |sql: &str| -> StoreResult<Vec<String>> {
            Ok(self.store.raw(sql, &[])?.iter().map(|r| r.iter().filter_map(|v| v.text()).collect::<Vec<_>>().join(" -> ")).collect())
        };
        let known = "SELECT uri FROM documents UNION SELECT uri FROM document_tombstones";
        for x in missing(&format!("SELECT alias_uri, canonical_uri FROM uri_aliases WHERE canonical_uri NOT IN ({known})"))? {
            add(Severity::Warning, "DanglingAlias", x, "The target expired without being cited; no action is needed");
        }
        for x in missing(&format!(
            "SELECT source_uri, object_value FROM rdf_quads WHERE object_kind = 'uri' AND object_value LIKE 'scr://%' AND object_value NOT IN ({known} UNION SELECT alias_uri FROM uri_aliases)"
        ))? {
            add(Severity::Warning, "BrokenLink", x, "Correct or remove the link");
        }
        for x in missing("SELECT uri FROM document_tombstones WHERE reason = 'ttl_expired' AND (last_version_id IS NULL OR last_blob_sha256 IS NULL)")? {
            add(Severity::Warning, "IncompleteTombstone", x, "ord reindex");
        }
        // The strongest check: the index must equal one built from the journal alone.
        // Without the text, derived data cannot be compared.
        if out.iter().any(|f| f.code == "MissingObject") {
            return Ok(out);
        }
        let behind = self.journal.machines()?.iter().any(|m| self.store.journal_offset(m).unwrap_or(0) != self.journal.len(m));
        if behind {
            out.push(Finding {
                severity: Severity::Warning,
                code: "JournalNotApplied",
                what: "some journal lines are not in the index yet".into(),
                fix: "ord sync".into(),
            });
            return Ok(out);
        }
        let fresh = SqliteStore::in_memory()?;
        for m in self.journal.machines()? {
            let r: Vec<JournalRecord> = self.journal.read_from(&m, 0)?.records.into_iter().map(|x| x.0).collect();
            self.with_derive(|d| fresh.apply(&r, &[], d))?;
        }
        if fresh.dump()? != self.store.dump()? {
            out.push(Finding {
                severity: Severity::Error,
                code: "IndexMismatch",
                what: "the index differs from the journal".into(),
                fix: "ord reindex".into(),
            });
        }
        out.extend(self.cautions());
        Ok(out)
    }

    fn repair_blob(&self, sha: &str) -> StoreResult<bool> {
        for d in self.store.all_documents()?.iter().filter(|d| d.blob_sha256 == sha) {
            if let Some((f, _)) = self.store.mirror_of(&d.uri.to_string())?
                && let Ok(b) = fs::read(self.files_dir().join(f))
                && sha256::sha256_hex(&b) == sha
            {
                self.blobs.put(&b)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Deletes objects that no journal line refers to.
    pub fn purge_unused(&self) -> StoreResult<usize> {
        let _l = self.lock()?;
        let mut used = BTreeSet::new();
        for m in self.journal.machines()? {
            let b = self.journal.read_from(&m, 0)?;
            if !b.damaged.is_empty() {
                return Err(StoreError::Corrupt(format!("{m}.jsonl has damaged lines, so it is not known which objects are unused")));
            }
            for (r, _) in b.records {
                if let JournalRecord::Upsert(u) = r {
                    used.insert(u.sha256);
                }
            }
        }
        let mut n = 0;
        for s in self.blobs.list()?.iter().filter(|s| !used.contains(*s)) {
            self.blobs.delete(s)?;
            n += 1;
        }
        Ok(n)
    }

    /// Stores bootstrap documents that do not exist yet. Returns their paths.
    pub fn seed(&self, ctx: &CallerContext) -> CpResult<Vec<String>> {
        Ok(self.apply_packs(ctx, false)?.created)
    }
}
