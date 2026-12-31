//! Where an engine keeps its documents: a synced folder, or a database with object
//! storage. Everything else in this crate is the same for both.

use crate::*;
use ordinatio_store::JournalRecord;

/// One change that is ready to be written. All rules have been applied.
#[allow(clippy::large_enum_variant)] // One exists at a time, for the length of a call.
pub enum Change<'a> {
    Save {
        rec: &'a UpsertRecord,
        alias: Option<AliasRecord>,
        bytes: &'a [u8],
        before: Option<&'a Document>,
        /// Another version may exist beside this one.
        concurrent: bool,
        /// A file that was just read, with the hash of what it holds.
        disk: Option<(PathBuf, String)>,
    },
    /// `rec` repeats the document, with its time of deletion.
    Delete(&'a UpsertRecord),
    Feedback(&'a FeedbackRecord),
}

pub trait Backend: Send + Sync + Sized + 'static {
    type Store: SharedStore;
    type Blobs: BlobStore;
    /// Held while one change is checked and written.
    type Guard;
    /// Whether it can erase a document for good. A folder that others keep copies of cannot.
    const ERASES: bool;

    fn guard(&self) -> StoreResult<Self::Guard>;
    /// Names the source of a record.
    fn machine(&self) -> &str;
    /// The time of the newest record, for clocks that run behind.
    fn newest(e: &Engine<Self>) -> StoreResult<Timestamp>;
    /// Writes a change and returns the number of its event, or 0.
    fn persist(e: &Engine<Self>, ctx: &CallerContext, c: Change<'_>) -> StoreResult<i64>;
    /// Writes a file and its description. Where others write at the same time, both or none.
    /// In a folder, only a crash can come in between, and the next sync brings them in line.
    fn persist_both(e: &Engine<Self>, ctx: &CallerContext, first: Change<'_>, second: Change<'_>) -> StoreResult<i64> {
        Self::persist(e, ctx, first)?;
        Self::persist(e, ctx, second)
    }
    /// Whether the document's visible file holds edits that are not stored.
    fn has_unsaved_edits(e: &Engine<Self>, d: &Document) -> StoreResult<bool>;
}

/// A folder that a sync service carries between machines.
pub struct Local {
    pub journal: Journal,
    /// The synced folder, with `files/` and `.ordinatio/`.
    pub root: PathBuf,
    /// Local data that must not be synced.
    pub data: PathBuf,
}

impl Backend for Local {
    type Store = SqliteStore;
    type Blobs = LocalBlobs;
    type Guard = fs::File;
    const ERASES: bool = false;

    /// Serializes writers across processes, for example `ord sync --watch` and a command.
    fn guard(&self) -> StoreResult<fs::File> {
        let f = fs::File::options().create(true).truncate(false).write(true).open(self.data.join("lock"))?;
        f.lock()?;
        Ok(f)
    }

    fn machine(&self) -> &str {
        self.journal.machine()
    }

    fn newest(e: &Engine) -> StoreResult<Timestamp> {
        e.store.last_ts().map(Timestamp)
    }

    /// The write order of INV-10.
    fn persist(e: &Engine, ctx: &CallerContext, c: Change<'_>) -> StoreResult<i64> {
        let append = |records: &[JournalRecord]| -> StoreResult<(String, u64)> {
            let end = e.journal.append(records, e.next_seq()?)?;
            e.step(Step::Journaled)?;
            Ok((e.journal.machine().to_owned(), end))
        };
        match c {
            Change::Save { rec, alias, bytes, before, concurrent, disk } => {
                e.step(Step::Checked)?;
                e.blobs.put(bytes)?;
                e.step(Step::BlobStored)?;
                let mut records: Vec<JournalRecord> = alias.clone().map(JournalRecord::Alias).into_iter().collect();
                records.push(JournalRecord::Upsert(Box::new(rec.clone())));
                let (machine, end) = append(&records)?;
                let seq = if concurrent {
                    e.with_derive(|d| e.store.apply(&records, &[(machine, end)], d))?;
                    0
                } else {
                    let alias = alias.map(AliasRecord::alias);
                    e.with_derive(|d| {
                        e.store.commit_local(
                            &AtomicCommit {
                                doc: &rec.document(),
                                version: &rec.version(),
                                derived: &e.derive(rec, bytes),
                                alias: alias.as_ref(),
                                expected_version_id: rec.parent_version_id.as_deref(),
                                grants: Some(&rec.grants),
                                shares: Some(&rec.shares),
                                event: &rec.event(),
                            },
                            &records,
                            &machine,
                            end,
                            d,
                        )
                    })?
                };
                e.step(Step::Indexed)?;
                // The visible file may lag behind; the next sync finishes it.
                e.show(&rec.uri.to_string(), before.map(|b| b.uri.to_string()).as_deref(), disk.as_ref())?;
                e.step(Step::FileWritten)?;
                Ok(seq)
            }
            Change::Delete(rec) => {
                let at = append(&[JournalRecord::Upsert(Box::new(rec.clone()))])?;
                e.with_derive(|d| e.store.apply(&[JournalRecord::Upsert(Box::new(rec.clone()))], &[at], d))?;
                e.step(Step::Indexed)?;
                let uri = rec.uri.to_string();
                e.show(&uri, Some(&uri), None)?;
                Ok(e.store.list_events_since(ctx, &[], 0, e.now())?.last().map_or(0, |x| x.0))
            }
            Change::Feedback(f) => {
                let r = [JournalRecord::Feedback(f.clone())];
                let at = append(&r)?;
                e.with_derive(|d| e.store.apply(&r, &[at], d))?;
                Ok(0)
            }
        }
    }

    fn has_unsaved_edits(e: &Engine, d: &Document) -> StoreResult<bool> {
        let m = e.store.mirror_of(&d.uri.to_string())?;
        Ok(m.is_some_and(|(f, x)| fs::read(e.files_dir().join(f)).is_ok_and(|b| sha256::sha256_hex(&b) != x.sha256)))
    }
}
