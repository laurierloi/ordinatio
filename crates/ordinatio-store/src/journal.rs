//! Append-only `.ordinatio/journal/<machine>.jsonl` files (section 5.6).
//!
//! Each machine writes only its own file, so a file-sync service never has to merge.

use crate::traits::{StoreError, StoreResult};
use ordinatio_core::json::{Json, JsonCodec, JsonError};
use ordinatio_core::*;
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

json_struct! {
    pub struct UpsertRecord {
        pub event_id: String,
        pub ts: Timestamp,
        pub machine: String,
        /// What happened: `upsert`, `delete` or `promote`.
        pub event: EventType,
        pub uri: Uri,
        pub domain: String,
        pub project: Option<String>,
        pub path: String,
        pub display_path: Option<String>,
        pub doc_type: String,
        pub mime_type: Option<String>,
        pub size_bytes: Option<i64>,
        pub template_version: Option<u32>,
        pub tier: Tier,
        pub visibility: Visibility,
        pub owner_id: String,
        pub owner_agents_allowed: bool,
        pub model_policy: ModelPolicy,
        pub no_dream: bool,
        pub source_trust: SourceTrust,
        pub status: DocStatus,
        pub superseded_by: Option<Uri>,
        pub review_by: Option<String>,
        pub last_verified_at: Option<String>,
        pub pinned: bool,
        pub legal_hold: bool,
        pub upstream_acl_json: Option<String>,
        pub version_id: String,
        pub parent_version_id: Option<String>,
        /// Concurrent versions that this one settles.
        pub merges: Vec<String>,
        /// A copy recovered from a sync conflict. It never wins on its own.
        pub fork: bool,
        pub sha256: String,
        pub has_conditionals: bool,
        pub origin_pack: Option<String>,
        pub origin_sha256: Option<String>,
        pub expires_at: Option<Timestamp>,
        pub deleted_at: Option<Timestamp>,
        pub author_id: String,
        pub act_as_id: Option<String>,
        pub act_chain: Vec<String>,
        pub delegation_depth: u32,
        pub grants: Vec<DocumentGrant>,
        /// Who vouched for text that no person wrote.
        pub attested_by: Option<String>,
        pub shares: Vec<Share>,
        /// When visibility, grants or shares were last decided. Later versions repeat it.
        pub access_at: Option<Timestamp>,
        /// The version changes only who may see the document, not what it says.
        pub access_only: bool,
    }
}

impl UpsertRecord {
    pub fn document(&self) -> Document {
        Document {
            uri: self.uri.clone(),
            domain: self.domain.clone(),
            project: self.project.clone(),
            path: self.path.clone(),
            display_path: self.display_path.clone(),
            doc_type: self.doc_type.clone(),
            mime_type: self.mime_type.clone(),
            size_bytes: self.size_bytes,
            template_version: self.template_version,
            tier: self.tier,
            visibility: self.visibility,
            owner_id: self.owner_id.clone(),
            owner_agents_allowed: self.owner_agents_allowed,
            model_policy: self.model_policy,
            no_dream: self.no_dream,
            source_trust: self.source_trust,
            status: self.status,
            superseded_by: self.superseded_by.clone(),
            review_by: self.review_by.clone(),
            last_verified_at: self.last_verified_at.clone(),
            pinned: self.pinned,
            legal_hold: self.legal_hold,
            upstream_acl_json: self.upstream_acl_json.clone(),
            current_version_id: self.version_id.clone(),
            blob_sha256: self.sha256.clone(),
            has_conditionals: self.has_conditionals,
            origin_pack: self.origin_pack.clone(),
            origin_sha256: self.origin_sha256.clone(),
            expires_at: self.expires_at,
            deleted_at: self.deleted_at,
            updated_at: self.ts,
        }
    }

    pub fn version(&self) -> DocumentVersion {
        DocumentVersion {
            version_id: self.version_id.clone(),
            uri: self.uri.clone(),
            parent_version_id: self.parent_version_id.clone(),
            blob_sha256: self.sha256.clone(),
            author_id: self.author_id.clone(),
            act_as_id: self.act_as_id.clone(),
            act_chain: self.act_chain.clone(),
            delegation_depth: self.delegation_depth,
            created_at: self.ts,
        }
    }

    pub fn event(&self) -> DomainEvent {
        DomainEvent {
            event_id: self.event_id.clone(),
            event_type: self.event,
            domain: self.domain.clone(),
            project: self.project.clone(),
            visibility: self.visibility,
            owner_id: self.owner_id.clone(),
            uri: Some(self.uri.clone()),
            version_id: Some(self.version_id.clone()),
            path: Some(self.path.clone()),
            emitted_at: self.ts,
        }
    }
}

json_struct! {
    pub struct AliasRecord {
        pub event_id: String,
        pub ts: Timestamp,
        pub machine: String,
        pub alias_uri: Uri,
        pub canonical_uri: Uri,
        pub reason: AliasReason,
        pub created_by: String,
    }
}

json_struct! {
    pub struct TombstoneRecord {
        pub event_id: String,
        pub ts: Timestamp,
        pub machine: String,
        pub uri: Uri,
        pub domain: String,
        pub doc_type: String,
        pub title: Option<String>,
        pub author_id: Option<String>,
        pub act_as_id: Option<String>,
        pub summary_hint: Option<String>,
        /// The version that ended. A concurrent newer edit keeps the document alive.
        pub last_version_id: Option<String>,
        pub last_blob_sha256: Option<String>,
        pub reason: TombstoneReason,
        pub expired_at: Timestamp,
        /// False when nothing cites the document, so no marker is kept.
        pub keep_stub: bool,
    }
}

impl AliasRecord {
    pub fn alias(self) -> UriAlias {
        UriAlias { alias_uri: self.alias_uri, canonical_uri: self.canonical_uri, reason: self.reason, created_at: self.ts, created_by: self.created_by }
    }
}

impl TombstoneRecord {
    pub fn tombstone(&self) -> DocumentTombstone {
        DocumentTombstone {
            uri: self.uri.clone(),
            domain: self.domain.clone(),
            doc_type: self.doc_type.clone(),
            title: self.title.clone(),
            author_id: self.author_id.clone(),
            act_as_id: self.act_as_id.clone(),
            last_version_id: self.last_version_id.clone(),
            last_blob_sha256: self.last_blob_sha256.clone(),
            summary_hint: self.summary_hint.clone(),
            reason: self.reason,
            created_at: self.ts,
            expired_at: self.expired_at,
        }
        .sanitized()
    }
}

json_struct! {
    /// A decision about a proposal, kept so that it is not proposed again (T3-06).
    pub struct FeedbackRecord {
        pub event_id: String,
        pub ts: Timestamp,
        pub machine: String,
        pub proposal_uri: Uri,
        pub fingerprint_sha256: String,
        pub decision: Decision,
        pub decided_by: String,
        pub reason: Option<String>,
        pub cooldown_until: Option<Timestamp>,
    }
}
json_struct! {
    /// What became of a proposal, for whoever may read it.
    pub struct Decided {
        pub decision: String,
        pub by: String,
        pub at: Timestamp,
        pub reason: Option<String>,
    }
}
ordinatio_core::str_enum! { pub enum Decision { Accepted = "accepted", Rejected = "rejected", Deferred = "deferred" } }

#[derive(Clone, Debug, PartialEq)]
pub enum JournalRecord {
    Upsert(Box<UpsertRecord>),
    Alias(AliasRecord),
    Tombstone(TombstoneRecord),
    Feedback(FeedbackRecord),
}

impl JournalRecord {
    /// Identity for idempotent replay.
    pub fn key(&self) -> String {
        match self {
            Self::Upsert(r) => format!("v:{}", r.version_id),
            Self::Alias(r) => format!("a:{}", r.event_id),
            Self::Tombstone(r) => format!("t:{}", r.event_id),
            Self::Feedback(r) => format!("f:{}", r.event_id),
        }
    }
    pub fn lineage(&self) -> Ulid {
        match self {
            Self::Upsert(r) => r.uri.ulid(),
            Self::Alias(r) => r.alias_uri.ulid(),
            Self::Tombstone(r) => r.uri.ulid(),
            Self::Feedback(r) => r.proposal_uri.ulid(),
        }
    }
    pub fn ts(&self) -> Timestamp {
        match self {
            Self::Upsert(r) => r.ts,
            Self::Alias(r) => r.ts,
            Self::Tombstone(r) => r.ts,
            Self::Feedback(r) => r.ts,
        }
    }
    pub fn event_id(&self) -> &str {
        match self {
            Self::Upsert(r) => &r.event_id,
            Self::Alias(r) => &r.event_id,
            Self::Tombstone(r) => &r.event_id,
            Self::Feedback(r) => &r.event_id,
        }
    }
    pub fn to_line(&self, seq: i64) -> String {
        let (op, j) = match self {
            Self::Upsert(r) => ("upsert", r.to_json()),
            Self::Alias(r) => ("alias", r.to_json()),
            Self::Tombstone(r) => ("tombstone", r.to_json()),
            Self::Feedback(r) => ("feedback", r.to_json()),
        };
        let mut o = vec![("seq".to_owned(), Json::Int(seq)), ("op".to_owned(), Json::Str(op.into()))];
        if let Json::Obj(f) = j {
            // Empty fields read back as empty, so leaving them out loses nothing.
            o.extend(f.into_iter().filter(|(_, v)| *v != Json::Null));
        }
        Json::Obj(o).to_string()
    }
    pub fn from_line(s: &str) -> Result<Self, JsonError> {
        let mut j = Json::parse(s)?;
        if let Json::Obj(o) = &mut j {
            // Fields that section 5.6 leaves out of its examples.
            for (k, v) in [
                ("event", Json::Str("upsert".into())),
                ("status", Json::Str("active".into())),
                ("pinned", Json::Bool(false)),
                ("legal_hold", Json::Bool(false)),
                ("fork", Json::Bool(false)),
                ("keep_stub", Json::Bool(true)),
                ("merges", Json::Arr(Vec::new())),
                ("grants", Json::Arr(Vec::new())),
                ("shares", Json::Arr(Vec::new())),
                ("access_only", Json::Bool(false)),
            ] {
                if !o.iter().any(|(x, _)| x == k) {
                    o.push((k.into(), v));
                }
            }
        }
        let r = match j.get("op").and_then(Json::as_str) {
            Some("upsert") => Self::Upsert(Box::new(UpsertRecord::from_json(&j)?)),
            Some("alias") => Self::Alias(AliasRecord::from_json(&j)?),
            Some("tombstone") => Self::Tombstone(TombstoneRecord::from_json(&j)?),
            Some("feedback") => Self::Feedback(FeedbackRecord::from_json(&j)?),
            _ => return Err(JsonError("unknown operation".into())),
        };
        if let Self::Upsert(u) = &r {
            // Lines arrive through a synced folder, so nothing in them is trusted.
            let path_ok = PathValidator::validate(&u.domain, &u.path).is_ok_and(|v| v.path == u.path);
            if !path_ok || !owns_tag(&u.path, u.uri.ulid()) || u.uri.domain() != u.domain || !sha256::is_sha256_hex(&u.sha256) {
                return Err(JsonError("invalid address, path or hash".into()));
            }
        }
        Ok(r)
    }
}

/// Complete lines read from one machine's journal.
pub struct Batch {
    pub machine: String,
    /// Each record with the file offset just after it.
    pub records: Vec<(JournalRecord, u64)>,
    /// Damaged lines: offset and reason. They are skipped.
    pub damaged: Vec<(u64, String)>,
    /// Offset after the last complete line.
    pub end: u64,
}

pub struct Journal {
    dir: PathBuf,
    machine: String,
}

impl Journal {
    pub fn new(dir: &Path, machine: &str) -> Self {
        Self { dir: dir.to_owned(), machine: machine.to_owned() }
    }

    pub fn machine(&self) -> &str {
        &self.machine
    }

    fn file(&self, machine: &str) -> PathBuf {
        self.dir.join(format!("{machine}.jsonl"))
    }

    pub fn machines(&self) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let name = e?.file_name().to_string_lossy().into_owned();
            // Sync-service copies such as `pc (1).jsonl` repeat known lines. Reading
            // them is harmless, because records are idempotent.
            if let Some(m) = name.strip_suffix(".jsonl") {
                out.push(m.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Appends records durably and returns the new length of the file.
    pub fn append(&self, records: &[JournalRecord], first_seq: i64) -> StoreResult<u64> {
        fs::create_dir_all(&self.dir)?;
        let mut f = fs::OpenOptions::new().create(true).read(true).append(true).open(self.file(&self.machine))?;
        let len = f.metadata()?.len();
        let mut out = String::new();
        if len > 0 {
            let mut last = [0u8];
            f.seek(SeekFrom::End(-1))?;
            f.read_exact(&mut last)?;
            if last[0] != b'\n' {
                // A crash cut the last line short. Close it; readers skip it.
                out.push('\n');
            }
        }
        for (i, r) in records.iter().enumerate() {
            out.push_str(&r.to_line(first_seq + i as i64));
            out.push('\n');
        }
        // One write call, so a crash can damage only the end of this batch.
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
        Ok(len + out.len() as u64)
    }

    pub fn len(&self, machine: &str) -> u64 {
        fs::metadata(self.file(machine)).map_or(0, |m| m.len())
    }

    pub fn is_empty(&self, machine: &str) -> bool {
        self.len(machine) == 0
    }

    pub fn read_from(&self, machine: &str, offset: u64) -> StoreResult<Batch> {
        let mut out = Batch { machine: machine.to_owned(), records: Vec::new(), damaged: Vec::new(), end: offset };
        let mut f = match fs::File::open(self.file(machine)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        // A shorter file was replaced, so read it all again.
        let start = if offset > len { 0 } else { offset };
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        out.end = start;
        for line in buf.split_inclusive(|&b| b == b'\n') {
            if line.last() != Some(&b'\n') {
                break; // Still being written or synced.
            }
            let at = out.end;
            out.end += line.len() as u64;
            let parsed = std::str::from_utf8(line)
                .map_err(|_| JsonError("not UTF-8".into()))
                .map(str::trim)
                .and_then(|t| if t.is_empty() { Ok(None) } else { JournalRecord::from_line(t).map(Some) });
            match parsed {
                Ok(Some(r)) => out.records.push((r, out.end)),
                Ok(None) => {}
                Err(e) => out.damaged.push((at, e.0)),
            }
        }
        Ok(out)
    }
}

impl From<JsonError> for StoreError {
    fn from(e: JsonError) -> Self {
        Self::Corrupt(e.0)
    }
}

const TAG_LEN: usize = 8;

fn tag_of(id: Ulid) -> String {
    id.to_string()[26 - TAG_LEN..].to_ascii_lowercase()
}

/// Splits a generated `name~~<tag>.md` into `name.md` and the tag.
pub fn split_tag(path: &str) -> Option<(String, String)> {
    let cut = path.rfind('/').map_or(0, |i| i + 1);
    let (stem, ext) = match path[cut..].rfind('.').filter(|&i| i > 0) {
        Some(i) => path.split_at(cut + i),
        None => (path, ""),
    };
    let (base, tag) = stem.rsplit_once("~~")?;
    let ok = base.len() > cut && tag.len() == TAG_LEN && tag.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then(|| (format!("{base}{ext}"), tag.to_ascii_lowercase()))
}

/// The file name for a document whose own path is taken by another one, which happens
/// when two machines create the same path. The tag comes from the document's address,
/// and [`owns_tag`] keeps others from using it, so these names never collide.
pub fn displaced(path: &str, id: Ulid) -> String {
    let path = split_tag(path).map_or_else(|| path.to_owned(), |x| x.0);
    let cut = path.rfind('/').map_or(0, |i| i + 1);
    match path[cut..].rfind('.').filter(|&i| i > 0) {
        Some(i) => format!("{}~~{}{}", &path[..cut + i], tag_of(id), &path[cut + i..]),
        None => format!("{path}~~{}", tag_of(id)),
    }
}

/// False when a path carries the tag of a different document.
pub fn owns_tag(path: &str, id: Ulid) -> bool {
    split_tag(path).is_none_or(|(_, t)| t == tag_of(id))
}
