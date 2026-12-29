//! Storage seams shared by the local store and the PostgreSQL store (section 6.1).
//!
//! The traits are synchronous: both databases are reached through blocking calls, and
//! servers run them on worker threads. Every read takes the caller and filters by the
//! policy crate, so no query can forget the access rule.

use crate::journal::Decided;
use ordinatio_core::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The document changed since the version the caller started from.
    Conflict {
        current: Option<String>,
    },
    /// Another live document uses this path or address. It may be one that the
    /// caller cannot see, so callers must answer with the generic payload.
    PathTaken,
    NotFound,
    AliasCycle,
    /// The write is not allowed for the current database role.
    Denied(String),
    Corrupt(String),
    Io(String),
    Db(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { .. } => f.write_str("the document changed in the meantime"),
            Self::PathTaken => f.write_str("the path is not available"),
            Self::NotFound => f.write_str("not found"),
            Self::AliasCycle => f.write_str("the address change would form a loop"),
            Self::Denied(m) => write!(f, "not allowed: {m}"),
            Self::Corrupt(m) => write!(f, "damaged data: {m}"),
            Self::Io(m) => write!(f, "file error: {m}"),
            Self::Db(m) => write!(f, "database error: {m}"),
        }
    }
}
impl std::error::Error for StoreError {}
impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

pub trait BlobStore: Send + Sync {
    /// Stores bytes and returns their SHA-256. Storing the same bytes twice is a no-op.
    fn put(&self, bytes: &[u8]) -> StoreResult<String>;
    /// Returns verified bytes; content that does not match its name is `Corrupt`.
    fn get(&self, sha256: &str) -> StoreResult<Option<Vec<u8>>>;
    fn get_batch(&self, sha256s: &[String]) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for s in sha256s {
            if let Some(b) = self.get(s)? {
                out.push((s.clone(), b));
            }
        }
        Ok(out)
    }
    fn has(&self, sha256: &str) -> StoreResult<bool> {
        Ok(self.get(sha256)?.is_some())
    }
    fn delete(&self, sha256: &str) -> StoreResult<()>;
    fn list(&self) -> StoreResult<Vec<String>>;
}

#[derive(Clone, Debug, PartialEq)]
pub enum UriLookup {
    Live(Box<Document>),
    /// Reached through an old address.
    Aliased(Box<Document>),
    Tombstoned(Box<DocumentTombstone>),
    NotFound,
}

impl UriLookup {
    pub fn document(self) -> Option<Document> {
        match self {
            Self::Live(d) | Self::Aliased(d) => Some(*d),
            _ => None,
        }
    }
}

/// Everything derived from a document's text.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Derived {
    pub quads: Vec<RdfQuad>,
    pub link_targets: Vec<LinkTarget>,
    pub title: String,
    /// `None` for assets, which are not searchable.
    pub fts_unconditional_text: Option<String>,
    pub tags: String,
}

pub struct AtomicCommit<'a> {
    pub doc: &'a Document,
    pub version: &'a DocumentVersion,
    pub derived: &'a Derived,
    /// Set for an in-place move to a new address: `alias_uri` is the old one.
    pub alias: Option<&'a UriAlias>,
    /// `None` creates a document.
    pub expected_version_id: Option<&'a str>,
    /// Replaces the document's grants when present.
    pub grants: Option<&'a [DocumentGrant]>,
    /// Replaces the document's shares when present.
    pub shares: Option<&'a [Share]>,
    pub event: &'a DomainEvent,
}

/// Empty lists do not restrict.
#[derive(Clone, Debug, Default)]
pub struct SliceFilter {
    pub domains: Vec<String>,
    pub projects: Vec<String>,
    pub doc_types: Vec<String>,
    pub tiers: Vec<Tier>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct QuadFilter {
    pub sources: Option<BTreeSet<String>>,
    pub domain: Option<String>,
    pub subject: Option<String>,
    pub predicate: Option<String>,
    pub object_value: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SearchQuery {
    pub text: String,
    pub domain: Option<String>,
    pub project: Option<String>,
    pub doc_type: Option<String>,
    pub tier: Option<Tier>,
    pub limit: usize,
    /// Finds documents with some of the words and puts those first that have the most
    /// telling ones. Otherwise every word must occur, the last one as a beginning.
    pub any_word: bool,
}

/// Words that make a question of an English or French sentence and say nothing about its
/// subject. A text that has many of them would otherwise look like an answer.
const FILLERS: &[&str] = &[
    "a", "an", "and", "any", "are", "as", "at", "be", "been", "but", "by", "can", "did", "do", "does", "for", "from", "had", "has", "have", "how", "i", "if",
    "in", "is", "it", "its", "may", "me", "must", "my", "not", "of", "on", "or", "our", "should", "so", "that", "the", "them", "then", "there", "they", "this",
    "to", "was", "we", "were", "what", "when", "where", "which", "who", "whom", "whose", "why", "will", "with", "would", "you", "your", "au", "aux", "ce",
    "ces", "cette", "comment", "dans", "de", "des", "du", "elle", "en", "est", "et", "il", "ils", "je", "l", "la", "le", "les", "ma", "mes", "mon", "ne",
    "nous", "ou", "où", "par", "pas", "peut", "pour", "pourquoi", "puis", "qu", "quand", "que", "quel", "quelle", "quelles", "quels", "qui", "quoi", "se",
    "ses", "son", "sont", "sur", "un", "une", "vos", "votre", "vous",
];

impl SearchQuery {
    /// Letters and digits only, so that nobody can write a query of their own.
    pub fn words(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for w in self.text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase) {
            if !out.contains(&w) {
                out.push(w);
            }
        }
        if self.any_word && out.iter().any(|w| !FILLERS.contains(&w.as_str())) {
            out.retain(|w| !FILLERS.contains(&w.as_str()));
        }
        out.truncate(32);
        out
    }
}

/// Length of [`Opening::text`].
pub(crate) const OPENING: i64 = 600;

/// How a document introduces itself, without anything that is written under a condition.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Opening {
    pub title: String,
    /// The first characters of its searchable text.
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StoredHit {
    pub doc: Document,
    pub title: String,
    pub snippet: String,
}

pub trait MetadataStore: Send + Sync {
    fn get_by_uri(&self, ctx: &CallerContext, uri: &Uri, now: Timestamp) -> StoreResult<UriLookup>;
    fn get_by_path(&self, ctx: &CallerContext, domain: &str, path: &str, now: Timestamp) -> StoreResult<Option<Document>>;
    fn query_slice(&self, ctx: &CallerContext, f: &SliceFilter, now: Timestamp) -> StoreResult<Vec<Document>>;
    fn query_quads(&self, ctx: &CallerContext, f: &QuadFilter, now: Timestamp) -> StoreResult<Vec<RdfQuad>>;
    fn search(&self, ctx: &CallerContext, q: &SearchQuery, now: Timestamp) -> StoreResult<Vec<StoredHit>>;
    /// The openings of these live documents, by address. Those the caller may not read are missing.
    fn openings(&self, ctx: &CallerContext, uris: &BTreeSet<String>, now: Timestamp) -> StoreResult<BTreeMap<String, Opening>>;
    /// Whether some document that the caller may read has this content. Other
    /// callers' uploads stay undetectable (FR-32).
    fn exists_scoped(&self, ctx: &CallerContext, sha256: &str, now: Timestamp) -> StoreResult<bool>;
    fn grants(&self, ctx: &CallerContext, uri: &Uri) -> StoreResult<Vec<DocumentGrant>>;
    /// How a document is shared, for those who may change it. Others get an empty list.
    fn shares(&self, ctx: &CallerContext, uri: &Uri) -> StoreResult<Vec<Share>>;
    fn versions(&self, ctx: &CallerContext, uri: &Uri) -> StoreResult<Vec<DocumentVersion>>;
    /// Writes a version with everything derived from it. Returns the event number.
    fn commit_atomic(&self, ctx: &CallerContext, c: &AtomicCommit<'_>) -> StoreResult<i64>;
    /// Marks a document as deleted by adding a version that says so.
    fn soft_delete(&self, ctx: &CallerContext, uri: &Uri, expected: &str, version: &DocumentVersion, event: &DomainEvent) -> StoreResult<i64>;
    /// Removes an expired document unless it changed, was pinned or is on hold.
    fn expire_cas(&self, uri: &Uri, expected: &str, now: Timestamp, tombstone: Option<&DocumentTombstone>, event: &DomainEvent) -> StoreResult<bool>;
    fn list_events_since(&self, ctx: &CallerContext, domains: &[String], since: i64, now: Timestamp) -> StoreResult<Vec<(i64, DomainEvent)>>;
}

/// One row of the append-only `data_audit_log`.
pub struct AuditEntry<'a> {
    pub actor: &'a str,
    pub act_as: Option<&'a str>,
    pub action: &'a str,
    pub target: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub details: &'a str,
    pub at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fork {
    pub version_id: String,
    pub uri: String,
    pub author_id: String,
    pub blob_sha256: String,
}

/// How to name a document that may be gone.
pub enum Gone<'a> {
    /// The part of an address that promotion does not change.
    Id(Ulid),
    Path {
        domain: &'a str,
        path: &'a str,
    },
}

/// What the shared engine needs beyond [`MetadataStore`]. Both hosts provide it, so
/// saving, promoting, sharing and the rest exist only once (INV-11).
///
/// On the server, row security limits every method that takes a caller. What it hides
/// is reported as absent, and the database still refuses a write that would collide.
pub trait SharedStore: MetadataStore {
    /// A document by address, deleted ones included.
    fn any(&self, ctx: &CallerContext, uri: &str) -> StoreResult<Option<Document>>;
    /// The live document at a path.
    fn holder(&self, ctx: &CallerContext, domain: &str, path: &str) -> StoreResult<Option<Document>>;
    /// The live document of one owner at a path. In a team database, several people can
    /// have private files with the same name.
    fn held_by(&self, ctx: &CallerContext, domain: &str, path: &str, owner: &str) -> StoreResult<Option<Document>>;
    /// Every document, deleted ones included.
    fn documents(&self, ctx: &CallerContext) -> StoreResult<Vec<Document>>;
    /// The deleted documents of an identifier or a path, the last one deleted first.
    fn deleted(&self, ctx: &CallerContext, at: &Gone<'_>) -> StoreResult<Vec<Document>>;
    /// All shares, also for callers who may edit the text but not the shares.
    fn share_state(&self, ctx: &CallerContext, uri: &Uri) -> StoreResult<Vec<Share>>;
    fn shared_through(&self, ctx: &CallerContext, origin: &str) -> StoreResult<Vec<Document>>;
    /// When access was last decided. Only machines that work apart need to know.
    fn decided_at(&self, id: Ulid) -> StoreResult<Option<Timestamp>>;
    fn access_only_between(&self, id: Ulid, from: &str, to: &str) -> StoreResult<bool>;
    fn latest_seq(&self) -> StoreResult<i64>;
    fn record_audit(&self, ctx: &CallerContext, e: &AuditEntry<'_>) -> StoreResult<()>;
    fn candidates(&self, ctx: &CallerContext, target_norm: &str, now: Timestamp) -> StoreResult<Vec<Document>>;
    fn rejection(&self, ctx: &CallerContext, fingerprint: &str, now: Timestamp) -> StoreResult<Option<(String, Timestamp)>>;
    /// The last decision about a proposal. The caller checks who may read that.
    fn decided(&self, ctx: &CallerContext, uri: &Uri, now: Timestamp) -> StoreResult<Option<Decided>>;
    fn concurrent(&self) -> StoreResult<Vec<Fork>>;
}

/// Whether a share came through `origin`. A document is named by its identifier,
/// because promotion changes its address.
pub fn came_through(via: &str, origin: &str) -> bool {
    let id = |s: &str| Uri::parse(s).map(|u| u.ulid());
    !via.is_empty() && (via == origin || (id(via).is_some() && id(via) == id(origin)))
}

impl BlobStore for Box<dyn BlobStore> {
    fn put(&self, bytes: &[u8]) -> StoreResult<String> {
        (**self).put(bytes)
    }
    fn get(&self, sha256: &str) -> StoreResult<Option<Vec<u8>>> {
        (**self).get(sha256)
    }
    fn has(&self, sha256: &str) -> StoreResult<bool> {
        (**self).has(sha256)
    }
    fn delete(&self, sha256: &str) -> StoreResult<()> {
        (**self).delete(sha256)
    }
    fn list(&self) -> StoreResult<Vec<String>> {
        (**self).list()
    }
}
