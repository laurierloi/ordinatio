//! Wire types and the [`ControlPlane`] trait (FR-11).
//!
//! The local engine and the HTTP client implement the same trait. Paths here are
//! always domain-relative; no local file detail crosses this boundary (INV-03).

use ordinatio_core::base64::Bytes;
use ordinatio_core::json::{Json, JsonCodec, JsonError, field};
use ordinatio_core::{CallerContext, DomainEvent, ErrorPayload, SourceTrust, Tier, Uri, json_struct, str_enum};
use std::future::Future;

str_enum! {
    pub enum FileMode { ReadOnly = "0444", ReadWrite = "0644" }
}
str_enum! {
    /// Whether a file's bytes are delivered or replaced by a pointer (T3-01).
    pub enum Materialization { Inline = "inline", Stub = "stub" }
}
str_enum! {
    pub enum IndexMode { Full = "full", Summary = "summary", Capped = "capped" }
}
str_enum! {
    pub enum Overflow { TruncateOldest = "truncate_oldest", Error = "error" }
}
str_enum! {
    pub enum PromoteMode { InPlace = "in_place", Derived = "derived" }
}

json_struct! {
    pub struct SliceBudget {
        pub max_files: Option<u32>,
        pub max_bytes: Option<i64>,
        pub recency_top_k: Option<u32>,
        pub overflow: Overflow,
    }
}
json_struct! {
    pub struct SliceManifestRequest {
        pub slice_id: String,
        pub budget: Option<SliceBudget>,
        pub index_mode: Option<IndexMode>,
    }
}
json_struct! {
    pub struct ManifestEntry {
        pub uri: Uri,
        /// Path inside the mounted slice.
        pub path: String,
        pub display_path: Option<String>,
        pub mode: FileMode,
        pub version_id: String,
        /// Hash of the bytes this caller receives, so rendered text has its own.
        pub blob_sha256: String,
        pub size: i64,
        pub materialization: Materialization,
    }
}
json_struct! {
    /// A generated read-only file such as `_index.md`.
    pub struct SynthesizedFile { pub path: String, pub content: String }
}
json_struct! {
    pub struct SliceManifest {
        pub seq: i64,
        pub entries: Vec<ManifestEntry>,
        pub synthesized: Vec<SynthesizedFile>,
        /// True when the budget left documents out.
        pub truncated: bool,
        /// Domains of the slice. New files go to the only one, or to the one named by
        /// their first folder when `domain_prefixed` is set.
        pub domains: Vec<String>,
        pub domain_prefixed: bool,
    }
}
json_struct! {
    pub struct GetBlobsRequest { pub sha256s: Vec<String> }
}
json_struct! {
    /// Either the bytes or a short-lived download link.
    pub struct BlobItem {
        pub sha256: String,
        pub content_base64: Option<Bytes>,
        pub url: Option<String>,
    }
}
json_struct! {
    pub struct GetBlobsResponse { pub blobs: Vec<BlobItem> }
}
json_struct! {
    pub struct CommitRequest {
        pub domain: String,
        pub path: String,
        pub content_base64: Bytes,
        /// The version this edit started from; `None` creates a document.
        pub base_version_id: Option<String>,
        pub mime_type: Option<String>,
    }
}
json_struct! {
    pub struct CommitResponse {
        pub seq: i64,
        pub uri: Uri,
        pub version_id: String,
        pub blob_sha256: String,
        /// Stored bytes, present when healing changed what was sent.
        pub normalized_base64: Option<Bytes>,
        pub warnings: Vec<ErrorPayload>,
    }
}
json_struct! {
    pub struct DeleteRequest { pub uri: Uri, pub base_version_id: String }
}
json_struct! {
    pub struct DeleteResponse { pub seq: i64 }
}
json_struct! {
    pub struct PromoteRequest {
        pub uri: Uri,
        pub base_version_id: String,
        pub mode: PromoteMode,
        pub to_tier: Tier,
        pub to_domain: Option<String>,
        pub to_type: Option<String>,
        pub to_path: Option<String>,
        pub attest_trust: bool,
    }
}
json_struct! {
    pub struct PromoteResponse {
        pub seq: i64,
        pub uri: Uri,
        pub version_id: String,
        /// The previous address, when it changed and now redirects.
        pub aliased_from: Option<Uri>,
        /// Older servers leave it out.
        pub warnings: Option<Vec<ErrorPayload>>,
    }
}
json_struct! {
    pub struct SearchRequest {
        pub query: String,
        pub domain: Option<String>,
        pub project: Option<String>,
        pub doc_type: Option<String>,
        pub tier: Option<Tier>,
        pub limit: u32,
        /// Marks hits that are in this slice.
        pub active_slice: Option<String>,
    }
}
json_struct! {
    pub struct SearchHit {
        pub uri: Uri,
        pub path: String,
        pub title: String,
        pub snippet: String,
        pub tier: Tier,
        pub source_trust: SourceTrust,
        pub in_active_slice: bool,
        /// Why the document should not be followed any more, for example what replaced it.
        pub outdated: Option<String>,
    }
}
json_struct! {
    pub struct SearchResponse {
        pub hits: Vec<SearchHit>,
        /// No document has all the words, so these have only some of them.
        pub only_some_words: Option<bool>,
    }
}
json_struct! {
    pub struct EventsSinceRequest { pub slice_id: String, pub since_seq: i64 }
}
json_struct! {
    pub struct SequencedEvent { pub seq: i64, pub event: DomainEvent }
}

/// A failed call. `status` is the HTTP status, also used by the local engine.
#[derive(Clone, Debug, PartialEq)]
pub struct ControlPlaneError {
    pub status: u32,
    pub error: Box<ErrorPayload>,
}

impl ControlPlaneError {
    pub fn forbidden(error: ErrorPayload) -> Self {
        Self { status: 403, error: Box::new(error) }
    }
    pub fn conflict(error: ErrorPayload) -> Self {
        Self { status: 409, error: Box::new(error) }
    }
    pub fn unprocessable(error: ErrorPayload) -> Self {
        Self { status: 422, error: Box::new(error) }
    }
    pub fn internal(error: ErrorPayload) -> Self {
        Self { status: 500, error: Box::new(error) }
    }
    /// Every failure exits with 1; 2 is reserved for pending changes in `diff`.
    pub fn exit_code(&self) -> u8 {
        1
    }
}

impl JsonCodec for ControlPlaneError {
    fn to_json(&self) -> Json {
        Json::Obj(vec![("status".into(), self.status.to_json()), ("error".into(), self.error.to_json())])
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        Ok(Self { status: field(j, "status")?, error: Box::new(field(j, "error")?) })
    }
}

impl std::fmt::Display for ControlPlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for ControlPlaneError {}

pub type CpResult<T> = Result<T, ControlPlaneError>;

/// The seven operations that every client and driver is built on.
pub trait ControlPlane: Send + Sync {
    fn get_slice_manifest(&self, ctx: &CallerContext, req: SliceManifestRequest) -> impl Future<Output = CpResult<SliceManifest>> + Send;
    fn get_blobs(&self, ctx: &CallerContext, req: GetBlobsRequest) -> impl Future<Output = CpResult<GetBlobsResponse>> + Send;
    fn commit(&self, ctx: &CallerContext, req: CommitRequest) -> impl Future<Output = CpResult<CommitResponse>> + Send;
    fn delete(&self, ctx: &CallerContext, req: DeleteRequest) -> impl Future<Output = CpResult<DeleteResponse>> + Send;
    fn promote(&self, ctx: &CallerContext, req: PromoteRequest) -> impl Future<Output = CpResult<PromoteResponse>> + Send;
    /// Events after `since_seq`, oldest first. The HTTP server streams them as SSE;
    /// other callers poll from the last `seq` they saw.
    fn events_since(&self, ctx: &CallerContext, req: EventsSinceRequest) -> impl Future<Output = CpResult<Vec<SequencedEvent>>> + Send;
    fn search(&self, ctx: &CallerContext, req: SearchRequest) -> impl Future<Output = CpResult<SearchResponse>> + Send;
}
