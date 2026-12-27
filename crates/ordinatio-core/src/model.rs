//! Domain types. Field names match the frozen SQL columns in spec section 5.2.

use crate::json::{Json, JsonCodec};
use crate::sha256::{Sha256, is_sha256_hex};
use crate::time::Timestamp;
use crate::uri::Uri;
use crate::{json_struct, str_enum};
use std::collections::{BTreeMap, BTreeSet};

str_enum! { pub enum Tier { Session = "session", Working = "working", Canonical = "canonical" } }
str_enum! { pub enum Visibility { Private = "private", Scoped = "scoped", Shared = "shared" } }
str_enum! {
    /// Which AI models may process a document, from most to least restrictive.
    pub enum ModelPolicy { None = "none", LocalOnly = "local_only", ApprovedCloud = "approved_cloud" }
}
str_enum! {
    pub enum SourceTrust {
        HumanAuthored = "human_authored",
        AgentDerived = "agent_derived",
        UntrustedExternal = "untrusted_external",
        Mixed = "mixed",
    }
}
str_enum! { pub enum DocStatus { Active = "active", Deprecated = "deprecated", Superseded = "superseded" } }
str_enum! { pub enum PrincipalKind { Human = "human", Agent = "agent", Service = "service" } }
str_enum! { pub enum GranteeKind { Principal = "principal", Group = "group" } }
str_enum! { pub enum ObjectKind { Uri = "uri", Literal = "literal" } }
str_enum! { pub enum LinkTargetKind { Stem = "stem", Alias = "alias", Heading = "heading" } }
str_enum! {
    pub enum AliasReason {
        DomainMove = "domain_move",
        TypeReclassify = "type_reclassify",
        Promotion = "promotion",
        Merge = "merge",
        Manual = "manual",
    }
}
str_enum! {
    pub enum TombstoneReason {
        TtlExpired = "ttl_expired",
        SoftDeletedPurged = "soft_deleted_purged",
        HardPurged = "hard_purged",
        Superseded = "superseded",
    }
}
str_enum! {
    pub enum EventType {
        Upsert = "upsert",
        Delete = "delete",
        Promote = "promote",
        Expire = "expire",
        Alias = "alias",
        PolicyRefresh = "policy_refresh",
    }
}
str_enum! {
    /// The 21 atomic capabilities (FR-07).
    pub enum Capability {
        DocRead = "doc:read",
        DocReadRaw = "doc:read_raw",
        DocWriteSession = "doc:write_session",
        DocWriteWorking = "doc:write_working",
        DocProposeCanonical = "doc:propose_canonical",
        DocPromoteCanonical = "doc:promote_canonical",
        DocDeleteSoft = "doc:delete_soft",
        DocDeleteHard = "doc:delete_hard",
        DocRestore = "doc:restore",
        DocChangeVisibility = "doc:change_visibility",
        DocExport = "doc:export",
        GraphRead = "graph:read",
        GraphWriteDerived = "graph:write_derived",
        DreamReadCoextent = "dream:read_coextent",
        DreamWriteProposal = "dream:write_proposal",
        ConnectorRead = "connector:read",
        ConnectorExport = "connector:export",
        AdminSlices = "admin:slices",
        AdminIam = "admin:iam",
        AdminProviders = "admin:providers",
        AdminAudit = "admin:audit",
    }
}

impl SourceTrust {
    /// Trust of a document derived from several sources (FR-30). One untrusted
    /// source taints the result; differing trusted sources give `mixed`.
    pub fn combine(sources: impl IntoIterator<Item = SourceTrust>) -> SourceTrust {
        let set: BTreeSet<_> = sources.into_iter().collect();
        match set.len() {
            0 => SourceTrust::UntrustedExternal,
            1 => *set.first().unwrap_or(&SourceTrust::UntrustedExternal),
            _ if set.contains(&SourceTrust::UntrustedExternal) => SourceTrust::UntrustedExternal,
            _ => SourceTrust::Mixed,
        }
    }

    /// Higher means more trusted; only for comparing claims, never for storage.
    pub fn rank(self) -> u8 {
        match self {
            SourceTrust::UntrustedExternal => 0,
            SourceTrust::Mixed => 1,
            SourceTrust::AgentDerived => 2,
            SourceTrust::HumanAuthored => 3,
        }
    }
}

json_struct! {
    pub struct Document {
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
        pub current_version_id: String,
        pub blob_sha256: String,
        pub has_conditionals: bool,
        pub origin_pack: Option<String>,
        pub origin_sha256: Option<String>,
        pub expires_at: Option<Timestamp>,
        pub deleted_at: Option<Timestamp>,
        pub updated_at: Timestamp,
    }
}

impl Document {
    /// Whether the reaper may expire this document at `now` (T4-05).
    pub fn is_expired(&self, now: Timestamp) -> bool {
        !self.pinned && !self.legal_hold && self.deleted_at.is_none() && self.expires_at.is_some_and(|t| t <= now)
    }
}

json_struct! {
    pub struct DocumentGrant {
        pub grantee_kind: GranteeKind,
        pub grantee_id: String,
        pub can_write: bool,
    }
}
str_enum! { pub enum ShareWith { Principal = "principal", Group = "group", Everyone = "everyone", Link = "link" } }
json_struct! {
    /// One share of a document. `via` is empty for a direct share. Otherwise it names
    /// the document or folder from which a recursive share started.
    pub struct Share {
        pub with: ShareWith,
        /// `*` for everyone.
        pub id: String,
        pub can_write: bool,
        pub via: String,
        pub shared_by: String,
        pub shared_at: Timestamp,
    }
}

impl Share {
    /// Visibility and grants that follow from a document's shares.
    pub fn effect(shares: &[Share]) -> (Visibility, Vec<DocumentGrant>) {
        let mut grants: BTreeMap<(GranteeKind, &str), bool> = BTreeMap::new();
        for s in shares {
            let kind = match s.with {
                ShareWith::Principal => GranteeKind::Principal,
                ShareWith::Group => GranteeKind::Group,
                ShareWith::Everyone | ShareWith::Link => continue,
            };
            *grants.entry((kind, &s.id)).or_default() |= s.can_write;
        }
        let visibility = match shares.iter().any(|s| s.with == ShareWith::Everyone) {
            true => Visibility::Shared,
            false if shares.is_empty() => Visibility::Private,
            false => Visibility::Scoped,
        };
        let grants = grants.into_iter().map(|((k, id), w)| DocumentGrant { grantee_kind: k, grantee_id: id.to_owned(), can_write: w }).collect();
        (visibility, grants)
    }

    /// The `shared_with` list of the frontmatter, for example `user:al (edit)`.
    pub fn labels(shares: &[Share]) -> Vec<String> {
        let (visibility, grants) = Self::effect(shares);
        let everyone = (visibility == Visibility::Shared).then(|| "everyone".to_owned());
        let link = shares.iter().any(|s| s.with == ShareWith::Link).then(|| "anyone with the link".to_owned());
        let one = |g: DocumentGrant| {
            let kind = if g.grantee_kind == GranteeKind::Group { "group:" } else { "" };
            format!("{kind}{}{}", g.grantee_id, if g.can_write { " (edit)" } else { "" })
        };
        everyone.into_iter().chain(link).chain(grants.into_iter().map(one)).collect()
    }
}
json_struct! {
    pub struct DocumentVersion {
        pub version_id: String,
        pub uri: Uri,
        pub parent_version_id: Option<String>,
        pub blob_sha256: String,
        pub author_id: String,
        pub act_as_id: Option<String>,
        pub act_chain: Vec<String>,
        pub delegation_depth: u32,
        pub created_at: Timestamp,
    }
}
json_struct! {
    pub struct UriAlias {
        pub alias_uri: Uri,
        pub canonical_uri: Uri,
        pub reason: AliasReason,
        pub created_at: Timestamp,
        pub created_by: String,
    }
}
json_struct! {
    pub struct DocumentTombstone {
        pub uri: Uri,
        pub domain: String,
        pub doc_type: String,
        pub title: Option<String>,
        pub author_id: Option<String>,
        pub act_as_id: Option<String>,
        pub last_version_id: Option<String>,
        pub last_blob_sha256: Option<String>,
        pub summary_hint: Option<String>,
        pub reason: TombstoneReason,
        pub created_at: Timestamp,
        pub expired_at: Timestamp,
    }
}

impl DocumentTombstone {
    /// Applies the storage constraints: hard purges keep no identifying data (so
    /// garbage collection can erase the blob) and hints stay within 240 characters.
    pub fn sanitized(mut self) -> Self {
        if self.reason == TombstoneReason::HardPurged {
            self.title = None;
            self.author_id = None;
            self.act_as_id = None;
            self.last_version_id = None;
            self.last_blob_sha256 = None;
            self.summary_hint = None;
        }
        self.last_blob_sha256 = self.last_blob_sha256.filter(|h| is_sha256_hex(h));
        self.summary_hint = self.summary_hint.map(|h| h.chars().take(240).collect());
        self
    }
}

json_struct! {
    pub struct RdfQuad {
        pub domain: String,
        pub subject: String,
        pub predicate: String,
        pub object_value: String,
        pub object_kind: ObjectKind,
        pub datatype: String,
        pub source_uri: Uri,
    }
}

impl RdfQuad {
    /// SHA-256 over length-prefixed fields, so no two field splits can collide.
    pub fn quad_id(&self) -> String {
        let source = self.source_uri.to_string();
        let mut h = Sha256::new();
        for f in [self.domain.as_str(), &self.subject, &self.predicate, &self.object_value, self.object_kind.as_str(), &self.datatype, &source] {
            h.update(&(f.len() as u64).to_be_bytes());
            h.update(f.as_bytes());
        }
        h.finish_hex()
    }

    /// One line of `_graph/trama.jsonl` (spec section 5.5).
    pub fn to_trama_line(&self) -> String {
        let s = |v: &str| Json::Str(v.to_owned());
        let mut o = vec![
            ("g".to_owned(), Json::Str(format!("scr://{}", self.domain))),
            ("s".to_owned(), s(&self.subject)),
            ("p".to_owned(), s(&self.predicate)),
            ("o".to_owned(), s(&self.object_value)),
            ("kind".to_owned(), self.object_kind.to_json()),
        ];
        if !self.datatype.is_empty() {
            o.push(("dt".to_owned(), s(&self.datatype)));
        }
        o.push(("src".to_owned(), self.source_uri.to_json()));
        Json::Obj(o).to_string()
    }
}

json_struct! {
    pub struct LinkTarget {
        pub target_norm: String,
        pub target_kind: LinkTargetKind,
        pub uri: Uri,
    }
}
json_struct! {
    pub struct DomainEvent {
        pub event_id: String,
        pub event_type: EventType,
        /// `*` is allowed only for an instance-wide `policy_refresh`.
        pub domain: String,
        pub project: Option<String>,
        pub visibility: Visibility,
        pub owner_id: String,
        pub uri: Option<Uri>,
        pub version_id: Option<String>,
        pub path: Option<String>,
        pub emitted_at: Timestamp,
    }
}

impl DomainEvent {
    /// Mirrors the CHECK constraint on the `events` table.
    pub fn is_well_formed(&self) -> bool {
        let fields = match self.event_type {
            EventType::PolicyRefresh => true,
            EventType::Alias => self.uri.is_some(),
            _ => self.uri.is_some() && self.version_id.is_some() && self.path.is_some(),
        };
        fields && (self.domain != "*" || self.event_type == EventType::PolicyRefresh)
    }
}

/// A set that may be unrestricted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Only(BTreeSet<String>),
}

impl Scope {
    pub fn only<S: Into<String>>(items: impl IntoIterator<Item = S>) -> Self {
        Scope::Only(items.into_iter().map(Into::into).collect())
    }
    pub fn contains(&self, item: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Only(s) => s.contains(item),
        }
    }
    pub fn intersect(&self, other: &Scope) -> Scope {
        match (self, other) {
            (Scope::All, x) | (x, Scope::All) => x.clone(),
            (Scope::Only(a), Scope::Only(b)) => Scope::Only(a & b),
        }
    }
}

/// Who is calling and the most they may do. For delegated runs, build this with
/// `ordinatio_policy::delegate`, which intersects every principal in the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerContext {
    pub principal_id: String,
    pub kind: PrincipalKind,
    /// Delegating principals, nearest first; the last one is the root.
    pub act_chain: Vec<String>,
    pub roles: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    pub domains: Scope,
    pub projects: Scope,
    /// The model the caller feeds documents to. A document is readable only when
    /// its own policy is at least this permissive; `None` means no AI is involved.
    pub model_policy_floor: ModelPolicy,
    pub is_dreaming: bool,
    pub expires_at: Option<Timestamp>,
}
