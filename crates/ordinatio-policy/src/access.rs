//! The access rule from section 5.4: capability AND visibility AND model policy AND
//! (not dreaming OR dreamable). Postgres row security must give the same answers.

use crate::capability::agent_may_hold;
use ordinatio_core::json::Json;
use ordinatio_core::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    /// Save to the document's own tier.
    Write,
    /// Save a candidate where the slice accepts proposals.
    Propose,
    /// Save a synthesis proposal from a dreaming run.
    DreamPropose,
    Promote,
    SoftDelete,
    HardDelete,
    Restore,
    ChangeVisibility,
    Export,
}

/// For logs and audit. Callers always see [`Denial::payload`], which is the same
/// whenever the document itself must stay hidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    Expired,
    MissingCapability(Capability),
    OutOfScope,
    NotVisible,
    ReadOnlyGrant,
    ModelPolicy,
    NoDream,
    RawTextRequired,
    AttestationRequired,
    OwnerMismatch,
    HumanRequired,
    /// The caller's `read_only` or `writable` patterns leave this path out.
    ReadOnlyPath,
}

impl Denial {
    pub fn payload(&self) -> ErrorPayload {
        let deny = |why: &str, fix: &str| ErrorPayload::new("Forbidden", "You cannot do this with the current session.", why, fix);
        match self {
            Denial::OutOfScope | Denial::NotVisible | Denial::ModelPolicy | Denial::NoDream => ErrorPayload::conflict_or_denied(),
            Denial::Expired => deny("The session has expired.", "ord login"),
            Denial::MissingCapability(c) => deny(&format!("It needs the `{c}` capability."), "Ask a domain maintainer to do this or to grant the capability"),
            Denial::ReadOnlyGrant => deny("The document was shared with you for reading only.", "Ask the owner for write access"),
            Denial::RawTextRequired => deny(
                "The document has conditional sections that you were not shown, so saving would delete them.",
                "Ask someone with `doc:read_raw` to make the change",
            ),
            Denial::AttestationRequired => deny(
                "The text did not come from a person, and its target needs human review.",
                "Review the text, then run the promotion again with --attest-trust and the --version that you read",
            ),
            Denial::HumanRequired => deny(
                "Only a person can share or pin a document, or raise its `source_trust`.",
                "Undo the change to `visibility`, `pinned` or `source_trust`, or ask a person to make it",
            ),
            Denial::ReadOnlyPath => deny(
                "The configuration makes this path read-only for you.",
                "Write your version as a proposal and name the document in `derived_from`, so that a person can accept it",
            ),
            Denial::OwnerMismatch => deny("You can create documents only for yourself.", "Remove `owner` from the frontmatter"),
        }
    }
}

fn has(ctx: &CallerContext, c: Capability) -> Result<(), Denial> {
    let ok = ctx.capabilities.contains(&c) && (ctx.kind != PrincipalKind::Agent || agent_may_hold(c));
    ok.then_some(()).ok_or(Denial::MissingCapability(c))
}

fn required(ctx: &CallerContext, action: Action, tier: Tier) -> Capability {
    match action {
        Action::Read if ctx.is_dreaming => Capability::DreamReadCoextent,
        Action::Read => Capability::DocRead,
        Action::Write => match tier {
            Tier::Session => Capability::DocWriteSession,
            Tier::Working => Capability::DocWriteWorking,
            Tier::Canonical => Capability::DocPromoteCanonical,
        },
        Action::Propose => Capability::DocProposeCanonical,
        Action::DreamPropose => Capability::DreamWriteProposal,
        Action::Promote => Capability::DocPromoteCanonical,
        Action::SoftDelete => Capability::DocDeleteSoft,
        Action::HardDelete => Capability::DocDeleteHard,
        Action::Restore => Capability::DocRestore,
        Action::ChangeVisibility => Capability::DocChangeVisibility,
        Action::Export => Capability::DocExport,
    }
}

/// The owner, or an agent working directly or indirectly for the owner when the
/// document allows that.
fn is_owner(ctx: &CallerContext, d: &Document) -> bool {
    if ctx.act_chain.is_empty() || ctx.principal_id == d.owner_id {
        return ctx.principal_id == d.owner_id;
    }
    d.owner_agents_allowed && ctx.act_chain.last() == Some(&d.owner_id)
}

fn grant<'a>(ctx: &CallerContext, grants: &'a [DocumentGrant]) -> impl Iterator<Item = &'a DocumentGrant> {
    grants.iter().filter(|g| match g.grantee_kind {
        GranteeKind::Principal => g.grantee_id == ctx.principal_id,
        GranteeKind::Group => ctx.groups.contains(&g.grantee_id),
    })
}

/// Imported documents keep the limits of the system that they came from (FR-35). The
/// person behind the caller counts, since only people have accounts there. Text that
/// cannot be understood admits only the owner.
fn upstream_allows(ctx: &CallerContext, doc: &Document) -> bool {
    let Some(acl) = &doc.upstream_acl_json else { return true };
    let person = ctx.act_chain.last().unwrap_or(&ctx.principal_id);
    if is_owner(ctx, doc) || *person == doc.owner_id {
        return true;
    }
    let Ok(j) = Json::parse(acl) else { return false };
    let lists = |key: &str, hit: &dyn Fn(&str) -> bool| matches!(j.get(key), Some(Json::Arr(v)) if v.iter().filter_map(Json::as_str).any(hit));
    lists("principals", &|p| p == person) || lists("groups", &|g| ctx.groups.contains(g))
}

/// Decides one action on one document. `grants` are the document's own grants.
/// For a save, check both the stored document and the one that would replace it.
pub fn authorize(ctx: &CallerContext, doc: &Document, grants: &[DocumentGrant], action: Action, now: Timestamp) -> Result<(), Denial> {
    if ctx.expires_at.is_some_and(|t| t <= now) {
        return Err(Denial::Expired);
    }
    // Hidden documents are ruled out first, so no later answer reveals them.
    let in_scope = ctx.domains.contains(&doc.domain)
        && match (&ctx.projects, &doc.project) {
            (Scope::All, _) => true,
            (s, Some(p)) => s.contains(p),
            // Domain-wide documents can be read from any project, but not changed.
            (_, None) => action == Action::Read,
        };
    if !in_scope {
        return Err(Denial::OutOfScope);
    }
    let owner = is_owner(ctx, doc);
    let visible = match doc.visibility {
        Visibility::Shared => true,
        Visibility::Private => owner,
        Visibility::Scoped => owner || grant(ctx, grants).next().is_some(),
    };
    if !visible || !upstream_allows(ctx, doc) {
        return Err(Denial::NotVisible);
    }
    if ctx.is_dreaming && doc.visibility == Visibility::Private {
        return Err(Denial::NotVisible);
    }
    if ctx.is_dreaming && doc.no_dream {
        return Err(Denial::NoDream);
    }
    // An agent is always a model, so it needs at least `local_only`.
    let floor = match ctx.kind {
        PrincipalKind::Agent => ctx.model_policy_floor.max(ModelPolicy::LocalOnly),
        _ => ctx.model_policy_floor,
    };
    if doc.model_policy < floor {
        return Err(Denial::ModelPolicy);
    }
    has(ctx, required(ctx, action, doc.tier))?;
    let reads = matches!(action, Action::Read | Action::Export);
    if !reads && doc.visibility == Visibility::Scoped && !owner && !grant(ctx, grants).any(|g| g.can_write) {
        return Err(Denial::ReadOnlyGrant);
    }
    // Someone who saw only the rendered text would erase the rest (INV-09).
    let saves = matches!(action, Action::Write | Action::Propose | Action::DreamPropose);
    if saves && doc.has_conditionals && !may_see_raw(ctx) {
        return Err(Denial::RawTextRequired);
    }
    Ok(())
}

/// Whether the caller gets conditional documents unrendered.
pub fn may_see_raw(ctx: &CallerContext) -> bool {
    has(ctx, Capability::DocReadRaw).is_ok()
}

/// Fields whose change alters who can see or use a document.
#[derive(Clone, Copy, Debug)]
pub struct MetadataChange<'a> {
    pub owner_id: &'a str,
    pub visibility: Visibility,
    pub model_policy: ModelPolicy,
    pub no_dream: bool,
    pub owner_agents_allowed: bool,
    pub pinned: bool,
    pub source_trust: SourceTrust,
}

/// Checks the protected frontmatter fields of a save. `before` is `None` for a new
/// document. Without this, `doc:write_working` alone could publish a private note.
pub fn check_metadata_change(ctx: &CallerContext, before: Option<&MetadataChange<'_>>, after: &MetadataChange<'_>) -> Result<(), Denial> {
    let Some(b) = before else {
        let own = after.owner_id == ctx.principal_id || ctx.act_chain.last().is_some_and(|r| r == after.owner_id);
        return own.then_some(()).ok_or(Denial::OwnerMismatch);
    };
    if b.owner_id != after.owner_id {
        has(ctx, Capability::DocChangeVisibility)?;
    }
    // People may share and unshare what is theirs. Agents never do, not even for them.
    let human_owner = ctx.kind == PrincipalKind::Human && ctx.principal_id == b.owner_id;
    if b.visibility != after.visibility {
        may_share(ctx, b.owner_id)?;
    }
    let protected = b.model_policy != after.model_policy || b.no_dream != after.no_dream || b.owner_agents_allowed != after.owner_agents_allowed;
    if protected && !human_owner {
        has(ctx, Capability::DocChangeVisibility)?;
    }
    // Agents may neither pin their own output nor raise its standing.
    let raised = after.source_trust.rank() > b.source_trust.rank();
    if ctx.kind != PrincipalKind::Human && (b.pinned != after.pinned || raised) {
        return Err(Denial::HumanRequired);
    }
    Ok(())
}

/// Whether the caller may decide who sees a document: the person who owns it, or a
/// holder of `doc:change_visibility`. Agents never may, not even for the owner.
pub fn may_share(ctx: &CallerContext, owner_id: &str) -> Result<(), Denial> {
    match ctx.kind {
        PrincipalKind::Agent => Err(Denial::HumanRequired),
        PrincipalKind::Human if ctx.principal_id == owner_id => Ok(()),
        _ => has(ctx, Capability::DocChangeVisibility),
    }
}

/// Whether the caller may give the text of `doc` to everyone in a domain, as a shared copy
/// does. An agent may do that with its own notes, but not with someone's private ones.
pub fn may_publish(ctx: &CallerContext, doc: &Document) -> Result<(), Denial> {
    if doc.visibility == Visibility::Shared || doc.owner_id == ctx.principal_id { Ok(()) } else { may_share(ctx, &doc.owner_id) }
}

/// Extra rule for promotion: text that no person wrote needs a person to vouch for
/// it before it becomes a rule or skill (FR-30). Configuration says which targets
/// those are. The caller must log a used attestation.
pub fn check_promotion(ctx: &CallerContext, trust: SourceTrust, target_needs_attestation: bool, attested: bool) -> Result<(), Denial> {
    let vouched = attested && ctx.kind == PrincipalKind::Human && ctx.act_chain.is_empty();
    if target_needs_attestation && trust != SourceTrust::HumanAuthored && !vouched {
        return Err(Denial::AttestationRequired);
    }
    Ok(())
}
