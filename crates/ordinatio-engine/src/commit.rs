//! Saving and deleting single documents.

use crate::*;
use ordinatio_parser::{ParseWarning, conditional, peek, peek_uri, set_fields};
use ordinatio_policy::{
    Action, Finding as SecretFinding, Hidden, HiddenKind, MetadataChange, authorize, check_metadata_change, check_promotion, find_encoding, find_hidden,
    find_hidden_early, find_hidden_in_name, find_hidden_in_other, is_known_binary, lint, scan_secret_bytes,
};

#[derive(Default)]
pub struct SaveOptions {
    pub mime_type: Option<String>,
    /// Concurrent versions settled by this save.
    pub merges: Vec<String>,
    /// Keep the text as a concurrent version instead of refusing a stale base.
    pub fork: bool,
    /// Like `fork`, but the text came from a sync-service copy and never wins.
    pub recovered: bool,
    /// Set by promotion, which has made its own checks on address and tier.
    pub(crate) promotion: Option<Promotion>,
    /// The pack that a seeded document comes from.
    pub origin: Option<String>,
    /// The file in `files/` that the bytes were read from.
    pub source_file: Option<PathBuf>,
    /// The document being edited, for text that has lost its address.
    pub target: Option<Uri>,
    /// Hash of that file, when the bytes were changed after reading it.
    pub disk_sha: Option<String>,
    /// The identifier for a new document, when the caller had to know it before.
    pub minted: Option<Ulid>,
    /// Check everything and say what would be stored, but store nothing.
    pub(crate) rehearse: bool,
}

pub(crate) struct Promotion {
    pub from: Uri,
    pub attested_by: Option<String>,
    pub upstream_acl_json: Option<String>,
    pub reason: AliasReason,
}

#[derive(Debug)]
pub struct Saved {
    pub response: CommitResponse,
    /// False when the stored version already had this content.
    pub changed: bool,
}

pub(crate) fn change(d: &Document) -> MetadataChange<'_> {
    MetadataChange {
        owner_id: &d.owner_id,
        visibility: d.visibility,
        model_policy: d.model_policy,
        no_dream: d.no_dream,
        owner_agents_allowed: d.owner_agents_allowed,
        pinned: d.pinned,
        source_trust: d.source_trust,
    }
}

fn warning(w: &ParseWarning) -> ErrorPayload {
    let p = |code: &str, what: String, fix: &str| ErrorPayload::new(code, what, "The document was saved.", fix);
    match w {
        ParseWarning::PathTypeMismatch { expected, found } => {
            p("PathTypeMismatch", format!("Documents in this folder usually have the type `{expected}`, not `{found}`."), "Move the file or change `type`")
        }
        ParseWarning::DomainMismatch { expected, found } => {
            p("DomainMismatch", format!("The file is in the domain `{expected}` but says `{found}`."), "Change `domain`")
        }
        ParseWarning::IdentityMismatch { .. } => p("IdentityMismatch", "The file has another document's address.".into(), "Restore `uri`"),
        ParseWarning::ConditionalLinkIgnored { count } => p(
            "ConditionalLinkIgnored",
            format!("{count} links in conditional sections are not in the graph."),
            "Move them outside the condition if everyone may see them",
        ),
        ParseWarning::UnknownPrefix { predicate } => {
            p("UnknownPrefix", format!("The relation `{predicate}` has no known prefix, so it is not in the graph."), "Add the prefix to `rdf.prefixes`")
        }
        ParseWarning::InvalidLinkTarget { field, value } => {
            p("InvalidLinkTarget", format!("`{value}` in `{field}` is not a scr:// address."), "Correct the address")
        }
    }
}

/// What `ord lint` reports.
#[derive(Debug, Default)]
pub struct Checked {
    pub errors: Vec<ErrorPayload>,
    pub warnings: Vec<ErrorPayload>,
}

impl Checked {
    fn hidden(&mut self, r: CpResult<Option<ErrorPayload>>) {
        match r {
            Ok(w) => self.warnings.extend(w),
            Err(e) => self.errors.push(*e.error),
        }
    }
}

impl<B: Backend> Engine<B> {
    /// A text as it is stored at its place, with what the place decides about it.
    pub(crate) fn placed(
        &self,
        ctx: &CallerContext,
        vp: &ValidPath,
        domain: &str,
        bytes: &[u8],
        existing: Option<&Uri>,
        minted: Ulid,
    ) -> CpResult<(HealResult, Vec<ErrorPayload>)> {
        let project = self.project_of(&vp.path);
        let at = HealAt {
            path: &vp.path,
            display_path: vp.display_path.as_deref(),
            domain,
            project: project.as_deref(),
            caller_id: &ctx.principal_id,
            caller_kind: ctx.kind,
            existing,
            minted,
        };
        let mut h = self.heal(bytes, &at).map_err(|e| ControlPlaneError::unprocessable(e.payload(&vp.path)))?;
        if let Some(e) = h.document.conditional_errors.first() {
            return Err(ControlPlaneError::unprocessable(e.payload(&vp.path, h.document.body_line)));
        }
        let mut warnings: Vec<_> = h.warnings.iter().map(warning).collect();
        if let Some((trust, why)) = self.source_ceiling(ctx, &h.document.frontmatter)? {
            h.document.frontmatter.source_trust = trust;
            h.normalized_bytes = set_fields(&h.normalized_bytes, &[("source_trust", Some(trust.to_string()))])
                .map_err(|e| ControlPlaneError::unprocessable(e.payload(&vp.path)))?;
            warnings.push(why);
        }
        Ok((h, warnings))
    }

    /// Runs the checks of a save on one file without storing it. `tier` checks the file
    /// as if it had that tier, for example before a promotion.
    pub fn check(&self, ctx: &CallerContext, domain: &str, raw_path: &str, bytes: &[u8], tier: Option<Tier>) -> Checked {
        let mut out = Checked::default();
        let vp = match PathValidator::validate(domain, raw_path) {
            Ok(v) => v,
            Err(e) => {
                out.errors.push(e.payload(raw_path));
                return out;
            }
        };
        let found = self.secrets_in(&vp.path, bytes);
        if !found.is_empty() {
            out.errors.push(SecretFinding::payload(&vp.path, &found));
        }
        if !self.changeable(ctx, &vp.path) {
            out.errors.push(Denial::ReadOnlyPath.payload());
        }
        if let Some(asset) = self.described(&vp.path) {
            match self.check_description(domain, &vp.path, &asset, bytes) {
                Ok(trust) => out.hidden(self.hidden_text(&vp, trust, bytes)),
                Err(e) => out.errors.push(*e.error),
            }
            return out;
        }
        if !self.is_markdown(&vp.path) {
            out.errors.extend(self.check_asset(&vp.path, bytes).err().map(|e| *e.error));
            out.hidden(self.hidden_text(&vp, SourceTrust::HumanAuthored, bytes));
            return out;
        }
        let existing = self.store.holder(ctx, domain, &vp.path).ok().flatten().map(|d| d.uri);
        let project = self.project_of(&vp.path);
        let at = HealAt {
            path: &vp.path,
            display_path: vp.display_path.as_deref(),
            domain,
            project: project.as_deref(),
            caller_id: &ctx.principal_id,
            caller_kind: ctx.kind,
            existing: existing.as_ref(),
            minted: new_id(self.now()),
        };
        match self.heal(bytes, &at) {
            Err(e) => out.errors.push(e.payload(&vp.path)),
            Ok(h) => {
                let d = &h.document;
                // Lines before the body as they are in the file, not as healed.
                let lines = std::str::from_utf8(bytes).map_or(0, |t| t[..body_start(t)].matches('\n').count());
                out.errors.extend(d.conditional_errors.iter().map(|e| e.payload(&vp.path, lines)));
                out.warnings.extend(h.warnings.iter().map(warning));
                out.warnings.extend(self.source_ceiling(ctx, &d.frontmatter).ok().flatten().map(|x| x.1));
                out.hidden(self.hidden_text(&vp, d.frontmatter.source_trust, bytes));
                if let Some(t) = self.cfg.templates.get(&d.frontmatter.doc_type) {
                    let r = lint(d, tier.unwrap_or(d.frontmatter.tier), &ctx.roles, &t.spec_at(self.now()));
                    if r.blocks() {
                        out.errors.push(r.payload(&vp.path));
                    } else if !r.findings.is_empty() {
                        out.warnings.push(r.payload(&vp.path));
                    }
                }
            }
        }
        out
    }

    /// Checks and stores one file. The caller holds the lock.
    pub fn save(&self, ctx: &CallerContext, domain: &str, raw_path: &str, bytes: &[u8], base: Option<&str>, opts: SaveOptions) -> CpResult<Saved> {
        let now = self.now();
        let Some(dom) = self.cfg.domains.get(domain).filter(|_| ctx.domains.contains(domain)) else {
            return Err(hidden());
        };
        let vp = PathValidator::validate(domain, raw_path).map_err(|e| ControlPlaneError::unprocessable(e.payload(raw_path)))?;
        let markdown = self.is_markdown(&vp.path);
        let describes = self.described(&vp.path);
        if !markdown && describes.is_none() {
            self.check_asset(&vp.path, bytes)?;
        }
        let found = self.secrets_in(&vp.path, bytes);
        if !found.is_empty() {
            return Err(ControlPlaneError::unprocessable(SecretFinding::payload(&vp.path, &found)));
        }

        let holder = self.store.holder(ctx, domain, &vp.path).map_err(store_error)?;
        let named = if markdown { peek_uri(bytes) } else { None };
        let existing = match (&opts.promotion, base) {
            (_, None) => None,
            (Some(p), _) => self.store.any(ctx, &p.from.to_string()).map_err(store_error)?,
            (None, _) => match named.as_ref().or(opts.target.as_ref()) {
                Some(u) => self.current(ctx, &u.to_string()).map_err(store_error)?,
                None => None,
            }
            .or_else(|| holder.clone()),
        };
        // The document may have been promoted while this text was being edited. The
        // edit must not undo that, so it takes over the new address and tier.
        let readdressed = match (&existing, &named) {
            (Some(e), Some(u)) if opts.promotion.is_none() && *u != e.uri && u.ulid() == e.uri.ulid() => set_fields(
                bytes,
                &[
                    ("uri", Some(e.uri.to_string())),
                    ("type", Some(e.doc_type.clone())),
                    ("domain", Some(e.domain.clone())),
                    ("tier", Some(e.tier.to_string())),
                    ("ttl", None),
                ],
            )
            .ok(),
            _ => None,
        };
        let original = bytes;
        let bytes = readdressed.as_deref().unwrap_or(bytes);
        // The version that the edit started from, for telling what the person changed.
        let started_from = base;
        let mut concurrent = opts.fork || opts.recovered;
        let mut base = base;
        if opts.fork
            && let (Some(e), Some(b)) = (&existing, base)
            && e.deleted_at.is_none()
            && self.store.access_only_between(e.uri.ulid(), b, &e.current_version_id).map_err(store_error)?
        {
            // Only the sharing changed meanwhile, which leaves the text free to be edited.
            base = Some(e.current_version_id.as_str());
            concurrent = false;
        }
        if base.is_some() {
            let Some(e) = &existing else {
                return Err(stale(None));
            };
            // What the caller cannot see answers like a path that is in use.
            let g = self.store.grants(ctx, &e.uri).map_err(store_error)?;
            let mut seen = e.clone();
            seen.deleted_at = None;
            authorize(ctx, &seen, &g, Action::Read, now).map_err(|d| match d {
                Denial::MissingCapability(_) | Denial::Expired => denied(&d),
                _ => hidden(),
            })?;
            if !concurrent && base != Some(e.current_version_id.as_str()) {
                return Err(stale(Some(&e.current_version_id)));
            }
        }
        if let Some(h) = &holder
            && existing.as_ref().map(|e| &e.uri) != Some(&h.uri)
        {
            let visible = self.store.get_by_uri(ctx, &h.uri, now).map_err(store_error)?.document().is_some();
            return Err(if visible { stale(Some(&h.current_version_id)) } else { hidden() });
        }
        if base.is_none()
            && let Some(u) = &named
            && self.store.any(ctx, &u.to_string()).map_err(store_error)?.is_some()
        {
            return Err(hidden());
        }

        let ts = self.next_ts().map_err(store_error)?;
        let minted = opts.minted.unwrap_or_else(|| new_id(ts));
        let mut warnings = Vec::new();
        // The file that a description is about, with its new settings.
        let mut subject = None;
        let (rec, normalized, parsed) = if markdown {
            let known = existing.as_ref().filter(|_| opts.promotion.is_none()).map(|e| &e.uri);
            let (h, w) = self.placed(ctx, &vp, domain, bytes, known, minted)?;
            warnings.extend(w);
            (self.record_of(ctx, &h.document.frontmatter, h.document.has_conditionals, ts), h.normalized_bytes, Some(h.document))
        } else if let Some(asset) = &describes {
            let started = match (&existing, started_from) {
                (Some(e), Some(v)) => self.version_text(ctx, e, v)?,
                _ => None,
            };
            let d = self.describe(ctx, domain, &vp.path, asset, bytes, existing.as_ref(), started.as_deref(), minted, ts)?;
            subject = d.asset;
            warnings.extend(d.lowered);
            (d.rec, d.text, None)
        } else {
            (self.asset_record(ctx, domain, &vp.path, existing.as_ref(), minted, ts)?, bytes.to_vec(), None)
        };
        let (mut rec, mut normalized) = (rec, normalized);
        if let Some(e) = existing.as_ref().filter(|_| describes.is_none()) {
            rec.grants = self.store.grants(ctx, &e.uri).map_err(store_error)?;
            rec.shares = self.store.share_state(ctx, &e.uri).map_err(store_error)?;
            rec.access_at = self.store.decided_at(e.uri.ulid()).map_err(store_error)?;
            let started = match started_from {
                Some(v) if markdown => self.version_text(ctx, e, v)?,
                _ => None,
            };
            self.keep_access(ctx, &mut rec, e, bytes, started.as_deref(), ts);
            let listed = |b: Option<&[u8]>| b.and_then(|b| peek(b, "shared_with")).map(|v| v.scalars()).unwrap_or_default();
            if markdown && listed(Some(bytes)) != listed(started.as_deref()) && listed(Some(bytes)) != Share::labels(&rec.shares) {
                warnings.push(ErrorPayload::new(
                    "SharedWithIsGenerated",
                    "The change to `shared_with` was undone.",
                    "That line only shows how the document is shared.",
                    format!("ord share {} --with <name>, or: ord unshare {}", e.uri, e.uri),
                ));
            }
        }
        if existing.is_none() && opts.promotion.is_none() && named.is_some() {
            // The file knows an address that this machine does not. It may be an old copy
            // that arrived before the journal, so it must not count as a new decision.
            rec.access_at = Some(ts.min(Timestamp(rec.uri.ulid().unix_ms() as i64)));
        }
        if markdown && let Some(t) = share::access_text(&normalized, rec.visibility, &rec.shares)? {
            normalized = t;
        }
        if !owns_tag(&vp.path, rec.uri.ulid()) {
            return Err(unprocessable(
                "ReservedName",
                format!("`{}` was not saved because of its name.", vp.path),
                "A name that ends in `~~` and eight characters marks a file that shares its name with another one.",
                format!("Rename the file to `{}`", split_tag(&vp.path).map_or_else(String::new, |x| x.0)),
            ));
        }
        rec.path.clone_from(&vp.path);
        rec.display_path.clone_from(&vp.display_path);
        rec.size_bytes = Some(normalized.len() as i64);
        rec.mime_type = opts.mime_type.clone().or_else(|| (!markdown).then(|| mime_of(&vp.path).to_owned()));
        rec.sha256 = sha256::sha256_hex(&normalized);
        // A recovered copy of a document's only version starts a line of its own.
        let own_line = opts.recovered && existing.as_ref().is_some_and(|e| base == Some(&e.current_version_id));
        rec.parent_version_id = base.filter(|_| !own_line).map(str::to_owned);
        rec.merges.clone_from(&opts.merges);
        rec.fork = opts.recovered;
        if let Some(e) = &existing {
            // Fields that no file carries survive every save.
            rec.legal_hold = e.legal_hold;
            rec.upstream_acl_json.clone_from(&e.upstream_acl_json);
            rec.origin_pack.clone_from(&e.origin_pack);
            rec.origin_sha256.clone_from(&e.origin_sha256);
        } else if let Some(p) = &opts.promotion {
            rec.upstream_acl_json.clone_from(&p.upstream_acl_json);
        }
        if let Some(pack) = &opts.origin {
            rec.origin_pack = Some(pack.clone());
            // What was stored, after healing. A later edit makes the two differ.
            rec.origin_sha256 = Some(rec.sha256.clone());
        }

        if rec.domain != domain || rec.uri.domain() != domain || rec.uri.doc_type() != rec.doc_type {
            return Err(unprocessable(
                "AddressMismatch",
                format!("`{}` was not saved because its frontmatter describes another place.", vp.path),
                format!("The address is `{}`, the type `{}` and the folder's domain `{domain}`. They must agree.", rec.uri, rec.doc_type),
                format!("Undo the change, or use: ord promote {} --to {} --type <type> --domain <domain>", rec.uri, rec.tier),
            ));
        }
        if !dom.allowed_types.is_empty() && !dom.allowed_types.contains(&rec.doc_type) {
            return Err(unprocessable(
                "TypeNotAllowed",
                format!("`{}` was not saved because of its type.", vp.path),
                format!("The domain `{domain}` does not allow the type `{}`.", rec.doc_type),
                format!("Use one of: {}", dom.allowed_types.join(", ")),
            ));
        }
        let promoting = opts.promotion.is_some();
        if let Some(e) = &existing
            && !promoting
            && rec.tier > e.tier
        {
            return Err(unprocessable(
                "UsePromote",
                format!("`{}` was not saved because its tier was raised by hand.", vp.path),
                "Raising a tier needs the promotion checks.",
                format!("Set `tier: {}` again, then run: ord promote {} --to {}", e.tier, e.uri, rec.tier),
            ));
        }

        let doc = rec.document();
        let action = match (self.cfg.is_proposal_path(&vp.path), ctx.is_dreaming) {
            (true, true) => Action::DreamPropose,
            (true, false) => Action::Propose,
            _ => Action::Write,
        };
        if let Some(e) = &existing {
            let mut before = e.clone();
            let restoring = before.deleted_at.take().is_some();
            // A promotion was checked against the old document already.
            if !promoting {
                let was = if self.cfg.is_proposal_path(&e.path) { action } else { Action::Write };
                authorize(ctx, &before, &rec.grants, if restoring { Action::Restore } else { was }, now).map_err(|d| denied(&d))?;
            }
            if describes.is_none() {
                check_metadata_change(ctx, Some(&change(&before)), &change(&doc)).map_err(|d| denied(&d))?;
            }
        } else if describes.is_none() {
            check_metadata_change(ctx, None, &change(&doc)).map_err(|d| denied(&d))?;
        }
        authorize(ctx, &doc, &rec.grants, action, now).map_err(|d| denied(&d))?;
        if !self.changeable(ctx, &vp.path) || existing.as_ref().is_some_and(|e| !self.changeable(ctx, &e.path)) {
            return Err(denied(&Denial::ReadOnlyPath));
        }
        let vouched = self.guard_attested(ctx, existing.as_ref(), &doc, &opts)?;
        if matches!(action, Action::Propose | Action::DreamPropose) {
            self.refuse_rejected(ctx, &normalized)?;
            if existing.as_ref().is_none_or(|e| e.deleted_at.is_some() || !self.cfg.is_proposal_path(&e.path)) {
                self.room_for_proposal(ctx)?;
            }
        }

        warnings.extend(self.hidden_text(&vp, rec.source_trust, &normalized)?);

        if let (Some(p), Some(t)) = (&parsed, self.cfg.templates.get(&rec.doc_type)) {
            let r = lint(p, rec.tier, &ctx.roles, &t.spec_at(now));
            if r.blocks() {
                return Err(ControlPlaneError::unprocessable(r.payload(&vp.path)));
            }
            if !r.findings.is_empty() {
                warnings.push(r.payload(&vp.path));
            }
        }
        if vp.long_path_warning {
            warnings.push(ErrorPayload::new(
                "LongPath",
                format!("`{}` has a very long path.", vp.path),
                "Some systems cannot open such files.",
                "Use shorter names",
            ));
        }

        if let Some(e) = &existing
            && e.deleted_at.is_none()
            && rec.merges.is_empty()
            && (&e.blob_sha256, &e.path, &e.display_path, &e.uri) == (&rec.sha256, &rec.path, &rec.display_path, &rec.uri)
        {
            let seq = 0;
            return Ok(Saved {
                changed: false,
                response: CommitResponse {
                    seq,
                    uri: e.uri.clone(),
                    version_id: e.current_version_id.clone(),
                    blob_sha256: e.blob_sha256.clone(),
                    normalized_base64: (normalized != original).then_some(base64::Bytes(normalized)),
                    warnings,
                },
            });
        }

        if opts.rehearse {
            return Ok(Saved {
                changed: true,
                response: CommitResponse {
                    seq: 0,
                    uri: rec.uri,
                    version_id: rec.version_id,
                    blob_sha256: rec.sha256,
                    normalized_base64: Some(base64::Bytes(normalized)),
                    warnings,
                },
            });
        }
        let alias = opts.promotion.as_ref().filter(|p| base.is_some() && p.from != rec.uri).map(|p| AliasRecord {
            event_id: new_id(ts).to_string(),
            ts,
            machine: self.host.machine().to_owned(),
            alias_uri: p.from.clone(),
            canonical_uri: rec.uri.clone(),
            reason: p.reason,
            created_by: ctx.principal_id.clone(),
        });
        if let Some(p) = &opts.promotion {
            rec.event = EventType::Promote;
            rec.attested_by.clone_from(&p.attested_by);
        }
        let on_disk = opts.disk_sha.unwrap_or_else(|| sha256::sha256_hex(original));
        let disk = opts.source_file.map(|f| (f, on_disk));
        let change = Change::Save { rec: &rec, alias, bytes: &normalized, before: existing.as_ref(), concurrent, disk };
        let seq = match &subject {
            Some((d, r)) => {
                let b = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
                let file = Change::Save { rec: r, alias: None, bytes: &b, before: Some(d), concurrent: false, disk: None };
                B::persist_both(self, ctx, file, change)
            }
            None => B::persist(self, ctx, change),
        }
        .map_err(store_error)?;
        if let Some(was) = vouched {
            let details = json::Json::Obj(vec![("version".into(), json::Json::Str(rec.version_id.clone())), ("was".into(), json::Json::Str(was.to_string()))]);
            let (uri, details) = (rec.uri.to_string(), details.to_string());
            let act_as = ctx.act_chain.last().map(String::as_str);
            let (action, target, domain) = ("trust_attestation", Some(uri.as_str()), Some(domain));
            self.store
                .record_audit(ctx, &AuditEntry { actor: &ctx.principal_id, act_as, action, target, domain, details: &details, at: ts })
                .map_err(store_error)?;
        }
        Ok(Saved {
            changed: true,
            response: CommitResponse {
                seq,
                uri: rec.uri.clone(),
                version_id: rec.version_id.clone(),
                blob_sha256: rec.sha256.clone(),
                normalized_base64: (normalized != original).then_some(base64::Bytes(normalized)),
                warnings,
            },
        })
    }

    /// Folders whose text others follow, such as rules and skills, take only what a person
    /// answers for, whatever tier the text claims (FR-30). Returns the former trust when
    /// this save vouches for a text, which belongs in the log.
    fn guard_attested(&self, ctx: &CallerContext, old: Option<&Document>, new: &Document, opts: &SaveOptions) -> CpResult<Option<SourceTrust>> {
        if !self.cfg.needs_attestation(&new.path) {
            return Ok(None);
        }
        if !ctx.capabilities.contains(&Capability::DocPromoteCanonical) {
            return Err(denied(&Denial::MissingCapability(Capability::DocPromoteCanonical)));
        }
        // Promotion has asked already, and a pack is trusted as a whole or not at all.
        if opts.promotion.is_some() || opts.origin.is_some() {
            return Ok(None);
        }
        let was = old.map(|d| d.source_trust);
        let stays = old.is_some_and(|d| self.cfg.needs_attestation(&d.path) && d.source_trust == new.source_trust);
        if !stays && check_promotion(ctx, new.source_trust, true, false).is_err() {
            return Err(unprocessable(
                "AttestationRequired",
                format!("`{}` was not saved, because no person answers for its text.", new.path),
                format!("Others follow what is in this folder, and the text is marked `{}`.", new.source_trust),
                match old {
                    Some(d) => format!(
                        "Move the file back to `{}` and read it. Then run: ord promote {} --to canonical --path {} --attest-trust --version {}",
                        d.path, d.uri, new.path, d.current_version_id
                    ),
                    None if self.is_markdown(&new.path) || self.described(&new.path).is_some() => {
                        "Read the text. If you answer for it, write `source_trust: human_authored` into it".into()
                    }
                    None => format!("If you answer for it, store `{}.meta.yaml` with the line `source_trust: human_authored` first", new.path),
                },
            ));
        }
        Ok(was.filter(|w| *w != SourceTrust::HumanAuthored && new.source_trust == SourceTrust::HumanAuthored))
    }

    /// Whether the caller's `read_only` and `writable` patterns let this path change. A
    /// description sets things for its file, so both must be allowed.
    pub(crate) fn changeable(&self, ctx: &CallerContext, path: &str) -> bool {
        let may = |p: &str| self.cfg.may_change([&ctx.principal_id].into_iter().chain(&ctx.act_chain), p);
        may(path) && self.described(path).is_none_or(|p| may(&p))
    }

    /// What an agent derives from a source is trusted no more than that source (FR-30).
    /// Returns the lower trust and the reason. A person who writes decides for themselves.
    pub(crate) fn source_ceiling(&self, ctx: &CallerContext, f: &ordinatio_parser::CoreFrontmatter) -> CpResult<Option<(SourceTrust, ErrorPayload)>> {
        if ctx.kind == PrincipalKind::Human {
            return Ok(None);
        }
        let mut lowest = None;
        for u in &f.derived_from {
            // Sources that the caller cannot read stay unmentioned.
            if let Some(d) = self.store.get_by_uri(ctx, u, self.now()).map_err(store_error)?.document()
                && d.source_trust.rank() < lowest.as_ref().map_or(f.source_trust, |l: &Document| l.source_trust).rank()
            {
                lowest = Some(d);
            }
        }
        Ok(lowest.map(|d| {
            let why = ErrorPayload::new(
                "TrustFollowsSource",
                format!("The text is marked `{}`, like its source `{}`.", d.source_trust, views::full_path(&d)),
                "A document is trusted no more than what it was made from.",
                "Nothing needs to be done. A person can raise the trust when they accept the text",
            );
            (d.source_trust, why)
        }))
    }

    /// Everything in a document that a reader of the page would not see. This is the one place
    /// that decides where to look: in its name, in its text, and in what its settings say.
    fn hidden_in(&self, path: &str, shown: &str, bytes: &[u8], doubtful: bool, early: bool) -> Vec<Hidden> {
        let find = if early { find_hidden_early } else { find_hidden };
        let mut found: Vec<Hidden> = find_hidden_in_name(shown).into_iter().collect();
        if self.described(path).is_some() {
            let whole = asset::wrap(bytes);
            // The line that was put in front of it does not count.
            let added = usize::from(!bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes).starts_with(b"---"));
            found.extend(find(&String::from_utf8_lossy(&whole)).into_iter().map(|h| Hidden { line: h.line.saturating_sub(added).max(1), ..h }));
        } else if self.is_markdown(path) {
            found.extend(find(&String::from_utf8_lossy(bytes)));
        } else if self.is_text_type(path) || std::str::from_utf8(bytes).is_ok() || find_encoding(bytes).is_some() {
            found.extend(find_encoding(bytes));
            // No page is made of it, so everything else in it is seen.
            found.extend(find(&String::from_utf8_lossy(bytes)).into_iter().filter(|h| matches!(h.kind, HiddenKind::Invisible | HiddenKind::Unsearched)));
        } else {
            found.extend(find_hidden_in_other(path, bytes, early));
        }
        // Comments are common in people's own notes and in templates.
        found.retain(|h| doubtful || !matches!(h.kind, HiddenKind::Comment | HiddenKind::OutsideImage));
        found
    }

    /// Where others follow a text, invisible characters are refused. Elsewhere, and for comments
    /// and outside images, a warning names them.
    fn hidden_text(&self, vp: &ValidPath, trust: SourceTrust, bytes: &[u8]) -> CpResult<Option<ErrorPayload>> {
        let path = &vp.path;
        let followed = self.cfg.needs_attestation(path) || self.described(path).is_some_and(|p| self.cfg.needs_attestation(&p));
        let doubtful = followed || self.cfg.is_proposal_path(path) || trust.rank() <= SourceTrust::Mixed.rank();
        let list = |v: Vec<Hidden>| {
            let more = v.len().saturating_sub(5);
            let mut s: Vec<String> = v.iter().take(5).map(Hidden::to_string).collect();
            if more > 0 {
                s.push(format!("{more} more"));
            }
            s.join(", ")
        };
        let mut found = self.hidden_in(path, vp.display_path.as_deref().unwrap_or(path), bytes, doubtful, false);
        if followed && found.iter().any(|h| h.kind == HiddenKind::Encoding) {
            return Err(unprocessable(
                "NotUtf8",
                format!("`{path}` was not saved, because it is marked as UTF-16."),
                "Others follow what is in this folder, and programs can read such a file as different texts.",
                "Save it as UTF-8",
            ));
        }
        if followed && found.iter().any(|h| h.kind == HiddenKind::Invisible) {
            found.retain(|h| h.kind == HiddenKind::Invisible);
            return Err(unprocessable(
                "InvisibleText",
                format!("`{path}` was not saved, because it has text that nobody can see."),
                format!("Others follow what is in this folder. Found: {}.", list(found)),
                if bytes.contains(&0) {
                    "If this is a text in UTF-16, save it as UTF-8. Otherwise remove these characters. `ord lint <path>` lists them"
                } else {
                    "Remove these characters. `ord lint <path>` lists them"
                },
            ));
        }
        // Nobody can say what a program finds in anything else.
        let searched = self.is_markdown(path) || self.is_text_type(path) || std::str::from_utf8(bytes).is_ok();
        if followed && !searched && self.described(path).is_none() && !is_known_binary(path, bytes) {
            return Err(unprocessable(
                "UnknownContent",
                format!("`{path}` was not saved, because it is neither a text in UTF-8 nor a file of a known kind."),
                "Others follow what is in this folder, so all of it has to be searched for text that nobody can see.",
                "If it is a text, save it as UTF-8. Otherwise store it in another folder",
            ));
        }
        let encoding = found.iter().any(|h| h.kind == HiddenKind::Encoding);
        Ok((!found.is_empty()).then(|| {
            ErrorPayload::new(
                "HiddenText",
                format!("Readers of `{path}` may not see all of it: {}.", list(found)),
                "A model reads this text, but a rendered page does not show it.",
                if encoding {
                    "Save it as UTF-8. Then this check can say more about it"
                } else {
                    "Look at the file itself, and remove what should not be there"
                },
            )
        }))
    }

    /// The same for a stored document, in a few words for a list. The caller sees what is in
    /// the text as it is rendered for them.
    pub(crate) fn hidden_note(&self, ctx: &CallerContext, d: &Document) -> CpResult<Option<String>> {
        let b = self.text_for(ctx, d, &d.blob_sha256)?.0;
        let v = self.hidden_in(&d.path, d.display_path.as_deref().unwrap_or(&d.path), &b, true, true);
        let first = v.iter().min_by_key(|h| h.kind);
        Ok(first.map(|h| format!("has {h}{}", if v.len() > 1 { ", and more" } else { "" })))
    }

    /// People can look at only so many proposals, so an agent has to wait for decisions.
    pub(crate) fn room_for_proposal(&self, ctx: &CallerContext) -> CpResult<()> {
        if ctx.kind == PrincipalKind::Human {
            return Ok(());
        }
        let max = self.cfg.max_waiting_proposals;
        let f = SliceFilter { include: self.cfg.proposal_globs.clone(), ..Default::default() };
        let mut n = 0;
        for d in self.store.query_slice(ctx, &f, self.now()).map_err(store_error)? {
            // An agent may write for its person, whose own proposals do not count.
            let mine = d.owner_id == ctx.principal_id
                || ctx.act_chain.last() == Some(&d.owner_id)
                    && self.store.versions(ctx, &d.uri).map_err(store_error)?.first().is_some_and(|v| v.author_id == ctx.principal_id);
            n += usize::from(mine);
            if n >= max {
                return Err(unprocessable(
                    "TooManyWaiting",
                    "The proposal was not saved.",
                    format!("{max} proposals of `{}` are waiting for a person already.", ctx.principal_id),
                    "Keep the most important ones, or wait until some are decided",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn version_text(&self, ctx: &CallerContext, d: &Document, version: &str) -> CpResult<Option<Vec<u8>>> {
        let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
        match all.iter().find(|v| v.version_id == version) {
            Some(v) => self.blobs.get(&v.blob_sha256).map_err(store_error),
            None => Ok(None),
        }
    }

    /// Decides who may see an edited document. Only a `visibility` line that the person
    /// changed counts. One that is merely old, or missing, must not undo what was
    /// decided meanwhile.
    pub(crate) fn keep_access(&self, ctx: &CallerContext, rec: &mut UpsertRecord, now: &Document, text: &[u8], started: Option<&[u8]>, ts: Timestamp) {
        let line = |b: &[u8]| peek(b, "visibility").and_then(|v| v.scalar());
        let before = started.and_then(line).unwrap_or_else(|| now.visibility.to_string());
        if rec.visibility == now.visibility || line(text).is_none_or(|v| v == before) {
            rec.visibility = now.visibility;
            return;
        }
        rec.access_at = Some(ts);
        match rec.visibility {
            Visibility::Private => {
                rec.shares.clear();
                rec.grants.clear();
            }
            Visibility::Scoped => rec.shares.retain(|s| s.with != ShareWith::Everyone),
            Visibility::Shared => rec.shares.push(Share {
                with: ShareWith::Everyone,
                id: "*".into(),
                can_write: false,
                via: String::new(),
                shared_by: ctx.principal_id.clone(),
                shared_at: ts,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write(
        &self,
        ctx: &CallerContext,
        rec: &UpsertRecord,
        alias: Option<AliasRecord>,
        bytes: &[u8],
        before: Option<&Document>,
        concurrent: bool,
        disk: Option<(PathBuf, String)>,
    ) -> StoreResult<i64> {
        B::persist(self, ctx, Change::Save { rec, alias, bytes, before, concurrent, disk })
    }

    /// Soft-deletes a document. The caller holds the lock.
    pub fn remove(&self, ctx: &CallerContext, uri: &Uri, base: &str) -> CpResult<i64> {
        let now = self.now();
        let Some(d) = self.store.get_by_uri(ctx, uri, now).map_err(store_error)?.document() else {
            return Err(hidden());
        };
        if d.current_version_id != base {
            return Err(stale(Some(&d.current_version_id)));
        }
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, &d, &grants, Action::SoftDelete, now).map_err(|e| denied(&e))?;
        if !self.changeable(ctx, &d.path) {
            return Err(denied(&Denial::ReadOnlyPath));
        }
        (|| {
            let ts = self.next_ts()?;
            let mut r = self.record_from_document(ctx, &d, ts)?;
            r.event = EventType::Delete;
            r.deleted_at = Some(ts);
            B::persist(self, ctx, Change::Delete(&r))
        })()
        .map_err(store_error)
    }

    pub(crate) fn base_record(&self, ctx: &CallerContext, uri: Uri, ts: Timestamp) -> UpsertRecord {
        UpsertRecord {
            event_id: new_id(ts).to_string(),
            ts,
            machine: self.host.machine().to_owned(),
            event: EventType::Upsert,
            domain: uri.domain().to_owned(),
            doc_type: uri.doc_type().to_owned(),
            uri,
            project: None,
            path: String::new(),
            display_path: None,
            mime_type: None,
            size_bytes: None,
            template_version: None,
            tier: Tier::Working,
            visibility: Visibility::Private,
            owner_id: ctx.principal_id.clone(),
            owner_agents_allowed: false,
            model_policy: ModelPolicy::LocalOnly,
            no_dream: false,
            source_trust: SourceTrust::UntrustedExternal,
            status: DocStatus::Active,
            superseded_by: None,
            review_by: None,
            last_verified_at: None,
            pinned: false,
            legal_hold: false,
            upstream_acl_json: None,
            version_id: new_id(ts).to_string(),
            parent_version_id: None,
            merges: vec![],
            fork: false,
            sha256: String::new(),
            has_conditionals: false,
            origin_pack: None,
            origin_sha256: None,
            expires_at: None,
            deleted_at: None,
            author_id: ctx.principal_id.clone(),
            act_as_id: ctx.act_chain.last().cloned(),
            act_chain: ctx.act_chain.clone(),
            delegation_depth: ctx.act_chain.len() as u32,
            grants: vec![],
            attested_by: None,
            shares: vec![],
            access_at: Some(ts),
            access_only: false,
        }
    }

    fn record_of(&self, ctx: &CallerContext, f: &ordinatio_parser::CoreFrontmatter, has_conditionals: bool, ts: Timestamp) -> UpsertRecord {
        UpsertRecord {
            domain: f.domain.clone(),
            doc_type: f.doc_type.clone(),
            project: f.project.clone(),
            template_version: f.template_version,
            tier: f.tier,
            visibility: f.visibility,
            owner_id: f.owner.clone(),
            owner_agents_allowed: f.owner_agents_allowed,
            model_policy: f.model_policy,
            no_dream: f.no_dream,
            source_trust: f.source_trust,
            status: f.status,
            superseded_by: f.superseded_by.clone(),
            review_by: f.review_by.clone(),
            last_verified_at: f.last_verified_at.clone(),
            pinned: f.pinned,
            has_conditionals,
            expires_at: f.ttl_days.map(|d| ts.plus_days(d)),
            ..self.base_record(ctx, f.uri.clone(), ts)
        }
    }

    /// A record that repeats a stored document, for changes that keep its text.
    pub(crate) fn record_from_document(&self, ctx: &CallerContext, d: &Document, ts: Timestamp) -> StoreResult<UpsertRecord> {
        Ok(UpsertRecord {
            project: d.project.clone(),
            path: d.path.clone(),
            display_path: d.display_path.clone(),
            mime_type: d.mime_type.clone(),
            size_bytes: d.size_bytes,
            template_version: d.template_version,
            tier: d.tier,
            visibility: d.visibility,
            owner_id: d.owner_id.clone(),
            owner_agents_allowed: d.owner_agents_allowed,
            model_policy: d.model_policy,
            no_dream: d.no_dream,
            source_trust: d.source_trust,
            status: d.status,
            superseded_by: d.superseded_by.clone(),
            review_by: d.review_by.clone(),
            last_verified_at: d.last_verified_at.clone(),
            pinned: d.pinned,
            legal_hold: d.legal_hold,
            upstream_acl_json: d.upstream_acl_json.clone(),
            parent_version_id: Some(d.current_version_id.clone()),
            sha256: d.blob_sha256.clone(),
            has_conditionals: d.has_conditionals,
            origin_pack: d.origin_pack.clone(),
            origin_sha256: d.origin_sha256.clone(),
            expires_at: d.expires_at,
            grants: self.store.grants(ctx, &d.uri)?,
            shares: self.store.share_state(ctx, &d.uri)?,
            access_at: self.store.decided_at(d.uri.ulid())?,
            ..self.base_record(ctx, d.uri.clone(), ts)
        })
    }

    pub(crate) fn asset_record(
        &self,
        ctx: &CallerContext,
        domain: &str,
        path: &str,
        existing: Option<&Document>,
        minted: Ulid,
        ts: Timestamp,
    ) -> CpResult<UpsertRecord> {
        if let Some(e) = existing {
            return self.record_from_document(ctx, e, ts).map_err(store_error);
        }
        let Some(d) = self.cfg.domains.get(domain) else {
            return Err(hidden());
        };
        let rule = ordinatio_parser::PathRule::best(&self.cfg.path_rules, path);
        let ty = rule.and_then(|r| r.doc_type.clone()).unwrap_or_else(|| d.defaults.doc_type.clone());
        let Some(uri) = Uri::new(domain, &ty, minted) else {
            return Err(hidden());
        };
        let tier = rule.and_then(|r| r.tier).unwrap_or(d.defaults.tier);
        let ttl = rule.and_then(|r| r.ttl_days).or((tier == Tier::Session).then_some(self.cfg.default_session_ttl_days));
        let mut r = UpsertRecord {
            project: self.project_of(path),
            tier,
            visibility: rule.and_then(|r| r.visibility).unwrap_or(d.defaults.visibility),
            model_policy: rule.and_then(|r| r.model_policy).unwrap_or(d.defaults.model_policy),
            // Nobody can read a binary file's origin from its bytes.
            source_trust: SourceTrust::UntrustedExternal,
            expires_at: ttl.map(|t| ts.plus_days(t)),
            ..self.base_record(ctx, uri, ts)
        };
        self.settle_new_asset(ctx, domain, path, &mut r)?;
        Ok(r)
    }

    /// Secrets in a file, however a program reads it.
    pub(crate) fn secrets_in(&self, path: &str, bytes: &[u8]) -> Vec<SecretFinding> {
        scan_secret_bytes(bytes, self.is_markdown(path) || self.is_text_type(path) || self.described(path).is_some())
    }

    fn is_text_type(&self, path: &str) -> bool {
        self.cfg.assets.allow_inline_text_types.iter().any(|x| path.ends_with(x.as_str()))
    }

    fn check_asset(&self, path: &str, bytes: &[u8]) -> CpResult<()> {
        let a = &self.cfg.assets;
        if !self.cfg.is_passthrough(path) && !self.is_text_type(path) {
            return Err(unprocessable(
                "UnsupportedFile",
                format!("`{path}` was not saved because of its file type."),
                "Only Markdown and the configured asset types are stored.",
                "Add a pattern to `assets.passthrough_globs`, or list the file in .ordignore",
            ));
        }
        if bytes.len() as u64 > a.max_blob_bytes {
            return Err(unprocessable(
                "FileTooLarge",
                format!("`{path}` was not saved because it is too large."),
                format!("It has {} bytes, and the limit is {}.", bytes.len(), a.max_blob_bytes),
                "Store a smaller file, or raise `assets.max_blob_bytes`",
            ));
        }
        Ok(())
    }

    /// The project named by a path rule: the folder that its first `*` stands for.
    pub fn project_of(&self, path: &str) -> Option<String> {
        let segs: Vec<&str> = path.split('/').collect();
        self.cfg.path_rules.iter().filter(|r| ordinatio_parser::glob_match(&r.glob, path)).find_map(|r| {
            let i = r.glob.split('/').position(|s| s == "*")?;
            (i + 1 < segs.len() && uri::is_slug(segs[i])).then(|| segs[i].to_owned())
        })
    }

    /// Text of a document as this caller may see it: raw, or rendered for them.
    pub fn text_for(&self, ctx: &CallerContext, d: &Document, sha: &str) -> CpResult<(Vec<u8>, bool)> {
        let bytes = self.blobs.get(sha).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        if !self.is_markdown(&d.path) || ordinatio_policy::may_see_raw(ctx) {
            return Ok((bytes, false));
        }
        Ok(self.render(ctx, d, bytes))
    }

    /// Text of an older version. Earlier versions may date from a time when the
    /// document was private, so being able to read it today is not enough.
    pub fn old_text_for(&self, ctx: &CallerContext, d: &Document, version: &str) -> CpResult<Vec<u8>> {
        let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
        let v = all.iter().find(|v| v.version_id == version).ok_or_else(|| {
            unprocessable(
                "UnknownVersion",
                format!("`{}` has no version `{version}`.", d.path),
                "Versions belong to one document.",
                "Leave out --version to compare with the newest one",
            )
        })?;
        let insider = ctx.principal_id == d.owner_id || ctx.capabilities.contains(&Capability::DocChangeVisibility);
        if v.version_id != d.current_version_id && !insider {
            return Err(denied(&Denial::MissingCapability(Capability::DocChangeVisibility)));
        }
        Ok(self.text_for(ctx, d, &v.blob_sha256)?.0)
    }

    /// Applies the conditional blocks for a caller. The frontmatter stays.
    pub(crate) fn render(&self, ctx: &CallerContext, d: &Document, bytes: Vec<u8>) -> (Vec<u8>, bool) {
        let Ok(text) = String::from_utf8(bytes) else {
            return (Vec::new(), true);
        };
        let at = body_start(&text);
        let a = conditional::analyze(&text[at..]);
        if !a.has_conditionals {
            return (text.into_bytes(), false);
        }
        let rc = conditional::RenderContext {
            roles: ctx.roles.clone(),
            groups: ctx.groups.clone(),
            capabilities: ctx.capabilities.iter().map(|c| c.to_string()).collect(),
            domain: d.domain.clone(),
            project: d.project.clone(),
            tier: d.tier.to_string(),
        };
        (format!("{}{}", &text[..at], a.render(&text[at..], &rc).text).into_bytes(), true)
    }
}

/// Offset of the body, after the frontmatter.
pub fn body_start(text: &str) -> usize {
    let Some(first) = text.split_inclusive('\n').next().filter(|l| l.trim_end() == "---") else {
        return 0;
    };
    let mut at = first.len();
    for l in text[at..].split_inclusive('\n') {
        at += l.len();
        if l.trim_end() == "---" {
            return at;
        }
    }
    0
}

pub(crate) fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "m4a" => "audio/mp4",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "csv" => "text/csv",
        "json" | "canvas" => "application/json",
        "toml" => "application/toml",
        "yaml" => "application/yaml",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}
