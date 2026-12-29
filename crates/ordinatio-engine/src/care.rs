//! Packs, rejected proposals, document migrations and the digest (Batch 5).

use crate::*;
use ordinatio_config::{MigrationOp, Template};
use ordinatio_parser::yaml::{Value, parse_mapping, write_scalar};
use ordinatio_parser::{Rewrite, peek_uri, rewrite, set_fields};
use ordinatio_policy::{Action, Finding as SecretFinding, authorize, scan_secrets};
use std::collections::BTreeSet;

json_struct! {
    pub struct PackReport {
        pub created: Vec<String>,
        /// Unmodified documents that took over the new upstream text.
        pub updated: Vec<String>,
        /// Upstream changes to customized documents, left for a decision.
        pub proposed: Vec<String>,
        /// Customized documents that no longer follow a removed pack.
        pub detached: Vec<String>,
    }
}
json_struct! {
    pub struct Digest { pub sections: Vec<DigestSection> }
}
json_struct! {
    pub struct DigestSection { pub title: String, pub items: Vec<DigestItem> }
}
json_struct! {
    pub struct DigestItem { pub what: String, pub why: String, pub command: String }
}

#[derive(Debug, Default)]
pub struct MigrationReport {
    /// Path and rewritten text.
    pub changed: Vec<(String, String)>,
    pub proposed: Vec<String>,
}

/// Identifies an idea by its text and sources, not by its address (T3-06).
fn fingerprint(text: &str) -> String {
    let at = body_start(text);
    let words = text[at..].split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let fm = parse_mapping(text[..at].trim_start_matches("---\n").trim_end_matches("---\n")).unwrap_or_default();
    let mut sources: Vec<String> = fm.iter().find(|e| e.key == "derived_from").map(|e| e.value.scalars()).unwrap_or_default();
    sources.sort();
    sha256::sha256_hex(format!("{words}\n{}", sources.join("\n")).as_bytes())
}

/// Frontmatter that belongs to one stored document rather than to its content.
pub(crate) const IDENTITY: &[&str] =
    &["uri", "domain", "project", "owner", "tier", "visibility", "source_trust", "conditional", "ttl", "pinned", "owner_agents_allowed", "shared_with"];

impl<B: Backend> Engine<B> {
    fn stored(&self, sha: &str) -> CpResult<String> {
        let b = self.blobs.get(sha).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    /// Why and until when an agent may not propose this text.
    fn rejected(&self, ctx: &CallerContext, text: &str) -> CpResult<Option<(String, Timestamp)>> {
        // A person may change their mind; an agent has to wait.
        if ctx.kind == PrincipalKind::Human && ctx.act_chain.is_empty() {
            return Ok(None);
        }
        self.store.rejection(ctx, &fingerprint(text), self.now()).map_err(store_error)
    }

    pub(crate) fn refuse_rejected(&self, ctx: &CallerContext, text: &[u8]) -> CpResult<()> {
        let Ok(t) = std::str::from_utf8(text) else { return Ok(()) };
        match self.rejected(ctx, t)? {
            Some((why, until)) => Err(unprocessable(
                "AlreadyRejected",
                "This proposal was not saved, because the same one was rejected before.",
                format!("The reason was: {why}. It can be proposed again after {until}."),
                "Change the proposal so that it answers the reason, or drop it",
            )),
            None => Ok(()),
        }
    }

    /// Records a rejection and removes the proposal.
    pub fn reject(&self, ctx: &CallerContext, what: &str, reason: &str) -> CpResult<()> {
        let _l = self.lock().map_err(store_error)?;
        let d = self.find(ctx, what)?;
        if !self.cfg.is_proposal_path(&d.path) {
            return Err(unprocessable(
                "NotAProposal",
                format!("`{}` is not a proposal.", d.path),
                "Only documents in a proposal folder can be rejected.",
                format!("Delete the file, or run: ord promote {what} --to canonical"),
            ));
        }
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        let mut target = d.clone();
        target.tier = Tier::Canonical;
        authorize(ctx, &target, &grants, Action::Promote, self.now()).map_err(|e| denied(&e))?;
        self.close(ctx, &d, Decision::Rejected, Some(reason))
    }

    /// Removes a proposal and keeps the decision about it.
    pub(crate) fn close(&self, ctx: &CallerContext, d: &Document, decision: Decision, reason: Option<&str>) -> CpResult<()> {
        // It stays for good, like a text.
        let found = scan_secrets(reason.unwrap_or_default());
        if !found.is_empty() {
            return Err(ControlPlaneError::unprocessable(SecretFinding::payload("the reason", &found)));
        }
        let text = self.stored(&d.blob_sha256)?;
        self.remove(ctx, &d.uri, &d.current_version_id)?;
        (|| {
            let ts = self.next_ts()?;
            let f = FeedbackRecord {
                event_id: new_id(ts).to_string(),
                ts,
                machine: self.host.machine().to_owned(),
                proposal_uri: d.uri.clone(),
                fingerprint_sha256: fingerprint(&text),
                decision,
                decided_by: ctx.principal_id.clone(),
                reason: reason.map(ordinatio_policy::reveal),
                cooldown_until: (decision == Decision::Rejected).then(|| ts.plus_days(self.cfg.rejection_cooldown_days)),
            };
            B::persist(self, ctx, Change::Feedback(&f)).map(|_| ())
        })()
        .map_err(store_error)
    }

    /// What a document says once a proposal is accepted into it.
    pub(crate) fn accepted_text(&self, p: &Document, d: &Document, attest: bool) -> CpResult<Vec<u8>> {
        if !self.is_markdown(&p.path) || !self.is_markdown(&d.path) {
            return Err(unprocessable(
                "NotMarkdown",
                "The proposal was not accepted.",
                format!("Only Markdown can be accepted into another document, and here it is `{}` and `{}`.", p.path, d.path),
                "Replace the file yourself",
            ));
        }
        let (new, old) = (self.stored(&p.blob_sha256)?, self.stored(&d.blob_sha256)?);
        // Content fields come from the proposal, identity fields from the document.
        let text = merge_text(&old, &new, |k| IDENTITY.contains(&k) || k == "type");
        // The text is now the proposal's, so the document is no more trusted than that.
        let trust = if attest { SourceTrust::HumanAuthored } else { SourceTrust::combine([d.source_trust, p.source_trust]) };
        // Accepting a text never opens it to more models, or to dreaming agents.
        let changes = [
            ("derived_from", None),
            ("replaces", None),
            ("source_trust", Some(trust.to_string())),
            ("model_policy", Some(d.model_policy.min(p.model_policy).to_string())),
            ("no_dream", (d.no_dream || p.no_dream).then(|| "true".to_owned())),
        ];
        set_fields(text.as_bytes(), &changes).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))
    }

    /// Whether the text of a proposal may go into a document, whatever it says.
    pub(crate) fn may_accept(&self, ctx: &CallerContext, p: &Document, d: &Document, attest: bool) -> CpResult<()> {
        ordinatio_policy::check_promotion(ctx, p.source_trust, self.cfg.needs_attestation(&d.path), attest).map_err(|e| denied(&e))?;
        if d.visibility != Visibility::Private {
            ordinatio_policy::may_publish(ctx, p).map_err(|e| denied(&e))?;
        }
        if p.upstream_acl_json.is_some() && p.upstream_acl_json != d.upstream_acl_json {
            return Err(unprocessable(
                "UpstreamLimits",
                "The proposal was not accepted.",
                "Its text comes from a system that limits who may read it, and the document has other limits.",
                format!("ord promote {} --to working --derived", p.uri),
            ));
        }
        Ok(())
    }

    /// The pack of a document, if `text` is what the pack itself would have stored there. The document then
    /// counts as unmodified again and follows the pack. Every field has to agree, because following replaces
    /// them all: a document that is private or scoped only here must not lose that.
    fn packs_own(&self, ctx: &CallerContext, d: &Document, text: &[u8]) -> Option<String> {
        let pack = d.origin_pack.as_ref()?;
        let at_home = |rel: &str| rel.split_once('/').is_some_and(|(domain, path)| domain == d.domain && nfc::nfc_lower(path) == d.path);
        let seed = self.cfg.seeds.iter().find(|(rel, s)| s.pack == *pack && at_home(rel))?.1;
        let healed = |bytes: &[u8]| {
            let at = HealAt {
                path: &d.path,
                display_path: d.display_path.as_deref(),
                domain: &d.domain,
                project: d.project.as_deref(),
                caller_id: &ctx.principal_id,
                caller_kind: ctx.kind,
                existing: Some(&d.uri),
                minted: d.uri.ulid(),
            };
            self.heal(bytes, &at).ok().map(|h| String::from_utf8_lossy(&h.normalized_bytes).into_owned())
        };
        let (theirs, ours) = (healed(&as_stored(&seed.bytes, d).ok()?)?, healed(text)?);
        (theirs[body_start(&theirs)..] == ours[body_start(&ours)..] && fields(&theirs, |_| true) == fields(&ours, |_| true)).then(|| pack.clone())
    }

    /// Replaces a document's text with that of a proposal, and removes the proposal.
    /// Address, owner and access of the document stay as they are. With `version`, only that
    /// version of the proposal is accepted, and with `<proposal>.<document>` it also
    /// replaces only that version of the document.
    pub fn accept_into(&self, ctx: &CallerContext, proposal: &str, target: &str, version: Option<&str>, attest: bool) -> CpResult<CommitResponse> {
        let _l = self.lock().map_err(store_error)?;
        let (p, d) = (self.find(ctx, proposal)?, self.find(ctx, target)?);
        if version.is_some() || attest {
            let v = version.unwrap_or_default();
            let both = format!("{}.{}", p.current_version_id, d.current_version_id);
            // Whoever answers for the text was shown both.
            if v != both && (attest || v != p.current_version_id) {
                return Err(ControlPlaneError::conflict(ErrorPayload::new(
                    "VersionConflict",
                    "Nothing was accepted, because the proposal or the document is not the one that was shown.",
                    "One of them changed since, or `--version` does not name both of them.",
                    format!("Read them again: ord promote {} --into {}{}", p.uri, d.uri, if attest { " --attest-trust" } else { "" }),
                )));
            }
        }
        if !self.cfg.is_proposal_path(&p.path) {
            return Err(unprocessable(
                "NotAProposal",
                format!("`{}` is not a proposal.", p.path),
                "Only documents in a proposal folder can be accepted.",
                "Use the address of a proposal",
            ));
        }
        self.may_accept(ctx, &p, &d, attest)?;
        let text = self.accepted_text(&p, &d, attest)?;
        let shown = d.display_path.clone().unwrap_or_else(|| d.path.clone());
        let opts = SaveOptions { origin: self.packs_own(ctx, &d, &text), ..Default::default() };
        let r = self.save(ctx, &d.domain, &shown, &text, Some(&d.current_version_id), opts)?;
        if attest && p.source_trust != SourceTrust::HumanAuthored {
            let details =
                json::Json::Obj(vec![("accepted".into(), json::Json::Str(p.uri.to_string())), ("was".into(), json::Json::Str(p.source_trust.to_string()))]);
            self.store
                .record_audit(
                    ctx,
                    &AuditEntry {
                        actor: &ctx.principal_id,
                        act_as: ctx.act_chain.last().map(String::as_str),
                        action: "trust_attestation",
                        target: Some(&d.uri.to_string()),
                        domain: Some(&d.domain),
                        details: &details.to_string(),
                        at: self.now(),
                    },
                )
                .map_err(store_error)?;
        }
        self.remove(ctx, &p.uri, &p.current_version_id)?;
        Ok(r.response)
    }

    /// Writes or refreshes a generated proposal. False when it exists already, or was
    /// decided before. With `dry_run`, it only says which.
    fn offer(&self, ctx: &CallerContext, domain: &str, path: &str, text: &[u8], dry_run: bool) -> CpResult<bool> {
        let key = nfc::nfc_lower(path);
        let text_of = |t: &str| (fingerprint(t), content_fields(t));
        let offered = String::from_utf8_lossy(text);
        // Saving it would be refused, and the other offers would be left out.
        if self.rejected(ctx, &offered)?.is_some() {
            return Ok(false);
        }
        let new = text_of(&offered);
        // The same offer, accepted or turned down earlier, is not made again.
        for d in self.store.documents(ctx).map_err(store_error)? {
            if d.domain == domain && d.path == key {
                for v in self.store.versions(ctx, &d.uri).map_err(store_error)? {
                    if self.stored(&v.blob_sha256).is_ok_and(|t| text_of(&t) == new) {
                        return Ok(false);
                    }
                }
            }
        }
        if dry_run {
            return Ok(true);
        }
        let old = self.store.holder(ctx, domain, &key).map_err(store_error)?;
        self.save(
            ctx,
            domain,
            path,
            text,
            old.as_ref().map(|d| d.current_version_id.as_str()),
            SaveOptions { target: old.as_ref().map(|d| d.uri.clone()), ..Default::default() },
        )?;
        Ok(true)
    }

    /// The text of an upstream document as a proposal about `about`. It keeps its own title, or none,
    /// because accepting the proposal takes over what it says.
    fn as_proposal(&self, text: &[u8], about: Option<&Uri>, trust: SourceTrust, path: &str) -> CpResult<Vec<u8>> {
        let mut f: Vec<(&'static str, Option<String>)> = IDENTITY.iter().map(|k| (*k, None)).collect();
        f.push(("type", None));
        f.push(("source_trust", Some(trust.to_string())));
        if let Some(u) = about {
            f.push(("derived_from", Some(format!("[\"{u}\"]"))));
        }
        set_fields(text, &f).map_err(|e| ControlPlaneError::unprocessable(e.payload(path)))
    }

    /// Brings seeded documents in line with the packs (section 8.3).
    pub fn apply_packs(&self, ctx: &CallerContext, dry_run: bool) -> CpResult<PackReport> {
        let _l = self.lock().map_err(store_error)?;
        let mut r = PackReport { created: vec![], updated: vec![], proposed: vec![], detached: vec![] };
        let need = |p: &Option<String>| {
            p.clone().ok_or_else(|| {
                unprocessable("PathNeeded", "There is no folder for upstream changes.", "`policy.pack_updates_path` is not set.", "Set it in scriptorium.toml")
            })
        };
        let trust_of = |pack: &str| self.cfg.packs.iter().find(|p| p.name == pack).map_or("verified", |p| p.trust.as_str());
        let mut present: BTreeSet<(String, String)> = BTreeSet::new();
        for (rel, s) in &self.cfg.seeds {
            let Some((domain, path)) = rel.split_once('/') else { continue };
            let key = nfc::nfc_lower(path);
            present.insert((domain.to_owned(), key.clone()));
            let trusted = trust_of(&s.pack) != "community";
            let origin = Some(s.pack.clone()).filter(|p| !p.is_empty());
            let old = self.store.holder(ctx, domain, &key).map_err(store_error)?;
            let Some(d) = old else {
                // Whoever deleted a seeded document does not want it back.
                let deleted = self
                    .store
                    .documents(ctx)
                    .map_err(store_error)?
                    .iter()
                    .any(|d| d.domain == domain && d.path == key && d.deleted_at.is_some() && d.origin_pack.as_deref().unwrap_or("") == s.pack);
                if deleted {
                    continue;
                }
                if trusted {
                    if !dry_run {
                        self.save(ctx, domain, path, &s.bytes, None, SaveOptions { origin, ..Default::default() })?;
                    }
                    r.created.push(rel.clone());
                } else {
                    let to = format!("{}/{}/{path}", need(&self.cfg.pack_updates_path)?, s.pack);
                    let text = self.as_proposal(&s.bytes, None, SourceTrust::UntrustedExternal, path)?;
                    if self.offer(ctx, domain, &to, &text, dry_run)? {
                        r.proposed.push(format!("{domain}/{to}"));
                    }
                }
                continue;
            };
            if d.origin_pack.as_deref() != Some(&s.pack) {
                continue; // The instance's own document, or one from another source.
            }
            // The upstream text as it would be stored here.
            let current = self.stored(&d.blob_sha256)?;
            let next = as_stored(&s.bytes, &d).map_err(|e| ControlPlaneError::unprocessable(e.payload(path)))?;
            let same = |a: &str, b: &str| a[body_start(a)..] == b[body_start(b)..] && content_fields(a) == content_fields(b);
            let next_text = String::from_utf8_lossy(&next).into_owned();
            if same(&current, &next_text) {
                continue;
            }
            if d.origin_sha256.as_ref() == Some(&d.blob_sha256) && trusted {
                if !dry_run {
                    let shown = d.display_path.clone().unwrap_or_else(|| d.path.clone());
                    self.save(ctx, domain, &shown, &next, Some(&d.current_version_id), SaveOptions { origin, ..Default::default() })?;
                }
                r.updated.push(rel.clone());
            } else {
                let to = format!("{}/{}/{path}", need(&self.cfg.pack_updates_path)?, s.pack);
                let trust = if trust_of(&s.pack) == "verified" { SourceTrust::HumanAuthored } else { SourceTrust::UntrustedExternal };
                let text = self.as_proposal(&s.bytes, Some(&d.uri), trust, path)?;
                if self.offer(ctx, domain, &to, &text, dry_run)? {
                    r.proposed.push(format!("{domain}/{to}"));
                }
            }
        }
        for d in self.store.documents(ctx).map_err(store_error)? {
            let Some(pack) = d.origin_pack.clone().filter(|_| d.deleted_at.is_none()) else { continue };
            if present.contains(&(d.domain.clone(), d.path.clone())) {
                continue;
            }
            let rel = format!("{}/{}", d.domain, d.path);
            if d.origin_sha256.as_ref() == Some(&d.blob_sha256) {
                let to = format!("{}/{pack}/remove-{}", need(&self.cfg.pack_updates_path)?, d.path.replace('/', "-"));
                let text = format!(
                    "---\nderived_from: [\"{}\"]\n---\n# Remove `{}`?\n\nThe pack `{pack}` no longer contains this document, and it was never changed here.\n\nDelete the file to agree, or edit it to keep it.\n",
                    d.uri, d.path
                );
                if self.offer(ctx, &d.domain, &to, text.as_bytes(), dry_run)? {
                    r.proposed.push(format!("{}/{to}", d.domain));
                }
            } else {
                if !dry_run {
                    self.detach(ctx, &d).map_err(store_error)?;
                }
                r.detached.push(rel);
            }
        }
        Ok(r)
    }

    /// Ends a document's tie to a pack without touching its text.
    fn detach(&self, ctx: &CallerContext, d: &Document) -> StoreResult<()> {
        let mut r = self.record_from_document(ctx, d, self.next_ts()?)?;
        r.origin_pack = None;
        r.origin_sha256 = None;
        let bytes = self.blobs.get(&d.blob_sha256)?.ok_or_else(|| StoreError::Corrupt(format!("object {} is missing", d.blob_sha256)))?;
        self.write(ctx, &r, None, &bytes, Some(d), false, None)?;
        Ok(())
    }

    /// A document as a seed for a pack: without anything that belongs to this instance.
    pub fn export_seed(&self, ctx: &CallerContext, what: &str) -> CpResult<(String, String)> {
        let now = self.now();
        let d = self.find(ctx, what)?;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, &d, &grants, Action::Export, now).map_err(|e| denied(&e))?;
        let no = |what: String, why: &str, fix: &str| Err(unprocessable("NotExportable", what, why, fix));
        if d.visibility != Visibility::Shared {
            return no(format!("`{}` was not exported.", d.path), "Only shared documents can leave the instance.", "Share the document first");
        }
        if !self.is_markdown(&d.path) || (d.has_conditionals && !ordinatio_policy::may_see_raw(ctx)) {
            return no(format!("`{}` was not exported.", d.path), "It is not a Markdown document that you can read completely.", "Choose another document");
        }
        let text = self.stored(&d.blob_sha256)?;
        let quads = self.store.query_quads(ctx, &QuadFilter { sources: Some([d.uri.to_string()].into()), ..Default::default() }, now).map_err(store_error)?;
        for q in quads.iter().filter(|q| q.object_kind == ObjectKind::Uri) {
            let target = self.store.any(ctx, &q.object_value).map_err(store_error)?;
            if target.is_none_or(|t| t.visibility != Visibility::Shared) {
                return no(
                    format!("`{}` was not exported, because of a link.", d.path),
                    "It links to a document that is private, limited to some people, or gone.",
                    "Remove the link, or share its target",
                );
            }
        }
        let mut f: Vec<(&'static str, Option<String>)> = IDENTITY.iter().map(|k| (*k, None)).collect();
        f.extend([("derived_from", None), ("external_ref", None)]);
        let out = set_fields(text.as_bytes(), &f).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))?;
        let out = String::from_utf8_lossy(&out).into_owned();
        let found = scan_secrets(&out);
        if !found.is_empty() {
            return Err(ControlPlaneError::unprocessable(ordinatio_policy::Finding::payload(&d.path, &found)));
        }
        self.store
            .record_audit(
                ctx,
                &AuditEntry {
                    actor: &ctx.principal_id,
                    act_as: ctx.act_chain.last().map(String::as_str),
                    action: "doc_export",
                    target: Some(&d.uri.to_string()),
                    domain: Some(&d.domain),
                    details: "{}",
                    at: now,
                },
            )
            .map_err(store_error)?;
        Ok((d.display_path.unwrap_or(d.path), out))
    }

    /// Rewrites documents of one type to a newer template version (T3-07).
    pub fn migrate_documents(&self, ctx: &CallerContext, doc_type: &str, to: u32, propose: bool) -> CpResult<MigrationReport> {
        let _l = self.lock().map_err(store_error)?;
        let t: &Template = self.cfg.templates.get(doc_type).ok_or_else(|| {
            unprocessable("UnknownTemplate", format!("There is no template for `{doc_type}`."), "Migrations follow templates.", "Check --template")
        })?;
        if to > t.spec.schema_version {
            return Err(unprocessable(
                "UnknownVersion",
                format!("The template `{doc_type}` has no version {to}."),
                format!("Its newest version is {}.", t.spec.schema_version),
                format!("Use --to {}", t.spec.schema_version),
            ));
        }
        let folder = match (&self.cfg.schema_migrations_path, propose) {
            (None, true) => {
                return Err(unprocessable(
                    "PathNeeded",
                    "There is no folder for migrated documents.",
                    "`policy.schema_migrations_path` is not set.",
                    "Set it in scriptorium.toml",
                ));
            }
            (f, _) => f.clone().unwrap_or_default(),
        };
        let mut r = MigrationReport::default();
        let docs = self.store.query_slice(ctx, &SliceFilter { doc_types: vec![doc_type.into()], ..Default::default() }, self.now()).map_err(store_error)?;
        for d in docs {
            let from = d.template_version.unwrap_or(1);
            if from >= to || !self.is_markdown(&d.path) || self.cfg.is_proposal_path(&d.path) || (d.has_conditionals && !ordinatio_policy::may_see_raw(ctx)) {
                continue;
            }
            let mut text = self.stored(&d.blob_sha256)?;
            for v in from + 1..=to {
                let ops = self.cfg.migrations.get(&(doc_type.to_owned(), v)).ok_or_else(|| {
                    unprocessable(
                        "NoMigration",
                        format!("There is no migration of `{doc_type}` to version {v}."),
                        "Each version needs its own file.",
                        format!("Add migrations/{doc_type}.v{}_to_v{v}.yaml", v - 1),
                    )
                })?;
                text = migrate_text(&text, ops).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))?;
            }
            let text =
                set_fields(text.as_bytes(), &[("template_version", Some(to.to_string()))]).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))?;
            let rel = format!("{}/{}", d.domain, d.path);
            if propose {
                let to_path = format!("{folder}/{}", d.path);
                let p = self.as_proposal(&text, Some(&d.uri), d.source_trust, &d.path)?;
                if self.offer(ctx, &d.domain, &to_path, &p, false)? {
                    r.proposed.push(format!("{}/{to_path}", d.domain));
                }
            }
            r.changed.push((rel, String::from_utf8_lossy(&text).into_owned()));
        }
        Ok(r)
    }

    /// What needs a person's attention, limited to what the caller can read (T4-06). What
    /// steers others or came from outside comes first. Each agent gets a few lines, so that
    /// one busy agent does not hide the rest; `all` shows every line.
    pub fn digest(&self, ctx: &CallerContext, all: bool) -> CpResult<Digest> {
        let now = self.now();
        let docs = self.store.query_slice(ctx, &SliceFilter::default(), now).map_err(store_error)?;
        let name = |d: &Document| format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path));
        let item = |d: &Document, why: String, command: String| DigestItem { what: name(d), why, command };
        let forks: BTreeSet<String> = self.store.concurrent().map_err(store_error)?.into_iter().map(|f| f.uri).collect();
        let today = now.to_string()[..10].to_owned();
        let updates = self.cfg.pack_updates_path.as_ref().map(|p| format!("{p}/"));
        let is_update = |d: &Document| updates.as_ref().is_some_and(|p| d.path.starts_with(p.as_str()));
        let requests = self.requests(ctx)?;
        let asked: BTreeSet<String> = requests.iter().map(|r| r.uri.to_string()).collect();
        // Where a text came from outside, what it hides matters as much as in a proposal.
        let noted = |d: &Document, why: &str| match self.hidden_note(ctx, d) {
            Ok(Some(h)) => format!("{why}, {h}"),
            _ => why.to_owned(),
        };
        let pick = |f: &dyn Fn(&Document) -> Option<DigestItem>| docs.iter().filter_map(f).collect::<Vec<_>>();
        let sections = vec![
            (
                "Requests waiting for your approval",
                requests
                    .into_iter()
                    .map(|r| DigestItem {
                        what: command_line(&r.command),
                        why: format!("by {}, risk {}: {}{}", r.by, r.risk, r.risk_why, if r.problem.is_some() { ", but it cannot be approved" } else { "" }),
                        command: format!("ord approve {}", r.uri),
                    })
                    .collect(),
            ),
            (
                "Conflicts to resolve",
                pick(&|d| forks.contains(&d.uri.to_string()).then(|| item(d, "changed in two places".into(), format!("ord diff {}", name(d))))),
            ),
            ("Rules, skills and accepted documents that changed this week", self.followed_changes(ctx)?),
            (
                "Proposals waiting for review",
                self.waiting(
                    ctx,
                    docs.iter().filter(|d| self.cfg.is_proposal_path(&d.path) && !is_update(d) && !asked.contains(&d.uri.to_string())).collect(),
                    all,
                )?,
            ),
            (
                "Untrusted text outside the inbox",
                pick(&|d| {
                    (d.source_trust == SourceTrust::UntrustedExternal
                        && d.tier != Tier::Session
                        && self.is_markdown(&d.path)
                        && !self.cfg.is_proposal_path(&d.path))
                    .then(|| item(d, noted(d, "came from outside"), format!("ord diff {}", name(d))))
                }),
            ),
            (
                "Updates from packs",
                pick(&|d| {
                    is_update(d).then(|| {
                        item(
                            d,
                            noted(d, "upstream changed a document that you customized"),
                            format!("ord promote {} --into <uri> --version {}", d.uri, d.current_version_id),
                        )
                    })
                }),
            ),
            (
                "Session notes that expire within 48 hours",
                pick(&|d| {
                    d.expires_at.filter(|t| t.0 - now.0 < 48 * 3_600_000 && !d.pinned).map(|t| item(d, format!("expires {t}"), format!("ord pin {}", d.uri)))
                }),
            ),
            (
                "Reviews that are overdue",
                pick(&|d| {
                    d.review_by
                        .as_ref()
                        .filter(|r| **r < today && d.status == DocStatus::Active)
                        .map(|r| item(d, format!("review was due {r}"), format!("ord lint {}", name(d))))
                }),
            ),
        ];
        Ok(Digest { sections: sections.into_iter().filter(|s| !s.1.is_empty()).map(|(t, items)| DigestSection { title: t.into(), items }).collect() })
    }

    /// Proposals for the digest, by urgency and then by agent.
    fn waiting(&self, ctx: &CallerContext, docs: Vec<&Document>, all: bool) -> CpResult<Vec<DigestItem>> {
        const EACH: usize = 5;
        let mut rows = Vec::new();
        for d in docs {
            let place = self.promotion_path(d, &d.doc_type, true).ok().map(|p| nfc::nfc_lower(&p));
            let steers = place.filter(|p| self.cfg.needs_attestation(p));
            rows.push((steers.is_none(), d.source_trust.rank(), &d.owner_id, d, steers));
        }
        rows.sort_by(|a, b| (a.0, a.1, a.2, &a.3.path).cmp(&(b.0, b.1, b.2, &b.3.path)));
        let (mut out, mut left) = (Vec::new(), std::collections::BTreeMap::<&String, usize>::new());
        let mut shown = std::collections::BTreeMap::<&String, usize>::new();
        for (_, _, by, d, steers) in rows {
            let n = shown.entry(by).or_default();
            *n += 1;
            if *n > EACH && !all {
                *left.entry(by).or_default() += 1;
                continue;
            }
            let mut why = format!("by {by}, {}", d.source_trust);
            if let Some(p) = &steers {
                why.push_str(&format!(", others would follow it as {p}"));
            }
            if let Some(h) = self.hidden_note(ctx, d)? {
                why.push_str(&format!(", {h}"));
            }
            // Without a version, the command shows the text first and then names the version.
            let last = if steers.is_some() && d.source_trust != SourceTrust::HumanAuthored {
                "--attest-trust".to_owned()
            } else {
                format!("--version {}", d.current_version_id)
            };
            out.push(DigestItem { what: views::full_path(d), why, command: format!("ord promote {} --to canonical {last}", d.uri) });
        }
        out.extend(left.into_iter().map(|(by, n)| DigestItem { what: format!("{n} more"), why: format!("by {by}"), command: "ord digest --all".into() }));
        Ok(out)
    }
}

/// The body and frontmatter of `new`, except for the fields that `keep` names, which come
/// from `old`. Order and comments stay those of `new`.
pub(crate) fn merge_text(old: &str, new: &str, keep: impl Fn(&str) -> bool) -> String {
    let head = |t: &str| t[..body_start(t)].trim_start_matches("---\n").trim_end_matches("---\n").to_owned();
    let written = |lines: &[&str]| lines.iter().map(|l| format!("{l}\n")).collect::<String>();
    let (old, theirs) = (head(old), head(new));
    let (lines, all) = (old.lines().collect::<Vec<_>>(), parse_mapping(&old).unwrap_or_default());
    let mut kept: Vec<(String, String)> = all.into_iter().filter(|e| keep(&e.key)).map(|e| (e.key, written(&lines[e.lines]))).collect();
    let lines: Vec<&str> = theirs.lines().collect();
    let (mut fm, mut at) = (String::new(), 0);
    for e in parse_mapping(&theirs).unwrap_or_default() {
        // Comments between two fields belong to neither.
        fm.push_str(&written(&lines[at.min(e.lines.start)..e.lines.start]));
        at = e.lines.end;
        if !keep(&e.key) {
            fm.push_str(&written(&lines[e.lines]));
        } else if let Some(i) = kept.iter().position(|f| f.0 == e.key) {
            fm.push_str(&kept.remove(i).1);
        }
    }
    fm.push_str(&written(&lines[at.min(lines.len())..]));
    fm.extend(kept.into_iter().map(|f| f.1));
    format!("---\n{fm}---\n{}", &new[body_start(new)..])
}

/// A pack's text with the address and the owner that the document has here.
fn as_stored(seed: &[u8], d: &Document) -> Result<Vec<u8>, HealError> {
    set_fields(seed, &[("uri", Some(d.uri.to_string())), ("owner", Some(write_scalar(&d.owner_id)))])
}

/// Fields that make up the content, for comparing two versions of a seed.
fn content_fields(t: &str) -> Vec<(String, Value)> {
    fields(t, |k| !IDENTITY.contains(&k) && !matches!(k, "type" | "model_policy"))
}

/// The fields of the frontmatter that have a value, without their order.
fn fields(t: &str, wanted: impl Fn(&str) -> bool) -> Vec<(String, Value)> {
    let fm = t[..body_start(t)].trim_start_matches("---\n").trim_end_matches("---\n");
    let mut v: Vec<_> = parse_mapping(fm).unwrap_or_default().into_iter().filter(|e| wanted(&e.key) && !e.value.is_null()).map(|e| (e.key, e.value)).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn migrate_text(text: &str, ops: &[MigrationOp]) -> Result<String, HealError> {
    let mut t = text.to_owned();
    for op in ops {
        let pair = |a: &String, b: &String| vec![(a.clone(), b.clone())];
        let (mut keys, mut headings, mut predicates) = (vec![], vec![], vec![]);
        match op {
            MigrationOp::RenameKey { from, to } => keys = pair(from, to),
            MigrationOp::RenameHeading { from, to } => headings = pair(from, to),
            MigrationOp::MapPredicate { from, to } => predicates = pair(from, to),
            MigrationOp::AddDefault { key, value } | MigrationOp::SetEnumValue { key, to: value, .. } => {
                let fm = t[..body_start(&t)].trim_start_matches("---\n").trim_end_matches("---\n").to_owned();
                let lines: Vec<&str> = fm.lines().collect();
                let parsed = parse_mapping(&fm).map_err(|e| HealError::MalformedFrontmatter { line: e.line + 2, message: e.message })?;
                let old = parsed.iter().find(|e| e.key == *key);
                let write = match (op, old) {
                    (MigrationOp::AddDefault { .. }, None) => true,
                    (MigrationOp::SetEnumValue { from, .. }, Some(e)) => e.value.scalar().as_ref() == Some(from),
                    _ => false,
                };
                if write {
                    let skip = old.map_or(0..0, |e| e.lines.clone());
                    let kept: String = lines.iter().enumerate().filter(|(i, _)| !skip.contains(i)).map(|(_, l)| format!("{l}\n")).collect();
                    t = format!("---\n{kept}{key}: {}\n---\n{}", write_scalar(value), &t[body_start(&t)..]);
                }
                continue;
            }
        }
        t = String::from_utf8_lossy(&rewrite(t.as_bytes(), &Rewrite { keys: &keys, headings: &headings, predicates: &predicates })?).into_owned();
    }
    debug_assert_eq!(peek_uri(t.as_bytes()), peek_uri(text.as_bytes()));
    Ok(t)
}
