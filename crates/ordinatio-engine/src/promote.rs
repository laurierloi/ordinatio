//! Promotion, conflict resolution and pinning.

use crate::commit::Promotion;
use crate::*;
use ordinatio_parser::set_fields;
use ordinatio_parser::yaml::write_scalar;
use ordinatio_policy::{Action, authorize, check_promotion, may_publish};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Keep the version that the file shows.
    Ours,
    /// Take the concurrent version; the id is needed when there are several.
    Theirs(Option<String>),
    /// Use this text, which combines them.
    Merged(Vec<u8>),
}

impl<B: Backend> Engine<B> {
    /// The live document at an address or path, if the caller may read it.
    pub fn find(&self, ctx: &CallerContext, what: &str) -> CpResult<Document> {
        let now = self.now();
        let d = match Uri::parse(what) {
            Some(u) => self.store.get_by_uri(ctx, &u, now).map_err(store_error)?.document(),
            None => {
                let w = what.strip_prefix("files/").unwrap_or(what);
                match w.split_once('/') {
                    Some((d, p)) => self.store.get_by_path(ctx, d, &nfc::nfc_lower(p), now).map_err(store_error)?,
                    None => None,
                }
            }
        };
        d.ok_or_else(|| ControlPlaneError {
            status: 404,
            error: ErrorPayload::new(
                "NotFound",
                format!("`{what}` was not found."),
                "No document that you can read has this address or path.",
                "Use a scr:// address, or a path such as <domain>/<folder>/<file>.md",
            )
            .boxed(),
        })
    }

    /// Refuses to go on while the visible file holds edits that are not stored.
    pub(crate) fn no_unsaved_edits(&self, d: &Document) -> CpResult<()> {
        let edited = B::has_unsaved_edits(self, d).map_err(store_error)?;
        if edited {
            return Err(unprocessable(
                "UnsavedEdits",
                format!("`{}` has edits that are not stored yet.", d.path),
                "This command works on the stored text.",
                "ord sync, then run the command again",
            ));
        }
        Ok(())
    }

    pub(crate) fn promote_document(&self, ctx: &CallerContext, q: &PromoteRequest) -> CpResult<PromoteResponse> {
        let now = self.now();
        let d = self.find(ctx, &q.uri.to_string())?;
        if d.current_version_id != q.base_version_id {
            return Err(stale(Some(&d.current_version_id)));
        }
        self.no_unsaved_edits(&d)?;
        if !self.is_markdown(&d.path) {
            return Err(unprocessable(
                "NotPromotable",
                "Only Markdown documents can be promoted.",
                "Assets follow the documents that use them.",
                "Promote the document instead",
            ));
        }
        let in_place = q.mode == PromoteMode::InPlace;
        if in_place && q.to_tier <= d.tier && q.to_type.is_none() && q.to_domain.is_none() && q.to_path.is_none() {
            return Err(unprocessable(
                "AlreadyThere",
                format!("`{}` already has the tier `{}`.", d.path, d.tier),
                "Promotion only raises a tier.",
                "Nothing needs to be done",
            ));
        }
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        // What is about to be created must be allowed at its target.
        let domain = q.to_domain.clone().unwrap_or_else(|| d.domain.clone());
        let doc_type = q.to_type.clone().unwrap_or_else(|| d.doc_type.clone());
        let mut target = d.clone();
        target.domain.clone_from(&domain);
        target.tier = q.to_tier;
        let action = if q.to_tier == Tier::Canonical { Action::Promote } else { Action::Write };
        if in_place {
            authorize(ctx, &d, &grants, if q.to_tier == Tier::Canonical { Action::Promote } else { Action::Write }, now).map_err(|e| denied(&e))?;
        }
        if !in_place {
            may_publish(ctx, &d).map_err(|e| denied(&e))?;
            target.visibility = Visibility::Shared;
        }
        authorize(ctx, &target, &grants, action, now).map_err(|e| denied(&e))?;

        let path = match &q.to_path {
            Some(p) => p.clone(),
            None => self.promotion_path(&d, &doc_type, in_place)?,
        };
        let attest = self.cfg.needs_attestation(&nfc::nfc_lower(&path));
        check_promotion(ctx, d.source_trust, attest, q.attest_trust).map_err(|e| denied(&e))?;
        let attested = attest && q.attest_trust && d.source_trust != SourceTrust::HumanAuthored;

        let ts = self.next_ts().map_err(store_error)?;
        let bytes = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        if d.has_conditionals && !ordinatio_policy::may_see_raw(ctx) {
            return Err(denied(&Denial::RawTextRequired));
        }
        let new_uri = if in_place { d.uri.relocated(&domain, &doc_type) } else { Uri::new(&domain, &doc_type, new_id(ts)) };
        let Some(new_uri) = new_uri else {
            return Err(unprocessable(
                "InvalidType",
                format!("`{doc_type}` or `{domain}` is not a valid name."),
                "Types and domains are lowercase names.",
                "Correct --type or --domain",
            ));
        };
        let trust = if attested { SourceTrust::HumanAuthored } else { d.source_trust };
        let mut fields = vec![
            ("uri", Some(new_uri.to_string())),
            ("type", Some(write_scalar(&doc_type))),
            ("domain", Some(write_scalar(&domain))),
            ("tier", Some(q.to_tier.to_string())),
            ("source_trust", Some(trust.to_string())),
        ];
        if q.to_tier > Tier::Session {
            fields.push(("ttl", None));
        }
        if !in_place {
            // The original's own sources stay reachable through the original.
            fields.push(("derived_from", Some(format!("[\"{}\"]", d.uri))));
            fields.push(("owner", Some(write_scalar(&ctx.principal_id))));
            fields.push(("visibility", Some(Visibility::Shared.to_string())));
        }
        let text = set_fields(&bytes, &fields).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))?;
        let by = attested.then(|| ctx.principal_id.clone());
        let opts = SaveOptions {
            promotion: Some(Promotion {
                from: d.uri.clone(),
                attested_by: by,
                // A copy of an imported text keeps the limits of the original (FR-35).
                upstream_acl_json: d.upstream_acl_json.clone(),
                reason: if domain != d.domain { AliasReason::DomainMove } else { AliasReason::Promotion },
            }),
            ..Default::default()
        };
        let base = in_place.then_some(d.current_version_id.as_str());
        let s = self.save(ctx, &domain, &path, &text, base, opts)?;
        if attested {
            let details = format!("{{\"from\":\"{}\",\"version\":\"{}\",\"was\":\"{}\"}}", d.uri, s.response.version_id, d.source_trust);
            self.store
                .record_audit(
                    ctx,
                    &AuditEntry {
                        actor: &ctx.principal_id,
                        act_as: ctx.act_chain.last().map(String::as_str),
                        action: "trust_attestation",
                        target: Some(&new_uri.to_string()),
                        domain: Some(&domain),
                        details: &details,
                        at: ts,
                    },
                )
                .map_err(store_error)?;
        }
        Ok(PromoteResponse {
            seq: s.response.seq,
            aliased_from: (in_place && new_uri != d.uri).then_some(d.uri),
            uri: new_uri,
            version_id: s.response.version_id,
            warnings: Some(s.response.warnings),
        })
    }

    /// Where a promoted document goes when no path is given.
    pub(crate) fn promotion_path(&self, d: &Document, doc_type: &str, in_place: bool) -> CpResult<String> {
        let shown = d.display_path.as_deref().unwrap_or(&d.path);
        let name = shown.rsplit('/').next().unwrap_or(shown);
        let slug = author::slugify(name.rsplit_once('.').map_or(name, |x| x.0));
        let leaves = self.cfg.is_proposal_path(&d.path) || doc_type != d.doc_type || !in_place;
        if !leaves {
            return Ok(shown.to_owned());
        }
        let t = self.cfg.templates.get(doc_type);
        let by_project = t.and_then(|t| t.default_path.as_ref()).zip(d.project.as_ref()).map(|(p, x)| p.replace("{{project}}", x));
        let plain = t.and_then(|t| t.default_domain_path.clone()).or_else(|| t.and_then(|t| t.default_path.clone()).filter(|p| !p.contains("{{project}}")));
        match by_project.or(plain) {
            Some(p) => {
                // With a path such as `x/{{slug}}/MAIN.md`, the folder carries the name.
                let folder = p.split_once("{{slug}}/").filter(|(_, f)| f.eq_ignore_ascii_case(name)).and_then(|_| shown.rsplit('/').nth(1));
                Ok(p.replace("{{slug}}", &folder.map_or(slug, author::slugify)))
            }
            None => Err(unprocessable(
                "PathNeeded",
                format!("There is no default folder for the type `{doc_type}`."),
                "Its template sets no path.",
                "Run the promotion again with --path <folder>/<file>.md",
            )),
        }
    }
}

/// Concurrent versions exist only between machines that work apart.
impl Engine {
    /// Settles all concurrent versions of a document with one new version (T4-04).
    pub fn resolve(&self, ctx: &CallerContext, what: &str, how: Resolution) -> CpResult<CommitResponse> {
        let _l = self.lock().map_err(store_error)?;
        let d = self.find(ctx, what)?;
        let uri = d.uri.to_string();
        let forks: Vec<Fork> = self.store.forks().map_err(store_error)?.into_iter().filter(|f| f.uri == uri).collect();
        if forks.is_empty() {
            return Err(unprocessable("NoConflict", format!("`{}` has no conflict.", d.path), "All its versions are in one line.", "Nothing needs to be done"));
        }
        let get = |sha: &str| self.blobs.get(sha).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error);
        let bytes = match how {
            Resolution::Ours => get(&d.blob_sha256)?,
            Resolution::Merged(b) => b,
            Resolution::Theirs(v) => {
                let hit = match &v {
                    Some(v) => forks.iter().find(|f| f.version_id == *v),
                    None if forks.len() == 1 => forks.first(),
                    None => None,
                };
                let Some(f) = hit else {
                    let list: Vec<_> = forks.iter().map(|f| format!("{} (by {})", f.version_id, f.author_id)).collect();
                    return Err(unprocessable(
                        "ChooseVersion",
                        format!("`{}` has {} concurrent versions.", d.path, forks.len()),
                        format!("They are: {}.", list.join(", ")),
                        format!("ord resolve {what} --theirs --version <id>"),
                    ));
                };
                let b = get(&f.blob_sha256)?;
                // The other side may have been stored before a promotion.
                set_fields(
                    &b,
                    &[("uri", Some(uri.clone())), ("type", Some(d.doc_type.clone())), ("domain", Some(d.domain.clone())), ("tier", Some(d.tier.to_string()))],
                )
                .unwrap_or(b)
            }
        };
        let file = self.store.mirror_of(&uri).map_err(store_error)?.map(|(f, _)| self.files_dir().join(f));
        // Whatever the file holds now is either the text being saved or a stored version.
        let on_disk = file.as_ref().and_then(|f| fs::read(f).ok());
        let settled = on_disk.as_ref().is_none_or(|b| *b == bytes || sha256::sha256_hex(b) == d.blob_sha256);
        if !settled {
            return Err(unprocessable(
                "UnsavedEdits",
                format!("`{}` has edits that are not stored yet.", d.path),
                "Resolving now could discard them.",
                format!("Run `ord sync`, or keep them with: ord resolve {what} --merged"),
            ));
        }
        let shown = d.display_path.clone().unwrap_or_else(|| d.path.clone());
        let opts = SaveOptions { merges: forks.into_iter().map(|f| f.version_id).collect(), ..Default::default() };
        let r = self.save(ctx, &d.domain, &shown, &bytes, Some(&d.current_version_id), opts)?;
        if let (Some(f), Some(b)) = (file, on_disk) {
            self.show(&uri, None, Some(&(f, sha256::sha256_hex(&b)))).map_err(store_error)?;
        }
        self.clear_conflict_notes(&d).map_err(store_error)?;
        Ok(r.response)
    }

    fn clear_conflict_notes(&self, d: &Document) -> StoreResult<()> {
        let rel = format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path));
        let probe = ignore::conflict_name(&rel, "x", 1);
        let prefix = probe.strip_suffix("x.md").unwrap_or(&probe);
        let (dir, start) = prefix.rsplit_once('/').unwrap_or(("", prefix));
        for e in fs::read_dir(self.files_dir().join(dir)).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(start) && fs::read_to_string(e.path()).is_ok_and(|t| t.starts_with("<!-- ordinatio:sidecar")) {
                fs::remove_file(e.path())?;
            }
        }
        Ok(())
    }
}

impl<B: Backend> Engine<B> {
    /// Pins or unpins a document against expiry.
    pub fn pin(&self, ctx: &CallerContext, what: &str, on: bool) -> CpResult<CommitResponse> {
        let _l = self.lock().map_err(store_error)?;
        let d = self.find(ctx, what)?;
        self.no_unsaved_edits(&d)?;
        if !self.is_markdown(&d.path) {
            return Err(unprocessable(
                "NotPinnable",
                "Only Markdown documents can be pinned.",
                "A file without frontmatter has its settings in a description beside it.",
                format!("Write `pinned: true` into `{}.meta.yaml`", d.path),
            ));
        }
        let b = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        let t = set_fields(&b, &[("pinned", on.then(|| "true".to_owned()))]).map_err(|e| ControlPlaneError::unprocessable(e.payload(&d.path)))?;
        let shown = d.display_path.clone().unwrap_or_else(|| d.path.clone());
        Ok(self.save(ctx, &d.domain, &shown, &t, Some(&d.current_version_id), SaveOptions::default())?.response)
    }

    /// Whether the caller may erase a document now.
    pub(crate) fn may_purge(&self, ctx: &CallerContext, d: &Document) -> CpResult<()> {
        let mut seen = d.clone();
        seen.deleted_at = None;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, &seen, &grants, Action::HardDelete, self.now()).map_err(|e| denied(&e))?;
        if d.legal_hold {
            return Err(unprocessable(
                "LegalHold",
                format!("`{}` was not erased.", d.path),
                "It is on legal hold.",
                format!("When the hold may end: ord hold {} --off", d.uri),
            ));
        }
        Ok(())
    }

    /// Who may put a legal hold on a document, and the entry for the log.
    pub(crate) fn may_hold(&self, ctx: &CallerContext, what: &str) -> CpResult<Document> {
        let d = self.find(ctx, what)?;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, &d, &grants, Action::HardDelete, self.now()).map_err(|e| denied(&e))?;
        Ok(d)
    }

    pub(crate) fn hold_entry<'a>(ctx: &'a CallerContext, uri: &'a str, domain: &'a str, on: bool, at: Timestamp) -> AuditEntry<'a> {
        AuditEntry {
            actor: &ctx.principal_id,
            act_as: ctx.act_chain.last().map(String::as_str),
            action: "legal_hold",
            target: Some(uri),
            domain: Some(domain),
            details: if on { "{\"on\":true}" } else { "{\"on\":false}" },
            at,
        }
    }
}

impl Engine {
    /// A document under legal hold does not expire and cannot be erased.
    pub fn hold(&self, ctx: &CallerContext, what: &str, on: bool) -> CpResult<Uri> {
        let _l = self.lock().map_err(store_error)?;
        let d = self.may_hold(ctx, what)?;
        if d.legal_hold != on {
            let ts = self.next_ts().map_err(store_error)?;
            let mut r = self.record_from_document(ctx, &d, ts).map_err(store_error)?;
            (r.legal_hold, r.access_only) = (on, true);
            let b = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
            self.write(ctx, &r, None, &b, Some(&d), false, None).map_err(store_error)?;
            let uri = d.uri.to_string();
            self.store.record_audit(ctx, &Self::hold_entry(ctx, &uri, &d.domain, on, ts)).map_err(store_error)?;
        }
        Ok(d.uri)
    }
}
