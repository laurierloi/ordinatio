//! `<file>.meta.yaml`: what is known about a file that cannot carry frontmatter itself
//! (T3-01). It holds the frontmatter of the file it describes. Its settings apply to that
//! file, and it is always as visible as that file.

use crate::commit::body_start;
use crate::commit::change;
use crate::share::access_text;
use crate::*;
use ordinatio_parser::{CoreFrontmatter, peek, peek_uri, set_fields};
use ordinatio_policy::{Action, Denial, authorize, check_metadata_change};
use ordinatio_protocol::{ControlPlaneError, CpResult};

pub(crate) const SUFFIX: &str = ".meta.yaml";

/// As the frontmatter of an empty document, so that everything that reads those works.
pub(crate) fn wrap(b: &[u8]) -> Vec<u8> {
    let t = b.strip_prefix("\u{feff}".as_bytes()).unwrap_or(b);
    let t = t.strip_prefix(b"---\n").or_else(|| t.strip_prefix(b"---\r\n")).unwrap_or(t);
    let end: &[u8] = if t.is_empty() || t.ends_with(b"\n") { b"---\n" } else { b"\n---\n" };
    [b"---\n", t, end].concat()
}

pub(crate) fn unwrap(b: &[u8]) -> Vec<u8> {
    let t = b.strip_prefix(b"---\n").unwrap_or(b);
    t.strip_suffix(b"---\n").unwrap_or(t).to_vec()
}

pub(crate) struct Described {
    /// The record of the description.
    pub rec: UpsertRecord,
    pub text: Vec<u8>,
    /// The described file with its new settings, if they differ.
    pub asset: Option<(Document, UpsertRecord)>,
    /// Why the file is trusted less than its description says.
    pub lowered: Option<ErrorPayload>,
}

impl<B: Backend> Engine<B> {
    /// The path of the file that a `.meta.yaml` describes.
    pub(crate) fn described(&self, path: &str) -> Option<String> {
        let p = path.strip_suffix(SUFFIX).filter(|p| !p.is_empty() && !p.ends_with('/'))?;
        self.is_asset(p).then(|| p.to_owned())
    }

    pub(crate) fn is_asset(&self, path: &str) -> bool {
        !path.ends_with(SUFFIX) && (self.cfg.is_passthrough(path) || self.cfg.assets.allow_inline_text_types.iter().any(|x| path.ends_with(x.as_str())))
    }

    fn describe_error(path: &str, why: String) -> ControlPlaneError {
        ControlPlaneError::unprocessable(ErrorPayload::new(
            "BadDescription",
            format!("`{path}` was not saved."),
            why,
            "Write one setting per line, for example `visibility: private` and `tags: [plan]`",
        ))
    }

    fn heal_description(
        &self,
        domain: &str,
        path: &str,
        asset: &str,
        wrapped: &[u8],
        uri: Option<&Uri>,
        at: Timestamp,
    ) -> CpResult<ordinatio_parser::HealResult> {
        if std::str::from_utf8(wrapped).map_or(true, |t| body_start(t) != t.len()) {
            return Err(Self::describe_error(path, "It must be a list of settings in YAML and nothing else.".into()));
        }
        let project = self.project_of(asset);
        let at = HealAt {
            path: asset,
            display_path: None,
            domain,
            project: project.as_deref(),
            caller_id: "",
            caller_kind: PrincipalKind::Human,
            existing: uri,
            minted: new_id(at),
        };
        self.heal(wrapped, &at).map_err(|e| ControlPlaneError::unprocessable(e.payload(path)))
    }

    /// Checks a description without saving it, and says how far it trusts its file.
    pub(crate) fn check_description(&self, domain: &str, path: &str, asset: &str, bytes: &[u8]) -> CpResult<SourceTrust> {
        self.heal_description(domain, path, asset, &wrap(bytes), None, self.now()).map(|h| h.document.frontmatter.source_trust)
    }

    /// Works out what a description says, and what it changes about its file.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn describe(
        &self,
        ctx: &CallerContext,
        domain: &str,
        path: &str,
        asset: &str,
        bytes: &[u8],
        existing: Option<&Document>,
        started: Option<&[u8]>,
        minted: Ulid,
        ts: Timestamp,
    ) -> CpResult<Described> {
        let now = self.now();
        let mut text = wrap(bytes);
        // This also refuses what cannot be read, before anything else looks at it.
        self.heal_description(domain, path, asset, &text, None, ts)?;
        let started = started.map(wrap);
        let owner = existing.map_or(&ctx.principal_id, |e| &e.owner_id);
        let file = match self.store.held_by(ctx, domain, asset, owner).map_err(store_error)? {
            None if existing.is_none() => self.store.holder(ctx, domain, asset).map_err(store_error)?.filter(|d| d.deleted_at.is_none()),
            own => own.filter(|d| d.deleted_at.is_none()),
        };
        let grants = match &file {
            Some(d) => {
                let g = self.store.grants(ctx, &d.uri).map_err(store_error)?;
                authorize(ctx, d, &g, Action::Read, now).map_err(|_| hidden())?;
                authorize(ctx, d, &g, Action::Write, now).map_err(|d| denied(&d))?;
                if existing.is_none() && d.owner_id != ctx.principal_id {
                    return Err(ControlPlaneError {
                        status: 403,
                        error: ErrorPayload::new(
                            "NotYours",
                            format!("`{path}` was not saved."),
                            format!(
                                "`{asset}` belongs to `{}`. Its first description comes from there; after that, everyone with write access can edit it.",
                                d.owner_id
                            ),
                            "Ask the owner to add one",
                        )
                        .boxed(),
                    });
                }
                g
            }
            None => vec![],
        };
        let mut cur = match &file {
            Some(d) => self.record_from_document(ctx, d, ts).map_err(store_error)?,
            None => {
                // The description came first. The file gets the address given here.
                let mut r = self.asset_record(ctx, domain, asset, None, new_id(ts), ts)?;
                r.owner_id = existing.map_or_else(|| ctx.principal_id.clone(), |e| e.owner_id.clone());
                if let Some(e) = existing {
                    (r.model_policy, r.no_dream, r.source_trust) = (e.model_policy, e.no_dream, e.source_trust);
                    (r.pinned, r.expires_at) = (e.pinned, e.expires_at);
                }
                if let Some(u) = peek_uri(&text).filter(|u| u.domain() == domain && u.doc_type() == r.doc_type) {
                    r.uri = u;
                }
                r
            }
        };

        // Of two decisions about who may see them, the later one counts.
        if let Some(e) = existing {
            let decided = self.store.decided_at(e.uri.ulid()).map_err(store_error)?;
            if file.is_none() || decided > cur.access_at {
                cur.visibility = e.visibility;
                cur.grants = self.store.grants(ctx, &e.uri).map_err(store_error)?;
                cur.shares = self.store.share_state(ctx, &e.uri).map_err(store_error)?;
                cur.access_at = decided;
            }
        }
        let was = cur.document();

        // A line that is missing, or as old as the version the edit began with, is not a
        // wish: the file may have been changed or shared in another way since.
        let same = |k: &str| {
            let new = peek(&text, k);
            new.is_none() || (started.is_some() && new == started.as_deref().and_then(|s| peek(s, k)))
        };
        let mut set: Vec<(&'static str, Option<String>)> = vec![
            ("uri", Some(cur.uri.to_string())),
            ("type", Some(cur.doc_type.clone())),
            ("domain", Some(domain.to_owned())),
            ("project", cur.project.clone()),
            ("tier", Some(cur.tier.to_string())),
            ("owner", Some(cur.owner_id.clone())),
        ];
        let (ttl_changed, access_changed) = (!same("ttl"), !same("visibility"));
        for (k, v) in
            [("visibility", cur.visibility.to_string()), ("model_policy", cur.model_policy.to_string()), ("source_trust", cur.source_trust.to_string())]
        {
            if same(k) {
                set.push((k, Some(v)));
            }
        }
        for (k, v) in [("no_dream", cur.no_dream), ("pinned", cur.pinned), ("owner_agents_allowed", cur.owner_agents_allowed)] {
            if same(k) && (v || peek(&text, k).is_some()) {
                set.push((k, Some(v.to_string())));
            }
        }
        text = set_fields(&text, &set).map_err(|e| ControlPlaneError::unprocessable(e.payload(path)))?;
        let mut h = self.heal_description(domain, path, asset, &text, Some(&cur.uri), ts)?;
        let mut lowered = None;
        if let Some((trust, why)) = self.source_ceiling(ctx, &h.document.frontmatter)? {
            h.document.frontmatter.source_trust = trust;
            h.normalized_bytes =
                set_fields(&h.normalized_bytes, &[("source_trust", Some(trust.to_string()))]).map_err(|e| ControlPlaneError::unprocessable(e.payload(path)))?;
            lowered = Some(why);
        }
        let f = &h.document.frontmatter;
        apply(&mut cur, f);
        if ttl_changed {
            cur.expires_at = f.ttl_days.map(|d| ts.plus_days(d));
        }
        if file.is_none() && existing.is_none() {
            if access_changed {
                cur.access_at = Some(ts);
            }
        } else {
            let line = format!("---\nvisibility: {}\n---\n", cur.visibility);
            self.keep_access(ctx, &mut cur, &was, line.as_bytes(), None, ts);
        }
        check_metadata_change(ctx, file.as_ref().map(change).as_ref(), &change(&cur.document())).map_err(|d| denied(&d))?;
        if file.is_none() {
            authorize(ctx, &cur.document(), &cur.grants, Action::Write, now).map_err(|d: Denial| denied(&d))?;
        }
        let mut text = h.normalized_bytes;
        if let Some(t) = access_text(&text, cur.visibility, &cur.shares)? {
            text = t;
        }

        let uri = match existing {
            Some(e) => e.uri.clone(),
            None => Uri::new(domain, &cur.doc_type, minted).ok_or_else(hidden)?,
        };
        let at = Timestamp(ts.0 + 1);
        let rec = UpsertRecord {
            event_id: new_id(at).to_string(),
            ts: at,
            uri,
            mime_type: None,
            deleted_at: None,
            parent_version_id: None,
            origin_pack: None,
            origin_sha256: None,
            ..cur.clone()
        };
        let rec = UpsertRecord { version_id: self.base_record(ctx, rec.uri.clone(), at).version_id, ..rec };
        let asset = file.filter(|d| self.settings_differ(d, &cur) || grants != cur.grants).map(|d| (d, cur));
        Ok(Described { rec, text: unwrap(&text), asset, lowered })
    }

    fn settings_differ(&self, d: &Document, r: &UpsertRecord) -> bool {
        let n = r.document();
        let all = |d: &Document| {
            let a = (d.visibility, d.model_policy, d.no_dream, d.source_trust, d.pinned, d.owner_agents_allowed, d.status);
            (a, d.superseded_by.clone(), d.review_by.clone(), d.last_verified_at.clone(), d.expires_at)
        };
        all(d) != all(&n)
    }

    /// Settings for a new file whose description was there first.
    pub(crate) fn settle_new_asset(&self, ctx: &CallerContext, domain: &str, path: &str, r: &mut UpsertRecord) -> CpResult<()> {
        let at = format!("{path}{SUFFIX}");
        let own = self.store.held_by(ctx, domain, &at, &r.owner_id).map_err(store_error)?;
        let Some(d) = own.filter(|d| d.deleted_at.is_none()) else { return Ok(()) };
        let Some(b) = self.blobs.get(&d.blob_sha256).map_err(store_error)? else { return Ok(()) };
        let Ok(h) = self.heal_description(domain, &at, path, &wrap(&b), None, r.ts) else { return Ok(()) };
        let f = h.document.frontmatter;
        apply(r, &f);
        // Who may see it was decided for both.
        r.visibility = d.visibility;
        r.grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        r.shares = self.store.share_state(ctx, &d.uri).map_err(store_error)?;
        r.access_at = self.store.decided_at(d.uri.ulid()).map_err(store_error)?;
        r.expires_at = d.expires_at;
        if f.uri.doc_type() == r.doc_type && f.uri.domain() == domain && self.store.any(ctx, &f.uri.to_string()).map_err(store_error)?.is_none() {
            r.uri = f.uri;
        }
        Ok(())
    }

    /// The description of a file, if both have the same owner.
    pub(crate) fn description_of(&self, ctx: &CallerContext, d: &Document) -> StoreResult<Option<Document>> {
        if !self.is_asset(&d.path) {
            return Ok(None);
        }
        Ok(self.store.held_by(ctx, &d.domain, &format!("{}{SUFFIX}", d.path), &d.owner_id)?.filter(|s| s.deleted_at.is_none()))
    }

    /// A file for its description, and any other document for itself.
    pub(crate) fn subject_of(&self, ctx: &CallerContext, d: Document) -> StoreResult<Document> {
        let Some(p) = self.described(&d.path) else { return Ok(d) };
        let a = self.store.held_by(ctx, &d.domain, &p, &d.owner_id)?.filter(|a| a.deleted_at.is_none());
        Ok(a.unwrap_or(d))
    }

    /// A description with new lines about who may see the file.
    pub(crate) fn description_access(bytes: &[u8], v: Visibility, shares: &[Share]) -> CpResult<Option<Vec<u8>>> {
        Ok(access_text(&wrap(bytes), v, shares)?.map(|t| unwrap(&t)))
    }

    /// Links, relations and search words. Statements are about the file.
    pub(crate) fn derive_description(&self, r: &UpsertRecord, asset: &str, bytes: &[u8]) -> Derived {
        let Ok(h) = self.heal_description(&r.domain, &r.path, asset, &wrap(bytes), None, r.ts) else { return Derived::default() };
        let name = asset.rsplit('/').next().unwrap_or(asset);
        let title = peek(&wrap(bytes), "title").and_then(|v| v.scalar()).unwrap_or_else(|| name.to_owned());
        let quads = h.document.quads.into_iter().map(|q| RdfQuad { source_uri: r.uri.clone(), ..q }).collect();
        Derived {
            quads,
            fts_unconditional_text: Some(format!("{title}\n{name}\n{}", name.replace(['-', '_', '.'], " "))),
            title,
            tags: h.document.frontmatter.tags.join(" "),
            ..Derived::default()
        }
    }
}

fn apply(r: &mut UpsertRecord, f: &CoreFrontmatter) {
    (r.visibility, r.model_policy, r.no_dream, r.source_trust) = (f.visibility, f.model_policy, f.no_dream, f.source_trust);
    (r.pinned, r.owner_agents_allowed, r.status) = (f.pinned, f.owner_agents_allowed, f.status);
    r.superseded_by.clone_from(&f.superseded_by);
    r.review_by.clone_from(&f.review_by);
    r.last_verified_at.clone_from(&f.last_verified_at);
}

impl Engine {
    /// Brings files and their descriptions together that were made on two machines, or
    /// changed there at the same time. The later decision about who may see them counts
    /// for both; every other setting is what the description says.
    pub(crate) fn refresh_descriptions(&self, ctx: &CallerContext) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        for s in self.store.all_documents()? {
            if s.deleted_at.is_some() || self.described(&s.path).is_none() {
                continue;
            }
            let a = self.subject_of(ctx, s.clone())?;
            if a.uri == s.uri || !self.blobs.exists(&s.blob_sha256) || !self.blobs.exists(&a.blob_sha256) {
                continue;
            }
            let shares = [self.store.share_state(ctx, &a.uri)?, self.store.share_state(ctx, &s.uri)?];
            let differ = a.visibility != s.visibility || Share::labels(&shares[0]) != Share::labels(&shares[1]);
            let when = [self.store.decided_at(a.uri.ulid())?, self.store.decided_at(s.uri.ulid())?];
            let settings = |d: &Document| {
                let a = (d.model_policy, d.no_dream, d.source_trust, d.pinned, d.owner_agents_allowed, d.status);
                (a, d.superseded_by.clone(), d.review_by.clone(), d.last_verified_at.clone())
            };
            let [of_file, of_text] = shares;
            if differ && when[0] > when[1] {
                let ts = self.next_ts()?;
                let grants = self.store.grants(ctx, &a.uri)?;
                self.write_access(ctx, &s, None, a.visibility, grants, of_file, when[0].unwrap_or(ts), ts)?;
                out.push(format!("{}/{}", s.domain, s.path));
            }
            let from_text = differ && when[0] <= when[1];
            if from_text || settings(&a) != settings(&s) {
                let ts = self.next_ts()?;
                let mut r = self.record_from_document(ctx, &a, ts)?;
                (r.model_policy, r.no_dream, r.source_trust, r.pinned) = (s.model_policy, s.no_dream, s.source_trust, s.pinned);
                (r.owner_agents_allowed, r.status) = (s.owner_agents_allowed, s.status);
                (r.superseded_by, r.review_by, r.last_verified_at) = (s.superseded_by.clone(), s.review_by.clone(), s.last_verified_at.clone());
                if from_text {
                    (r.visibility, r.grants, r.shares) = (s.visibility, self.store.grants(ctx, &s.uri)?, of_text);
                    r.access_at = when[1];
                }
                r.access_only = true;
                let bytes = self.blobs.get(&a.blob_sha256)?.ok_or(StoreError::NotFound)?;
                self.write(ctx, &r, None, &bytes, Some(&a), false, None)?;
                out.push(format!("{}/{}", a.domain, a.path));
            }
        }
        Ok(out)
    }
}
