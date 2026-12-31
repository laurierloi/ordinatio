//! Sharing: who may see a document, how that shows in its text, and how it is undone.
//!
//! The `shares` of a version are the record of every share: with whom, by whom, when,
//! and through which recursive share. `visibility`, the grants and the `shared_with`
//! line in the file all follow from them.

use crate::*;
use ordinatio_parser::{peek, set_fields};
use ordinatio_policy::{Action, Finding as SecretFinding, authorize, may_share, scan_secret_bytes};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grantee {
    pub with: ShareWith,
    pub id: String,
}

json_struct! {
    pub struct ShareItem {
        pub uri: Uri,
        pub path: String,
        pub visibility: Visibility,
        /// Everyone the document is shared with after the change.
        pub shared_with: Vec<String>,
    }
}
json_struct! {
    pub struct Skipped { pub path: String, pub error: ErrorPayload }
}
json_struct! {
    #[derive(Default)]
    pub struct ShareReport {
        pub changed: Vec<ShareItem>,
        /// Documents that were already as asked.
        pub unchanged: Vec<String>,
        /// Documents that were left out, and why.
        pub skipped: Vec<Skipped>,
        /// After revoking a recursive share: documents that are still shared for other reasons.
        pub still_shared: Vec<ShareItem>,
        /// Documents that were shared through this one and still are.
        pub dependents: u32,
        pub warnings: Vec<ErrorPayload>,
    }
}
json_struct! {
    pub struct SharedDocument {
        pub item: ShareItem,
        /// Empty when the document is shared by its text or its folder's default alone.
        pub shares: Vec<Share>,
    }
}

/// Brings `visibility` and `shared_with` in a text in line with the shares.
pub(crate) fn access_text(bytes: &[u8], visibility: Visibility, shares: &[Share]) -> CpResult<Option<Vec<u8>>> {
    let labels = Share::labels(shares);
    let list = peek(bytes, "shared_with");
    let same_list = list.as_ref().map_or(labels.is_empty(), |v| !labels.is_empty() && v.scalars() == labels);
    let same_state = peek(bytes, "visibility").and_then(|v| v.scalar()).as_deref() == Some(&visibility.to_string());
    if same_list && same_state {
        return Ok(None);
    }
    let quoted: Vec<String> = labels.iter().map(|l| json::Json::Str(l.clone()).to_string()).collect();
    let line = (!labels.is_empty()).then(|| format!("[{}]", quoted.join(", ")));
    // Written anew, since the old value may span several lines.
    let bare = set_fields(bytes, &[("shared_with", None)]).map_err(|e| ControlPlaneError::unprocessable(e.payload("")))?;
    let mut fields = vec![("visibility", Some(visibility.to_string()))];
    fields.extend(line.map(|l| ("shared_with", Some(l))));
    set_fields(&bare, &fields).map(Some).map_err(|e| ControlPlaneError::unprocessable(e.payload("")))
}

fn item(d: &Document, visibility: Visibility, shares: &[Share]) -> ShareItem {
    let mut shared_with = Share::labels(shares);
    if shared_with.is_empty() && visibility == Visibility::Shared {
        shared_with.push("everyone".into());
    }
    ShareItem { uri: d.uri.clone(), path: shown(d), visibility, shared_with }
}

fn shown(d: &Document) -> String {
    format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path))
}

pub(crate) fn readers_of(d: &Document, visibility: Visibility, who: &[String]) -> String {
    match visibility {
        _ if !who.is_empty() => who.join(", "),
        Visibility::Shared => "everyone".into(),
        _ if d.owner_agents_allowed => format!("{} and their own agents", d.owner_id),
        _ => format!("nobody but {}", d.owner_id),
    }
}

/// Names what a file's description says now, also if there is none.
pub(crate) fn version_of(about: Option<&Document>) -> &str {
    about.map_or("none", |s| &s.current_version_id)
}

fn newest(version: Option<&str>, docs: &[Document]) -> CpResult<()> {
    match docs.iter().find(|d| version.is_some_and(|v| v != d.current_version_id)) {
        Some(d) => Err(stale(Some(&d.current_version_id))),
        None => Ok(()),
    }
}

/// Whether `now` names the same reader, with at least the same rights.
fn same_or_more(s: &Share, now: &[Share]) -> bool {
    now.iter().any(|n| n.with == s.with && n.id == s.id && (n.can_write || !s.can_write))
}

/// Whether `now` gives all that `s` does. What everyone may read, each person and group may read.
fn allowed(s: &Share, now: &[Share]) -> bool {
    let all_read = !s.can_write && s.with != ShareWith::Link && now.iter().any(|n| n.with == ShareWith::Everyone);
    all_read || same_or_more(s, now)
}

fn not_yours(d: &Document, e: &Denial) -> ErrorPayload {
    let fix = if *e == Denial::HumanRequired { "Agents cannot share. Ask the owner to do it" } else { "Ask the owner to share it" };
    ErrorPayload::new("NotYours", format!("`{}` was not changed.", shown(d)), format!("It belongs to `{}`, who decides who sees it.", d.owner_id), fix)
}

impl<B: Backend> Engine<B> {
    /// `everyone`, `group:<name>`, or the name of a person or agent.
    pub fn grantee(&self, s: &str) -> CpResult<Grantee> {
        if self.cfg.principals.contains_key(s) {
            return Ok(Grantee { with: ShareWith::Principal, id: s.to_owned() });
        }
        if s == "everyone" {
            return Ok(Grantee { with: ShareWith::Everyone, id: "*".into() });
        }
        let groups: BTreeSet<&String> = self.cfg.principals.values().flat_map(|p| &p.groups).collect();
        if let Some(g) = s.strip_prefix("group:")
            && groups.contains(&g.to_owned())
        {
            return Ok(Grantee { with: ShareWith::Group, id: g.to_owned() });
        }
        if s == "link" {
            return Ok(Grantee { with: ShareWith::Link, id: "*".into() });
        }
        let names: Vec<String> =
            ["everyone".to_owned()].into_iter().chain(self.cfg.principals.keys().cloned()).chain(groups.iter().map(|g| format!("group:{g}"))).collect();
        Err(unprocessable(
            "UnknownGrantee",
            format!("`{s}` is not known in this instance."),
            "Documents can be shared with the people, agents and groups under `identities/`.",
            format!("Use one of: {}", names.join(", ")),
        ))
    }

    /// Who can read a document now, in words.
    pub(crate) fn readers(&self, ctx: &CallerContext, d: &Document) -> StoreResult<String> {
        Ok(readers_of(d, d.visibility, &Share::labels(&self.shares_now(ctx, d)?)))
    }

    /// The shares of a document. Visibility and grants from before shares were recorded
    /// count as direct shares, so that they can be revoked one by one as well.
    fn shares_now(&self, ctx: &CallerContext, d: &Document) -> StoreResult<Vec<Share>> {
        let mut out = self.store.share_state(ctx, &d.uri)?;
        let (visibility, known) = Share::effect(&out);
        let old = |with, id: &str, can_write| Share {
            with,
            id: id.to_owned(),
            can_write,
            via: String::new(),
            shared_by: d.owner_id.clone(),
            shared_at: d.updated_at,
        };
        if d.visibility == Visibility::Shared && visibility != Visibility::Shared {
            out.push(old(ShareWith::Everyone, "*", false));
        }
        if d.visibility != Visibility::Private {
            for g in self.store.grants(ctx, &d.uri)?.iter().filter(|g| !known.contains(g)) {
                let with = if g.grantee_kind == GranteeKind::Group { ShareWith::Group } else { ShareWith::Principal };
                out.push(old(with, &g.grantee_id, g.can_write));
            }
        }
        Ok(out)
    }

    /// Adds a version that changes only who may see the document. Its text was checked
    /// when it was stored, so nothing in it can stand in the way of a revocation.
    /// A description says as much about a file as the file itself, so both change together.
    fn set_access(&self, ctx: &CallerContext, d: &Document, shares: Vec<Share>, about: Option<(&Document, Vec<Share>)>) -> CpResult<()> {
        (|| {
            let ts = self.next_ts()?;
            let part = |d: &Document, shares: Vec<Share>, at: Timestamp| {
                let (visibility, grants) = Share::effect(&shares);
                self.access_record(ctx, d, visibility, grants, shares, ts, at)
            };
            let Some((s, of_text)) = about else {
                let (r, b) = part(d, shares, ts)?;
                return self.write(ctx, &r, None, &b, Some(d), false, None);
            };
            let ((r, b), (file, bytes)) = (part(s, of_text, ts)?, part(d, shares, Timestamp(ts.0 + 1))?);
            let first = Change::Save { rec: &r, alias: None, bytes: &b, before: Some(s), concurrent: false, disk: None };
            B::persist_both(self, ctx, first, Change::Save { rec: &file, alias: None, bytes: &bytes, before: Some(d), concurrent: false, disk: None })
        })()
        .map(|_| ())
        .map_err(store_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_access(
        &self,
        ctx: &CallerContext,
        d: &Document,
        visibility: Visibility,
        grants: Vec<DocumentGrant>,
        shares: Vec<Share>,
        decided: Timestamp,
        ts: Timestamp,
    ) -> StoreResult<()> {
        let (r, bytes) = self.access_record(ctx, d, visibility, grants, shares, decided, ts)?;
        self.write(ctx, &r, None, &bytes, Some(d), false, None).map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn access_record(
        &self,
        ctx: &CallerContext,
        d: &Document,
        visibility: Visibility,
        grants: Vec<DocumentGrant>,
        shares: Vec<Share>,
        decided: Timestamp,
        ts: Timestamp,
    ) -> StoreResult<(UpsertRecord, Vec<u8>)> {
        let mut r = self.record_from_document(ctx, d, ts)?;
        let bytes = self.blobs.get(&d.blob_sha256)?.ok_or_else(|| StoreError::Corrupt(format!("object {} is missing", d.blob_sha256)))?;
        let text = if self.is_markdown(&d.path) {
            access_text(&bytes, visibility, &shares)
        } else if self.described(&d.path).is_some() {
            Self::description_access(&bytes, visibility, &shares)
        } else {
            Ok(None)
        };
        let text = text.map_err(|e| StoreError::Corrupt(e.error.why))?;
        let bytes = text.unwrap_or(bytes);
        (r.visibility, r.grants, r.shares) = (visibility, grants, shares);
        r.access_at = Some(decided);
        r.access_only = true;
        r.deleted_at = d.deleted_at;
        r.sha256 = sha256::sha256_hex(&bytes);
        r.size_bytes = Some(bytes.len() as i64);
        Ok((r, bytes))
    }

    /// Whether the description of a file can be seen by the same people as the file.
    fn in_line(&self, ctx: &CallerContext, about: Option<&Document>, shares: &[Share]) -> CpResult<bool> {
        let Some(s) = about else { return Ok(true) };
        let (visibility, grants) = Share::effect(shares);
        let now = self.store.grants(ctx, &s.uri).map_err(store_error)?;
        Ok(s.visibility == visibility && now.len() == grants.len() && now.iter().all(|g| grants.contains(g)))
    }

    /// Takes access away from a file, and with it from its description. Nobody gets any that
    /// they did not have, also if the two differed before.
    fn narrow(&self, ctx: &CallerContext, d: &Document, about: Option<&Document>, left: Vec<Share>) -> CpResult<()> {
        let of_text = about.map(|s| self.narrowed(ctx, s, &left).map(|x| (s, x))).transpose()?;
        self.set_access(ctx, d, left, of_text)
    }

    fn narrowed(&self, ctx: &CallerContext, about: &Document, left: &[Share]) -> CpResult<Vec<Share>> {
        let now = self.shares_now(ctx, about).map_err(store_error)?;
        Ok(left.iter().filter(|s| same_or_more(s, &now)).cloned().collect())
    }

    /// The documents that a share of `what` covers, and the name of its origin.
    fn covered(&self, ctx: &CallerContext, what: &str, recursive: bool, r: &mut ShareReport) -> CpResult<(String, Vec<Document>)> {
        let now = self.now();
        let one = self.find(ctx, what);
        if let Some((domain, folder)) = self.as_folder(what)
            && one.is_err()
        {
            let all = self.store.documents(ctx).map_err(store_error)?;
            let mut docs = Vec::new();
            for d in all.into_iter().filter(|d| d.domain == domain && d.path.starts_with(&folder)) {
                let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
                // Descriptions go with their files.
                if authorize(ctx, &d, &grants, Action::Read, now).is_ok() && self.subject_of(ctx, d.clone()).map_err(store_error)?.uri == d.uri {
                    docs.push(d);
                }
            }
            if !docs.is_empty() {
                if !recursive {
                    return Err(unprocessable(
                        "FolderNeedsRecursive",
                        format!("`{what}` is a folder with {} documents.", docs.len()),
                        "Sharing a folder shares every document of yours below it.",
                        "Run the command again with --recursive to see them",
                    ));
                }
                return Ok((format!("{domain}/{folder}"), docs));
            }
        }
        let d = self.subject_of(ctx, one?).map_err(store_error)?;
        let origin = d.uri.to_string();
        if !recursive {
            return Ok((origin, vec![d]));
        }
        // Follow links from document to document, but only through the caller's own.
        let mut seen: BTreeMap<Ulid, ()> = BTreeMap::from([(d.uri.ulid(), ())]);
        let (mut docs, mut next, mut hidden) = (vec![], vec![d], BTreeSet::new());
        while let Some(d) = next.pop() {
            if d.owner_id == ctx.principal_id {
                let about = self.description_of(ctx, &d).map_err(store_error)?.map(|s| s.uri.to_string());
                let q = QuadFilter { sources: Some([d.uri.to_string()].into_iter().chain(about).collect()), ..Default::default() };
                for q in self.store.query_quads(ctx, &q, now).map_err(store_error)?.iter().filter(|q| q.object_kind == ObjectKind::Uri) {
                    match Uri::parse(&q.object_value)
                        .map(|u| self.store.get_by_uri(ctx, &u, now))
                        .transpose()
                        .map_err(store_error)?
                        .and_then(UriLookup::document)
                    {
                        Some(t) if seen.insert(t.uri.ulid(), ()).is_none() => next.push(t),
                        Some(_) => {}
                        None => {
                            hidden.insert(q.object_value.clone());
                        }
                    }
                }
            }
            docs.push(d);
        }
        if !hidden.is_empty() {
            r.warnings.push(ErrorPayload::new(
                "LinksNotFollowed",
                format!("{} links lead to documents that are gone or that you cannot read.", hidden.len()),
                "They cannot be shared.",
                "Nothing needs to be done",
            ));
        }
        docs[1..].sort_by(|a, b| (&a.domain, &a.path).cmp(&(&b.domain, &b.path)));
        Ok((origin, docs))
    }

    /// `<domain>/<folder>/` for a path below a configured domain.
    fn as_folder(&self, what: &str) -> Option<(String, String)> {
        let w = what.strip_prefix("files/").unwrap_or(what).trim_end_matches('/');
        let (domain, folder) = w.split_once('/').unwrap_or((w, ""));
        self.cfg.domains.contains_key(domain).then(|| (domain.to_owned(), if folder.is_empty() { String::new() } else { nfc::nfc_lower(folder) + "/" }))
    }

    /// Shares a document, or with `recursive` everything it links to or a whole folder.
    /// Without `apply`, only reports what would happen.
    pub fn share(&self, ctx: &CallerContext, what: &str, with: &[Grantee], can_write: bool, recursive: bool, apply: bool) -> CpResult<ShareReport> {
        self.share_version(ctx, what, with, can_write, recursive, apply, None)
    }

    /// Shares only what has not changed since `version`, which is the newest one of the document. With
    /// `<version>.<version>`, its description has not changed since the second one either.
    #[allow(clippy::too_many_arguments)]
    pub fn share_version(
        &self,
        ctx: &CallerContext,
        what: &str,
        with: &[Grantee],
        can_write: bool,
        recursive: bool,
        apply: bool,
        version: Option<&str>,
    ) -> CpResult<ShareReport> {
        let _l = self.lock().map_err(store_error)?;
        self.share_locked(ctx, what, with, can_write, recursive, apply, version)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn share_locked(
        &self,
        ctx: &CallerContext,
        what: &str,
        with: &[Grantee],
        can_write: bool,
        recursive: bool,
        apply: bool,
        version: Option<&str>,
    ) -> CpResult<ShareReport> {
        let everyone = [Grantee { with: ShareWith::Everyone, id: "*".into() }];
        let with = if with.is_empty() { &everyone[..] } else { with };
        if with.iter().any(|g| g.with == ShareWith::Link && (g.id == "*" || !self.cfg.public_links)) {
            return Err(unprocessable(
                "NoPublicLinks",
                "The link was not created.",
                if self.cfg.public_links {
                    "Links that open without signing in are made by a team server."
                } else {
                    "This instance does not allow links that open without signing in."
                },
                "Share with people or groups instead. An administrator can set `policy.public_links = true` in scriptorium.toml",
            ));
        }
        if can_write && with.iter().any(|g| matches!(g.with, ShareWith::Everyone | ShareWith::Link)) {
            return Err(unprocessable(
                "WriteNeedsNames",
                "The right to edit was not given to everyone.",
                "It is given to named people or groups.",
                "Add --with <name>, or leave out --write",
            ));
        }
        let mut r = ShareReport::default();
        let (origin, docs) = self.covered(ctx, what, recursive, &mut r)?;
        let (version, described) = match version.and_then(|v| v.split_once('.')) {
            Some((file, about)) => (Some(file), Some(about)),
            None => (version, None),
        };
        newest(version, &docs)?;
        let start = Uri::parse(&origin).map(|u| u.ulid());
        for d in docs {
            // Whoever may share other people's documents still does so one at a time.
            if recursive && d.owner_id != ctx.principal_id && start != Some(d.uri.ulid()) {
                r.skipped.push(Skipped { path: shown(&d), error: not_yours(&d, &Denial::NotVisible) });
                continue;
            }
            // What was compared is what is written, so nothing newer can come in between.
            let about = self.description_of(ctx, &d).map_err(store_error)?;
            if described.is_some_and(|v| v != version_of(about.as_ref())) {
                return Err(stale(Some(&d.current_version_id)));
            }
            if let Err(e) = self.share_one(ctx, &d, about, with, can_write, if start == Some(d.uri.ulid()) { "" } else { &origin }, apply, &mut r) {
                if !recursive || e.status == 500 {
                    return Err(e);
                }
                r.skipped.push(Skipped { path: shown(&d), error: *e.error });
            }
        }
        Ok(r)
    }

    #[allow(clippy::too_many_arguments)]
    fn share_one(
        &self,
        ctx: &CallerContext,
        d: &Document,
        about: Option<Document>,
        with: &[Grantee],
        can_write: bool,
        via: &str,
        apply: bool,
        r: &mut ShareReport,
    ) -> CpResult<()> {
        may_share(ctx, &d.owner_id).map_err(|e| ControlPlaneError { error: not_yours(d, &e).boxed(), ..denied(&e) })?;
        self.no_unsaved_edits(d)?;
        let bytes = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        let found = scan_secret_bytes(&bytes);
        if !found.is_empty() {
            return Err(ControlPlaneError::unprocessable(SecretFinding::payload(&d.path, &found)));
        }
        let mut shares = self.shares_now(ctx, d).map_err(store_error)?;
        let recorded = self.store.share_state(ctx, &d.uri).map_err(store_error)?;
        let at = self.now();
        for g in with.iter().filter(|g| g.with != ShareWith::Principal || g.id != d.owner_id) {
            let same = |s: &&mut Share| s.with == g.with && s.id == g.id && s.via == via;
            match shares.iter_mut().find(same) {
                Some(s) if s.can_write == can_write => {}
                Some(s) => (s.can_write, s.shared_by, s.shared_at) = (can_write, ctx.principal_id.clone(), at),
                None => {
                    shares.push(Share { with: g.with, id: g.id.clone(), can_write, via: via.to_owned(), shared_by: ctx.principal_id.clone(), shared_at: at })
                }
            }
        }
        if shares.is_empty() || shares == recorded && self.in_line(ctx, about.as_ref(), &shares)? {
            r.unchanged.push(shown(d));
            return Ok(());
        }
        let (visibility, grants) = Share::effect(&shares);
        self.warn_unreachable(d, visibility, &grants, with, r);
        r.changed.push(item(d, visibility, &shares));
        let of_text = about.as_ref().map(|s| (s, shares.clone()));
        if apply { self.set_access(ctx, d, shares, of_text) } else { Ok(()) }
    }

    /// Sharing lifts one barrier. Others may remain, such as a missing domain.
    fn warn_unreachable(&self, d: &Document, visibility: Visibility, grants: &[DocumentGrant], with: &[Grantee], r: &mut ShareReport) {
        let mut after = d.clone();
        after.visibility = visibility;
        for g in with.iter().filter(|g| g.with == ShareWith::Principal) {
            let Ok(c) = self.cfg.context(&[&g.id], self.now()) else { continue };
            if authorize(&c, &after, grants, Action::Read, self.now()).is_ok() {
                continue;
            }
            let w = ErrorPayload::new(
                "StillNoAccess",
                format!("`{}` still cannot open `{}`.", g.id, shown(d)),
                format!("Their rights do not cover the domain `{}`, the project, or the document's rules for AI models.", d.domain),
                "Give them access under `identities/`, or move the document",
            );
            if !r.warnings.contains(&w) {
                r.warnings.push(w);
            }
        }
    }

    /// Revokes shares: all of them, or those with the named people and groups. With
    /// `recursive`, also what was shared through this document or folder.
    pub fn unshare(&self, ctx: &CallerContext, what: &str, with: &[Grantee], recursive: bool, apply: bool) -> CpResult<ShareReport> {
        self.unshare_version(ctx, what, with, recursive, apply, None)
    }

    /// Changes only a document that is still the same as in `version`.
    pub fn unshare_version(
        &self,
        ctx: &CallerContext,
        what: &str,
        with: &[Grantee],
        recursive: bool,
        apply: bool,
        version: Option<&str>,
    ) -> CpResult<ShareReport> {
        let _l = self.lock().map_err(store_error)?;
        self.unshare_locked(ctx, what, with, recursive, apply, version)
    }

    pub(crate) fn unshare_locked(
        &self,
        ctx: &CallerContext,
        what: &str,
        with: &[Grantee],
        recursive: bool,
        apply: bool,
        version: Option<&str>,
    ) -> CpResult<ShareReport> {
        let mut r = ShareReport::default();
        let named = |s: &Share| with.is_empty() || with.iter().any(|g| g.with == s.with && (g.id == s.id || g.with == ShareWith::Link));
        let doc = match self.find(ctx, what) {
            Ok(d) => Ok(self.subject_of(ctx, d).map_err(store_error)?),
            e => e,
        };
        let origin = match (&doc, Uri::parse(what), self.as_folder(what)) {
            (Ok(d), _, _) => d.uri.to_string(),
            (Err(_), Some(u), _) => u.to_string(),
            (Err(_), None, Some((d, f))) => format!("{d}/{f}"),
            _ => String::new(),
        };
        let mut via = self.store.shared_through(ctx, &origin).map_err(store_error)?;
        via.retain(|d| may_share(ctx, &d.owner_id).is_ok() && self.subject_of(ctx, d.clone()).is_ok_and(|s| s.uri == d.uri));
        let doc = match doc {
            Ok(d) => {
                may_share(ctx, &d.owner_id).map_err(|e| ControlPlaneError { error: not_yours(&d, &e).boxed(), ..denied(&e) })?;
                Some(d)
            }
            // The origin may be gone by now. What it shared can still be revoked.
            Err(_) if !via.is_empty() && recursive => None,
            Err(_) if !via.is_empty() => {
                return Err(unprocessable(
                    "FolderNeedsRecursive",
                    format!("{} documents were shared through `{what}`.", via.len()),
                    "Revoking them needs --recursive.",
                    format!("ord unshare {what} --recursive"),
                ));
            }
            Err(e) => return Err(e),
        };
        newest(version, doc.as_slice())?;
        if let Some(d) = &doc {
            let mut left = self.shares_now(ctx, d).map_err(store_error)?;
            let n = left.len();
            left.retain(|s| !named(s));
            let about = self.description_of(ctx, d).map_err(store_error)?;
            // An earlier version could leave a description open whose file is not.
            let closed = match &about {
                Some(s) => self.in_line(ctx, Some(s), &self.narrowed(ctx, s, &left)?)?,
                None => true,
            };
            if left.len() == n && closed && (d.visibility == Visibility::Private || !with.is_empty()) {
                r.unchanged.push(shown(d));
            } else {
                r.changed.push(item(d, Share::effect(&left).0, &left));
                if apply {
                    self.narrow(ctx, d, about.as_ref(), left)?;
                }
            }
        }
        let from_here = |s: &Share| came_through(&s.via, &origin);
        for d in via.iter().filter(|d| doc.as_ref().is_none_or(|x| x.uri != d.uri)) {
            let mut left = self.shares_now(ctx, d).map_err(store_error)?;
            let n = left.len();
            left.retain(|s| !(from_here(s) && named(s)));
            if left.len() == n {
                continue;
            }
            if !recursive {
                r.dependents += 1;
                continue;
            }
            let i = item(d, Share::effect(&left).0, &left);
            if i.visibility != Visibility::Private {
                r.still_shared.push(i.clone());
            }
            r.changed.push(i);
            if apply {
                self.narrow(ctx, d, self.description_of(ctx, d).map_err(store_error)?.as_ref(), left)?;
            }
        }
        Ok(r)
    }

    /// Every document that the caller could unshare.
    pub fn shared_documents(&self, ctx: &CallerContext) -> CpResult<Vec<SharedDocument>> {
        let mut out = Vec::new();
        for d in self.store.documents(ctx).map_err(store_error)? {
            if self.subject_of(ctx, d.clone()).map_err(store_error)?.uri != d.uri {
                continue;
            }
            if may_share(ctx, &d.owner_id).is_err() || !ctx.domains.contains(&d.domain) {
                continue;
            }
            let private = d.visibility == Visibility::Private;
            let open = if private { vec![] } else { self.shares_now(ctx, &d).map_err(store_error)? };
            // An earlier version could leave a description more open than its file.
            if let Some(s) = self.description_of(ctx, &d).map_err(store_error)?.filter(|s| s.visibility != Visibility::Private) {
                let of_text = self.shares_now(ctx, &s).map_err(store_error)?;
                if private || of_text.iter().any(|x| !allowed(x, &open)) {
                    out.push(self.listed(ctx, &s, &of_text)?);
                }
            }
            if !private {
                out.push(self.listed(ctx, &d, &open)?);
            }
        }
        out.sort_by(|a, b| a.item.path.cmp(&b.item.path));
        Ok(out)
    }

    fn listed(&self, ctx: &CallerContext, d: &Document, now: &[Share]) -> CpResult<SharedDocument> {
        Ok(SharedDocument { item: item(d, d.visibility, now), shares: self.store.share_state(ctx, &d.uri).map_err(store_error)? })
    }
}

impl Engine {
    /// Writes the state that applies into texts that still name an older one, after
    /// someone shared and someone else edited at the same time.
    pub(crate) fn refresh_access(&self, ctx: &CallerContext) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        for uri in self.store.stale_access()? {
            let Some(d) = self.store.any(ctx, &uri)? else { continue };
            if d.deleted_at.is_some() || !self.blobs.exists(&d.blob_sha256) {
                continue;
            }
            let (grants, shares) = (self.store.grants(ctx, &d.uri)?, self.store.share_state(ctx, &d.uri)?);
            let ts = self.next_ts()?;
            let decided = self.store.decided_at(d.uri.ulid())?.unwrap_or(ts);
            if let Some(s) = self.description_of(ctx, &d)? {
                self.write_access(ctx, &s, d.visibility, grants.clone(), shares.clone(), decided, ts)?;
            }
            let ts = self.next_ts()?;
            self.write_access(ctx, &d, d.visibility, grants, shares, decided, ts)?;
            out.push(shown(&d));
        }
        Ok(out)
    }
}
