//! Older versions of a document, and bringing one back (FR-02).

use crate::care::{IDENTITY, merge_text};
use crate::*;
use ordinatio_policy::{Action, authorize};
use ordinatio_store::Decided;

json_struct! {
    pub struct History {
        pub uri: Uri,
        /// `<domain>/<path>`
        pub path: String,
        pub deleted_at: Option<Timestamp>,
        /// The newest comes first.
        pub versions: Vec<HistoryEntry>,
        /// For a proposal or a request that someone decided about.
        pub decided: Option<Decided>,
    }
}
json_struct! {
    pub struct HistoryEntry {
        pub version_id: String,
        pub at: Timestamp,
        pub author_id: String,
        /// The person for whom an agent acted.
        pub act_as_id: Option<String>,
        /// `created`, `text changed`, `same text` or `deleted`.
        pub change: String,
        pub current: bool,
    }
}

impl<B: Backend> Engine<B> {
    /// A deleted document that the caller may bring back. The last one deleted wins,
    /// because several can have had the same path.
    fn deleted(&self, ctx: &CallerContext, what: &str) -> CpResult<Option<Document>> {
        self.gone(ctx, what, |d| self.may_restore(ctx, d))
    }

    pub(crate) fn gone(&self, ctx: &CallerContext, what: &str, fits: impl Fn(&Document) -> CpResult<bool>) -> CpResult<Option<Document>> {
        let what = what.strip_prefix("files/").unwrap_or(what);
        let key;
        let at = match (Uri::parse(what), what.split_once('/')) {
            (Some(u), _) => Gone::Id(u.ulid()),
            (None, Some((domain, p))) => {
                key = nfc::nfc_lower(p);
                Gone::Path { domain, path: &key }
            }
            _ => return Ok(None),
        };
        let all = self.store.deleted(ctx, &at).map_err(store_error)?;
        for d in all {
            if fits(&d)? {
                return Ok(Some(d));
            }
        }
        Ok(None)
    }

    pub(crate) fn may_restore(&self, ctx: &CallerContext, d: &Document) -> CpResult<bool> {
        self.might(ctx, d, Action::Restore)
    }

    /// Whoever proposed something may see what became of it, while they could still read it.
    fn proposed(&self, ctx: &CallerContext, d: &Document) -> CpResult<bool> {
        let first = self.store.versions(ctx, &d.uri).map_err(store_error)?.into_iter().next();
        Ok(self.cfg.is_proposal_path(&d.path) && first.is_some_and(|v| v.author_id == ctx.principal_id) && self.might(ctx, d, Action::Read)?)
    }

    pub(crate) fn might(&self, ctx: &CallerContext, d: &Document, action: Action) -> CpResult<bool> {
        let mut before = d.clone();
        before.deleted_at = None;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        Ok(authorize(ctx, &before, &grants, action, self.now()).is_ok())
    }

    /// Like [`Engine::find`], but also finds what the caller may bring back.
    pub fn find_any(&self, ctx: &CallerContext, what: &str) -> CpResult<Document> {
        self.find(ctx, what).or_else(|e| self.deleted(ctx, what)?.ok_or(e))
    }

    pub fn history(&self, ctx: &CallerContext, what: &str) -> CpResult<History> {
        let d = self.find_any(ctx, what).or_else(|e| self.gone(ctx, what, |d| self.proposed(ctx, d))?.ok_or(e))?;
        let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
        let text = |id: &str| all.iter().find(|v| v.version_id == id).map(|v| &v.blob_sha256);
        let mut versions: Vec<HistoryEntry> = all
            .iter()
            .map(|v| {
                let current = v.version_id == d.current_version_id;
                let change = match &v.parent_version_id {
                    _ if current && d.deleted_at.is_some() => "deleted",
                    None => "created",
                    Some(p) if text(p) == Some(&v.blob_sha256) => "same text",
                    Some(_) => "text changed",
                };
                HistoryEntry {
                    version_id: v.version_id.clone(),
                    at: v.created_at,
                    author_id: v.author_id.clone(),
                    act_as_id: v.act_as_id.clone(),
                    change: change.into(),
                    current,
                }
            })
            .collect();
        versions.reverse();
        let decided = self.store.decided(ctx, &d.uri, self.now()).map_err(store_error)?;
        Ok(History { path: views::full_path(&d), uri: d.uri, deleted_at: d.deleted_at, versions, decided })
    }

    /// What a document says once an older version is brought back.
    pub(crate) fn restored_text(&self, ctx: &CallerContext, d: &Document, version: Option<&str>) -> CpResult<Vec<u8>> {
        // Checks that the version exists and that the caller may see it.
        self.old_text_for(ctx, d, version.unwrap_or(&d.current_version_id))?;
        let stored = |v: &str| self.version_text(ctx, d, v)?.ok_or_else(|| store_error(StoreError::NotFound));
        let mut text = stored(version.unwrap_or(&d.current_version_id))?;
        const DECIDED: [&str; 5] = ["type", "model_policy", "no_dream", "status", "superseded_by"];
        if self.is_markdown(&d.path) {
            // The old text says how far it is trusted. Who may see and use the document, and
            // whether it still holds, was decided since, so that stays.
            let keep = |k: &str| k != "source_trust" && (IDENTITY.contains(&k) || DECIDED.contains(&k));
            let now = stored(&d.current_version_id)?;
            text = merge_text(&String::from_utf8_lossy(&now), &String::from_utf8_lossy(&text), keep).into_bytes();
        } else if self.described(&d.path).is_some() {
            // The same for a description. Without these lines, the file keeps what it has,
            // except for whether it still holds, which only the description says.
            let page = |b: &[u8]| format!("---\n{}\n---\n", String::from_utf8_lossy(b).trim_start_matches("---\n").trim_end());
            let bare = merge_text("", &page(&text), |k| IDENTITY.contains(&k) || DECIDED.contains(&k));
            let bare = merge_text(&page(&stored(&d.current_version_id)?), &bare, |k| DECIDED[3..].contains(&k));
            text = bare.trim_start_matches("---\n").trim_end_matches("---\n").as_bytes().to_vec();
        }
        Ok(text)
    }

    /// Brings back a deleted document, or the text of an older version, as a new version.
    /// Address, place, owner and access stay as they are now. With `<version>.<newest>`, it
    /// only replaces that newest version.
    pub fn restore(&self, ctx: &CallerContext, what: &str, version: Option<&str>) -> CpResult<CommitResponse> {
        let _l = self.lock().map_err(store_error)?;
        let d = self.find_any(ctx, what)?;
        let version = match version.and_then(|v| v.split_once('.')) {
            Some((_, newest)) if newest != d.current_version_id => return Err(stale(Some(&d.current_version_id))),
            Some((v, _)) => Some(v),
            None => version,
        };
        Ok(self.bring_back(ctx, &d, version, false)?.response)
    }

    /// With `rehearse`, nothing is stored.
    pub(crate) fn bring_back(&self, ctx: &CallerContext, d: &Document, version: Option<&str>, rehearse: bool) -> CpResult<Saved> {
        let shown = d.display_path.as_deref().unwrap_or(&d.path);
        if d.deleted_at.is_none() {
            if version.is_none() {
                return Err(unprocessable(
                    "NotDeleted",
                    format!("`{}` was not changed, because it is not deleted.", d.path),
                    "To go back to an older text, the version is needed.",
                    format!("ord log {}, then ord restore {} --version <id>", d.uri, d.uri),
                ));
            }
            self.no_unsaved_edits(d)?;
        } else if let Some(h) = self.store.get_by_path(ctx, &d.domain, &d.path, self.now()).map_err(store_error)? {
            return Err(unprocessable(
                "PathInUse",
                format!("`{}` was not brought back, because another document has its path now.", d.path),
                format!("That document is `{}`.", h.uri),
                format!("Move or rename the other file and store that. Then run: ord restore {}", d.uri),
            ));
        }
        let text = self.restored_text(ctx, d, version)?;
        let opts = SaveOptions { target: Some(d.uri.clone()), mime_type: d.mime_type.clone(), rehearse, ..Default::default() };
        self.save(ctx, &d.domain, shown, &text, Some(&d.current_version_id), opts)
    }

    /// What happened lately to rules, skills and accepted documents, for the digest.
    pub(crate) fn followed_changes(&self, ctx: &CallerContext) -> CpResult<Vec<DigestItem>> {
        let since = Timestamp(self.now().0 - 7 * 86_400_000);
        let mut out = Vec::new();
        for d in self.store.documents(ctx).map_err(store_error)? {
            // A pack's own text was decided on when the pack was updated.
            if d.updated_at < since
                || !(self.cfg.needs_attestation(&d.path) || d.tier == Tier::Canonical)
                || d.deleted_at.is_none() && d.origin_sha256.as_ref() == Some(&d.blob_sha256)
            {
                continue;
            }
            let what = views::full_path(&d);
            let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
            let by = |v: &DocumentVersion| format!("by {}, {}", v.author_id, &v.created_at.to_string()[..10]);
            if d.deleted_at.is_some() {
                if self.may_restore(ctx, &d)?
                    && let Some(v) = all.iter().find(|v| v.version_id == d.current_version_id)
                {
                    out.push(DigestItem { what, why: format!("deleted {}", by(v)), command: format!("ord restore {}", d.uri) });
                }
                continue;
            }
            let last = all.windows(2).rev().find(|w| w[0].blob_sha256 != w[1].blob_sha256).map(|w| &w[1]).filter(|v| v.created_at >= since);
            if let Some(v) = last
                && self.find(ctx, &d.uri.to_string()).is_ok()
            {
                out.push(DigestItem { what, why: format!("changed {}", by(v)), command: format!("ord log {}", d.uri) });
            }
        }
        Ok(out)
    }
}
