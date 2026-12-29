//! What an agent can ask to have done with a document that is already there: bring it back,
//! share it, stop sharing it, or erase it for good. `request.rs` has what is the same for
//! every request, and accepting a proposal.
//!
//! Each names one document. A folder, or whatever a document links to, would be more than a
//! person reads before saying yes.

use crate::request::{Options, Plan, Wish, refused};
use crate::*;
use ordinatio_parser::peek;
use ordinatio_policy::{Action, reveal};
use std::collections::BTreeSet;

/// Why a synced folder erases nothing.
pub fn not_erasable() -> ErrorPayload {
    ErrorPayload::new(
        "NotErasable",
        "A synced folder cannot erase a document for good.",
        "Google Drive, Dropbox and other machines keep old copies that no program here can reach.",
        "Delete the file, empty the trash and the version history of your sync service, and change any password that was in it",
    )
}

impl<B: Backend> Engine<B> {
    /// A document that the caller can read, or could until it was deleted. In their own folder
    /// they saw it disappear, so this tells them nothing new.
    pub fn sought(&self, ctx: &CallerContext, what: &str) -> CpResult<Document> {
        self.find(ctx, what).or_else(|e| self.gone(ctx, what, |d| self.might(ctx, d, Action::Read))?.ok_or(e))
    }

    /// The command in full. It always names the newest version, or for `restore` the one that
    /// comes back.
    pub(crate) fn exact_change(&self, ctx: &CallerContext, cmd: &str, target: &str, o: &Options<'_>) -> CpResult<(Vec<String>, Plan)> {
        let doc = match cmd {
            "purge" if !B::ERASES => return Err(ControlPlaneError::unprocessable(not_erasable())),
            "restore" | "purge" => self.sought(ctx, target)?,
            // Who may see a file is decided for the file and its description together.
            _ => self.subject_of(ctx, self.find(ctx, target)?).map_err(store_error)?,
        };
        if self.is_request(&doc) {
            return Err(refused("A request and what was decided about it stay as they are."));
        }
        let mut exact = vec![cmd.to_owned(), doc.uri.to_string()];
        if cmd == "restore" {
            // Without its file, the description would get another address at each look.
            if self.described(&doc.path).is_some() && self.subject_of(ctx, doc.clone()).map_err(store_error)?.uri == doc.uri {
                return Err(refused("The file that it describes is not there. Ask for that one first."));
            }
            let version = o.get("--version").unwrap_or(&doc.current_version_id).to_owned();
            if doc.deleted_at.is_none() && version == doc.current_version_id {
                return Err(refused(format!("It is not deleted, so this would change nothing. For an older text, add --version from: ord log {}", doc.uri)));
            }
            if !self.store.versions(ctx, &doc.uri).map_err(store_error)?.iter().any(|v| v.version_id == version) {
                return Err(refused(format!("The document has no version `{version}`.")));
            }
            exact.extend(["--version".into(), version.clone()]);
            return Ok((exact, Plan { doc, wish: Wish::Restore { version } }));
        }
        if o.get("--version").is_some_and(|v| v != doc.current_version_id) {
            return Err(stale(Some(&doc.current_version_id)));
        }
        let wish = if cmd == "purge" {
            exact.push("--confirm".into());
            Wish::Erase
        } else {
            let (write, sharing) = (o.has("--write"), cmd == "share");
            let mut names = o.all("--with").to_vec();
            if sharing && names.is_empty() {
                names.push("everyone");
            }
            let with = names.iter().map(|n| self.grantee(n)).collect::<CpResult<Vec<_>>>()?;
            if with.iter().any(|g| g.with == ShareWith::Link) {
                return Err(refused("A link that opens without signing in is made by the person, who gets to see it."));
            }
            if write && with.iter().any(|g| g.with == ShareWith::Everyone) {
                return Err(refused("The right to edit goes to named people or groups."));
            }
            exact.extend(names.iter().flat_map(|n| ["--with".to_owned(), (*n).to_owned()]));
            exact.extend(write.then(|| "--write".to_owned()));
            if sharing { Wish::Share { with, write } } else { Wish::Unshare { with } }
        };
        exact.extend(["--version".into(), doc.current_version_id.clone()]);
        Ok((exact, Plan { doc, wish }))
    }

    /// Fills in what a person has to see, after doing everything but the change itself.
    pub(crate) fn show_change(&self, ctx: &CallerContext, p: &Plan, command: &mut [String], v: &mut RequestView) -> CpResult<()> {
        let d = &p.doc;
        let uri = d.uri.to_string();
        let newest = Some(d.current_version_id.as_str());
        match &p.wish {
            Wish::Accept(_) => {}
            Wish::Restore { version } => {
                let old = self.old_blob(ctx, d, version)?;
                self.whole_version(ctx, d, &old)?;
                let r = self.bring_back(ctx, d, Some(version), true)?;
                if !r.changed {
                    return Err(refused("The document has that text already."));
                }
                // Replaces exactly what is shown here.
                command.last_mut().into_iter().for_each(|c| *c = format!("{c}.{}", d.current_version_id));
                v.text = Some(shown(&r.response.normalized_base64.map(|b| b.0).unwrap_or_default()));
                if d.deleted_at.is_some() {
                    v.after.push(format!("It is back at its place, and read by {}", self.readers(ctx, d).map_err(store_error)?));
                } else {
                    v.replaces = Some(shown(&self.whole_text(ctx, d)?));
                    v.after.push(format!("The text of now stays in the history. Back to it: ord restore {uri} --version {}", d.current_version_id));
                }
            }
            Wish::Share { with, write } => {
                let r = self.share_locked(ctx, &uri, with, *write, false, false, newest)?;
                let Some(i) = r.changed.first() else { return Err(refused("It is shared like that already.")) };
                v.after.push(format!("Read by {}", share::readers_of(d, i.visibility, &i.shared_with)));
                v.after.extend(r.warnings.iter().map(|w| reveal(&format!("{} {}", w.what, w.why))));
                let mut text = shown(&self.whole_text(ctx, d)?);
                let about = self.description_of(ctx, d).map_err(store_error)?;
                if self.is_asset(&d.path) {
                    // Both are shared, so the command holds on to what was shown of both.
                    let with = share::version_of(about.as_ref());
                    command.last_mut().into_iter().for_each(|c| *c = format!("{c}.{with}"));
                }
                if let Some(s) = about {
                    v.about.push(format!("{} (goes with it)", reveal(&views::full_path(&s))));
                    text = format!("{text}\n\nIts description:\n\n{}", shown(&self.whole_text(ctx, &s)?));
                }
                v.text = Some(text);
            }
            Wish::Unshare { with } => {
                let r = self.unshare_locked(ctx, &uri, with, false, false, newest)?;
                let Some(i) = r.changed.first() else { return Err(refused("It is not shared like that.")) };
                v.after.push(format!("Read by {}", share::readers_of(d, i.visibility, &i.shared_with)));
                if r.dependents > 0 {
                    v.after.push(format!("{} other documents are still shared through this one", r.dependents));
                }
            }
            Wish::Erase => {
                self.may_purge(ctx, d)?;
                let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
                let texts: BTreeSet<_> = all.iter().map(|x| &x.blob_sha256).collect();
                v.after.push(format!(
                    "Every version is gone for good: {} of them, with {} different texts. See each with: ord log {uri}",
                    all.len(),
                    texts.len()
                ));
                if let Some(s) = self.description_of(ctx, d).map_err(store_error)? {
                    v.after.push(format!("Its description stays: {}", reveal(&views::full_path(&s))));
                }
                v.after.push("Other documents with the same words stay, such as the proposal that it came from, and backups until they expire".into());
                let q = QuadFilter { object_value: Some(uri.clone()), ..Default::default() };
                let links = self.store.query_quads(ctx, &q, self.now()).map_err(store_error)?;
                let from: BTreeSet<_> = links.into_iter().map(|q| q.source_uri).filter(|s| *s != d.uri && *s != v.uri).collect();
                if !from.is_empty() {
                    let from: Vec<_> = from.iter().map(Uri::to_string).collect();
                    v.after.push(format!("These documents link to its address: {}", from.join(", ")));
                }
                v.text = Some(shown(&self.whole_text(ctx, d)?));
            }
        }
        Ok(())
    }

    fn old_blob(&self, ctx: &CallerContext, d: &Document, version: &str) -> CpResult<String> {
        let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
        all.into_iter().find(|v| v.version_id == version).map(|v| v.blob_sha256).ok_or_else(|| store_error(StoreError::NotFound))
    }

    /// Whether models outside may not have what a person is shown here. An older text can come
    /// from a time when its document was not open to them.
    pub(crate) fn guards(&self, ctx: &CallerContext, p: &Plan) -> CpResult<bool> {
        let guarded = |d: &Document| d.model_policy != ModelPolicy::ApprovedCloud;
        if guarded(&p.doc) {
            return Ok(true);
        }
        Ok(match &p.wish {
            Wish::Accept(a) => a.into.as_ref().is_some_and(guarded),
            Wish::Restore { version } if *version != p.doc.current_version_id => {
                // A text that cannot be read counts as guarded, and does not hide the other requests.
                let old = self.old_blob(ctx, &p.doc, version).ok().and_then(|sha| self.blobs.get(&sha).ok()?).unwrap_or_default();
                // An agent does not hear what an older version said about itself.
                ctx.kind != PrincipalKind::Human
                    || peek(&old, "model_policy").and_then(|v| v.scalar()).as_deref() != Some(&ModelPolicy::ApprovedCloud.to_string())
            }
            Wish::Share { .. } => self.description_of(ctx, &p.doc).map_err(store_error)?.as_ref().is_some_and(guarded),
            _ => false,
        })
    }
}

/// A text with a sign for each invisible character, or what can be said of another file.
pub(crate) fn shown(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(t) => reveal(t),
        Err(_) => format!("(not a text: {} bytes, sha256:{})", b.len(), sha256::sha256_hex(b)),
    }
}
