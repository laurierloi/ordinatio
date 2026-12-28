//! Slices as a caller sees them: manifest, generated files, blobs and search.

use crate::*;
use ordinatio_config::{IndexStyle, Layout, SliceConfig};
use ordinatio_parser::conditional;
use ordinatio_policy::{Action, authorize, may_see_raw};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

impl<B: Backend> Engine<B> {
    pub(crate) fn slice(&self, id: &str) -> CpResult<&SliceConfig> {
        self.cfg.slices.get(id).ok_or_else(|| ControlPlaneError {
            status: 404,
            error: ErrorPayload::new(
                "UnknownSlice",
                format!("There is no slice called `{id}`."),
                "Slices are defined in the `slices/` folder.",
                format!("Use one of: {}", self.cfg.slices.keys().cloned().collect::<Vec<_>>().join(", ")),
            )
            .boxed(),
        })
    }

    /// What belongs to a slice, apart from its budget.
    pub fn slice_filter(&self, id: &str) -> CpResult<SliceFilter> {
        let s = self.slice(id)?;
        Ok(SliceFilter {
            domains: s.domains.clone(),
            projects: s.projects.clone(),
            doc_types: s.doc_types.clone(),
            tiers: s.tiers.clone(),
            include: s.include.clone(),
            exclude: s.exclude.clone(),
        })
    }

    /// Whether a new document at this path would be in the slice. Its type and tier are
    /// not known yet. Proposals are always possible, since a person decides on them.
    pub fn slice_takes(&self, f: &SliceFilter, domain: &str, path: &str) -> bool {
        let path = nfc::nfc_lower(path);
        (f.domains.is_empty() || f.domains.iter().any(|d| d == domain))
            && (self.cfg.is_proposal_path(&path)
                || (f.takes_path(&path) && (f.projects.is_empty() || self.project_of(&path).is_some_and(|p| f.projects.contains(&p)))))
    }

    /// Documents of a slice that the caller can read, within its budget. The flag says
    /// whether some were left out.
    pub fn slice_documents(&self, ctx: &CallerContext, id: &str, budget: Option<&SliceBudget>) -> CpResult<(Vec<Document>, bool)> {
        let s = self.slice(id)?;
        let f = self.slice_filter(id)?;
        let mut docs = self.store.query_slice(ctx, &f, self.now()).map_err(store_error)?;
        // A request may tighten the configured budget, but not widen it.
        let min = |a: Option<u64>, b: Option<u64>| a.into_iter().chain(b).min();
        let files = min(s.max_files.map(|n| n as u64), budget.and_then(|b| b.max_files).map(u64::from));
        let top = min(s.recency_top_k.map(|n| n as u64), budget.and_then(|b| b.recency_top_k).map(u64::from));
        let bytes = min(s.max_bytes, budget.and_then(|b| b.max_bytes).and_then(|n| n.try_into().ok()));
        let strict = s.overflow_error || budget.is_some_and(|b| b.overflow == Overflow::Error);
        docs.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.path.cmp(&b.path)));
        let total = docs.len();
        docs.truncate(top.unwrap_or(u64::MAX).min(usize::MAX as u64) as usize);
        let wanted = docs.len();
        docs.truncate(files.unwrap_or(u64::MAX).min(usize::MAX as u64) as usize);
        if let Some(max) = bytes {
            let mut sum = 0;
            let fit = docs.iter().take_while(|d| {
                sum += d.size_bytes.unwrap_or(0).max(0) as u64;
                sum <= max
            });
            let n = fit.count();
            docs.truncate(n);
        }
        if strict && docs.len() < wanted {
            return Err(unprocessable(
                "SliceTooLarge",
                format!("The slice `{id}` is over its budget."),
                format!("It has {wanted} documents, and {} fit.", docs.len()),
                "Narrow the slice, raise its budget, or set `overflow: truncate_oldest`",
            ));
        }
        let cut = docs.len() < total;
        docs.sort_by(|a, b| (&a.domain, &a.path, &a.uri).cmp(&(&b.domain, &b.path, &b.uri)));
        Ok((docs, cut))
    }

    pub(crate) fn manifest(&self, ctx: &CallerContext, q: &SliceManifestRequest) -> CpResult<SliceManifest> {
        let s = self.slice(&q.slice_id)?;
        let now = self.now();
        let seq = self.store.latest_seq().map_err(store_error)?;
        let (mut docs, truncated) = self.slice_documents(ctx, &q.slice_id, q.budget.as_ref())?;
        // Whoever works in the folder starts programs there, so it holds no settings for them.
        docs.retain(|d| !ordinatio_parser::ignore::is_settings_path(&d.path));
        let prefixed = match s.layout {
            Layout::Flat => false,
            Layout::DomainPrefixed => true,
            Layout::Auto => s.domains.len() > 1,
        };
        let raw = may_see_raw(ctx);
        let mut taken: BTreeSet<String> = BTreeSet::new();
        let mut entries = Vec::new();
        let who = fingerprint(ctx);
        let keep = |sha: &str, text: Vec<u8>| self.rendered.lock().unwrap_or_else(std::sync::PoisonError::into_inner).put((who.clone(), sha.to_owned()), text);
        for d in &docs {
            let place = |p: &str| {
                if prefixed { format!("{}/{p}", d.domain) } else { p.to_owned() }
            };
            let mut path = place(&d.path);
            let mut display = d.display_path.as_deref().map(place);
            if !taken.insert(path.clone()) {
                // The same path in another domain, or another owner's private file.
                path = tagged(&path, &d.domain, &d.owner_id, &d.uri);
                display = display.map(|x| tagged(&x, &d.domain, &d.owner_id, &d.uri));
                taken.insert(path.clone());
            }
            let grants = if d.visibility == Visibility::Scoped { self.store.grants(ctx, &d.uri).map_err(store_error)? } else { vec![] };
            let action = match (self.cfg.is_proposal_path(&d.path), ctx.is_dreaming) {
                (true, true) => Action::DreamPropose,
                (true, false) => Action::Propose,
                _ => Action::Write,
            };
            let writable = d.tier != Tier::Canonical && self.changeable(ctx, &d.path) && authorize(ctx, d, &grants, action, now).is_ok();
            let mut e = ManifestEntry {
                uri: d.uri.clone(),
                path,
                display_path: display,
                mode: if writable { FileMode::ReadWrite } else { FileMode::ReadOnly },
                version_id: d.current_version_id.clone(),
                blob_sha256: d.blob_sha256.clone(),
                size: d.size_bytes.unwrap_or(0),
                materialization: Materialization::Inline,
            };
            if d.has_conditionals && !raw {
                let b = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
                let (text, _) = self.render(ctx, d, b);
                e.blob_sha256 = sha256::sha256_hex(&text);
                e.size = text.len() as i64;
                e.mode = FileMode::ReadOnly;
                keep(&e.blob_sha256, text);
            } else if !self.is_markdown(&d.path) && e.size as u64 > self.cfg.assets.lazy_threshold_bytes {
                let stub = json::Json::Obj(vec![
                    ("uri".into(), json::Json::Str(d.uri.to_string())),
                    ("size".into(), json::Json::Int(e.size)),
                    ("sha256".into(), json::Json::Str(d.blob_sha256.clone())),
                    ("fetch".into(), json::Json::Str(format!("ord blob fetch {}", d.uri))),
                ]);
                let text = format!("{stub}\n").into_bytes();
                e.path.push_str(".ordstub.json");
                e.display_path = e.display_path.map(|p| p + ".ordstub.json");
                e.blob_sha256 = sha256::sha256_hex(&text);
                e.size = text.len() as i64;
                e.mode = FileMode::ReadOnly;
                e.materialization = Materialization::Stub;
                keep(&e.blob_sha256, text);
            }
            entries.push(e);
        }
        let mode = match q.index_mode {
            Some(IndexMode::Full) => IndexStyle::Full,
            Some(IndexMode::Summary) => IndexStyle::Summary,
            Some(IndexMode::Capped) => IndexStyle::Capped,
            None => s.index_mode,
        };
        let synthesized = self.synthesize(ctx, &q.slice_id, &docs, &entries, truncated, mode)?;
        self.store
            .record_audit(
                ctx,
                &AuditEntry {
                    actor: &ctx.principal_id,
                    act_as: ctx.act_chain.last().map(String::as_str),
                    action: "slice_mount",
                    target: None,
                    domain: None,
                    details: &json::Json::Obj(vec![
                        ("slice".into(), json::Json::Str(q.slice_id.clone())),
                        ("documents".into(), json::Json::Int(docs.len() as i64)),
                    ])
                    .to_string(),
                    at: now,
                },
            )
            .map_err(store_error)?;
        Ok(SliceManifest { seq, entries, synthesized, truncated, domains: s.domains.clone(), domain_prefixed: prefixed })
    }

    fn synthesize(
        &self,
        ctx: &CallerContext,
        id: &str,
        docs: &[Document],
        entries: &[ManifestEntry],
        truncated: bool,
        mode: IndexStyle,
    ) -> CpResult<Vec<SynthesizedFile>> {
        let now = self.now();
        let sources: BTreeSet<String> = docs.iter().map(|d| d.uri.to_string()).collect();
        let quads = self.store.query_quads(ctx, &QuadFilter { sources: Some(sources.clone()), ..Default::default() }, now).map_err(store_error)?;
        let mut trama = String::new();
        let mut stones: BTreeMap<String, DocumentTombstone> = BTreeMap::new();
        for q in &quads {
            trama.push_str(&q.to_trama_line());
            trama.push('\n');
            if q.object_kind == ObjectKind::Uri
                && !sources.contains(&q.object_value)
                && !stones.contains_key(&q.object_value)
                && let Some(u) = Uri::parse(&q.object_value)
                && let UriLookup::Tombstoned(t) = self.store.get_by_uri(ctx, &u, now).map_err(store_error)?
            {
                stones.insert(q.object_value.clone(), *t);
            }
        }
        let mut index = format!("# Slice `{id}`\n\n");
        let writable = entries.iter().filter(|e| e.mode == FileMode::ReadWrite).count();
        let _ = writeln!(index, "{} documents, {writable} of them editable. This file is generated.\n", entries.len());
        index.push_str("Edits and new files stay in this folder, and nobody else sees them, until `ord push` stores them.\n\n");
        if truncated {
            index.push_str("> Some documents were left out because of the slice's budget. Use `ord search` to find others.\n\n");
        }
        match mode {
            IndexStyle::Summary => {
                let mut by: BTreeMap<&str, usize> = BTreeMap::new();
                for e in entries {
                    *by.entry(e.path.rsplit_once('/').map_or(".", |x| x.0)).or_default() += 1;
                }
                index.push_str("| Folder | Documents |\n| --- | --- |\n");
                for (f, n) in by {
                    let _ = writeln!(index, "| {} | {n} |", cell(f));
                }
            }
            _ => {
                let cap = if mode == IndexStyle::Capped { 200 } else { usize::MAX };
                index.push_str("| Path | About | Type | Tier | Trust | Visibility | Access | Address |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
                let listed: BTreeSet<String> = docs.iter().take(cap).map(|d| d.uri.to_string()).collect();
                let openings = self.store.openings(ctx, &listed, now).map_err(store_error)?;
                // What a document was made from explains why it is trusted so little.
                let from: BTreeMap<String, &Document> = docs.iter().map(|d| (d.uri.to_string(), d)).collect();
                let derived = &self.cfg.prefix_map.derived_from_predicate;
                let weak = |d: &Document| {
                    let made_from = quads.iter().filter(|q| q.source_uri == d.uri && q.predicate == *derived).filter_map(|q| from.get(&q.object_value));
                    made_from
                        .min_by_key(|s| s.source_trust.rank())
                        .filter(|s| s.source_trust == d.source_trust && s.source_trust.rank() <= SourceTrust::Mixed.rank())
                };
                let paths: BTreeMap<&Uri, &str> = docs.iter().zip(entries).map(|(d, e)| (&d.uri, e.path.as_str())).collect();
                for (d, e) in docs.iter().zip(entries).take(cap) {
                    let access = if e.mode == FileMode::ReadWrite { "edit" } else { "read" };
                    let mut about = openings.get(&d.uri.to_string()).map_or_else(String::new, |o| introduce(o, d.source_trust));
                    if let Some(why) = self.outdated(ctx, d, &paths) {
                        about = format!("**Outdated: {why}.** {about}");
                    }
                    let trust = match weak(d) {
                        Some(s) => format!("{}, from `{}`", d.source_trust, s.path),
                        None => d.source_trust.to_string(),
                    };
                    let _ = writeln!(
                        index,
                        "| {} | {} | {} | {} | {} | {} | {access} | {} |",
                        cell(&e.path),
                        cell(about.trim()),
                        d.doc_type,
                        d.tier,
                        cell(&trust),
                        d.visibility,
                        d.uri
                    );
                }
                if entries.len() > cap {
                    let _ = writeln!(index, "\n{} more documents are not listed.", entries.len() - cap);
                }
            }
        }
        if !self.cfg.templates.is_empty() {
            index.push_str("\n## Templates\n\n");
            for (n, t) in &self.cfg.templates {
                let _ = writeln!(index, "- `{n}`: {}", t.description.replace('\n', " "));
            }
        }
        if !stones.is_empty() {
            index.push_str("\n## Cited documents that no longer exist\n\n");
            for (u, t) in &stones {
                let _ = writeln!(index, "- {u}: {} ({})", t.title.as_deref().unwrap_or("untitled"), t.reason);
            }
        }
        let file = |path: &str, content: String| SynthesizedFile { path: path.into(), content };
        let mut out = vec![file("_index.md", index), file("_graph/trama.jsonl", trama)];
        for (n, t) in &self.cfg.templates {
            out.push(file(&format!("_templates/{n}.md"), t.source.clone()));
        }
        if !stones.is_empty() {
            use ordinatio_core::json::JsonCodec;
            out.push(file("_tombstones.jsonl", stones.values().map(|t| format!("{}\n", t.to_json())).collect()));
        }
        Ok(out)
    }

    /// Why a document should not be followed any more. `paths` has names to prefer for
    /// what replaced it.
    fn outdated(&self, ctx: &CallerContext, d: &Document, paths: &BTreeMap<&Uri, &str>) -> Option<String> {
        match &d.superseded_by {
            Some(new) => {
                let name = paths.get(new).map(|p| (*p).to_owned()).or_else(|| self.find(ctx, &new.to_string()).ok().map(|n| full_path(&n)));
                Some(format!("superseded by `{}`", name.unwrap_or_else(|| new.to_string())))
            }
            None => (d.status != DocStatus::Active).then(|| d.status.to_string()),
        }
    }

    /// Drops what no document of the slice holds. Rendered texts are found by a hash that
    /// only their own reader was told.
    pub fn keep_slice_blobs(&self, ctx: &CallerContext, id: &str, shas: &mut Vec<String>) -> CpResult<()> {
        let known: BTreeSet<String> = self.slice_documents(ctx, id, None)?.0.into_iter().map(|d| d.blob_sha256).collect();
        let who = fingerprint(ctx);
        let cache = self.rendered.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        shas.retain(|x| known.contains(x) || cache.texts.contains_key(&(who.clone(), x.clone())));
        Ok(())
    }

    pub(crate) fn blobs_for(&self, ctx: &CallerContext, q: &GetBlobsRequest) -> CpResult<GetBlobsResponse> {
        let now = self.now();
        let who = fingerprint(ctx);
        let mut blobs = Vec::new();
        for sha in &q.sha256s {
            let cached = self.rendered.lock().unwrap_or_else(std::sync::PoisonError::into_inner).texts.get(&(who.clone(), sha.clone())).cloned();
            let bytes = match cached {
                Some(b) => Some(b),
                None if self.store.exists_scoped(ctx, sha, now).map_err(store_error)? => {
                    let b = self.blobs.get(sha).map_err(store_error)?;
                    // The hash of the raw text must not be a way around rendering.
                    b.filter(|b| may_see_raw(ctx) || !std::str::from_utf8(b).is_ok_and(|t| conditional::analyze(&t[commit::body_start(t)..]).has_conditionals))
                }
                None => None,
            };
            if let Some(b) = bytes {
                blobs.push(BlobItem { sha256: sha.clone(), content_base64: Some(base64::Bytes(b)), url: None });
            }
        }
        Ok(GetBlobsResponse { blobs })
    }

    /// Searches everything the caller may read, or only what is in `within`.
    pub fn search_documents(&self, ctx: &CallerContext, q: &SearchRequest, within: Option<&SliceFilter>) -> CpResult<SearchResponse> {
        const MOST: usize = 1000;
        let limit = q.limit.clamp(1, MOST as u32) as usize;
        let mut sq = SearchQuery {
            text: q.query.clone(),
            domain: q.domain.clone(),
            project: q.project.clone(),
            doc_type: q.doc_type.clone(),
            tier: q.tier,
            // Some more, so that outdated documents make room for others.
            limit: if within.is_some() { MOST } else { limit + 20 },
            any_word: false,
        };
        let active: BTreeSet<String> = match &q.active_slice {
            Some(s) => self.slice_documents(ctx, s, None)?.0.iter().map(|d| d.uri.to_string()).collect(),
            None => BTreeSet::new(),
        };
        let search = |sq: &SearchQuery| -> CpResult<Vec<StoredHit>> {
            let mut hits = self.store.search(ctx, sq, self.now()).map_err(store_error)?;
            hits.retain(|h| within.is_none_or(|f| f.matches(&h.doc)));
            Ok(hits)
        };
        let mut hits = search(&sq)?;
        // A question rarely has only words that the answer has too.
        sq.any_word = hits.is_empty() && sq.words().len() > 1;
        if sq.any_word {
            hits = search(&sq)?;
        }
        hits.sort_by_key(|h| h.doc.status != DocStatus::Active || h.doc.superseded_by.is_some());
        Ok(SearchResponse {
            only_some_words: Some(sq.any_word && !hits.is_empty()),
            hits: hits
                .into_iter()
                .take(limit)
                .map(|h| SearchHit {
                    in_active_slice: active.contains(&h.doc.uri.to_string()),
                    outdated: self.outdated(ctx, &h.doc, &BTreeMap::new()),
                    path: full_path(&h.doc),
                    uri: h.doc.uri,
                    title: h.title,
                    snippet: h.snippet,
                    tier: h.doc.tier,
                    source_trust: h.doc.source_trust,
                })
                .collect(),
        })
    }
}

/// `<domain>/<path>`, as the owner wrote it.
pub(crate) fn full_path(d: &Document) -> String {
    format!("{}/{}", d.domain, d.display_path.as_deref().unwrap_or(&d.path))
}

/// The title and the first sentence of a document, for choosing what to open. Readers of the
/// index may follow what it says, so text that came from outside gives only its title.
fn introduce(o: &Opening, trust: SourceTrust) -> String {
    let title = short(&o.title, 80);
    let first = o.text.lines().find(|l| l.starts_with(char::is_alphanumeric) && *l != o.title).unwrap_or("");
    let end = [". ", "? ", "! "].iter().filter_map(|x| first.find(x)).min().map_or(first.len(), |i| i + 1);
    match short(&first[..end], 160) {
        s if s.is_empty() || trust == SourceTrust::UntrustedExternal => title,
        s if title.is_empty() => s,
        s => format!("{title}: {s}"),
    }
}

/// At most `most` characters, cut between words.
fn short(s: &str, most: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match s.char_indices().nth(most) {
        Some((at, _)) => format!("{} …", s[..at].rsplit_once(' ').map_or(&s[..at], |x| x.0)),
        None => s,
    }
}

/// Everything about a caller that can change what a text looks like to them.
fn fingerprint(ctx: &CallerContext) -> String {
    let mut c = ctx.clone();
    c.expires_at = None;
    sha256::sha256_hex(format!("{c:?}").as_bytes())
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|")
}

fn tagged(path: &str, domain: &str, owner: &str, uri: &Uri) -> String {
    let who: String = owner.rsplit(':').next().unwrap_or(owner).chars().filter(char::is_ascii_alphanumeric).take(12).collect();
    let u = uri.ulid().to_string().to_ascii_lowercase();
    let cut = path.rfind('/').map_or(0, |i| i + 1);
    let (stem, ext) = match path[cut..].rfind('.').filter(|&i| i > 0) {
        Some(i) => path.split_at(cut + i),
        None => (path, ""),
    };
    format!("{stem}~{domain}-{who}-{}{ext}", &u[u.len() - 4..])
}
