//! Handing documents to another instance (T3-08). What leaves has nothing in it about the
//! people here, and what arrives waits in quarantine until a person vouches for it.

use crate::care::IDENTITY;
use crate::*;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::json_struct;
use ordinatio_parser::conditional::{self, RenderContext};
use ordinatio_parser::set_fields;
use ordinatio_policy::{Action, Finding, authorize, scan_secret_bytes};
use ordinatio_protocol::{ControlPlaneError, CpResult};
use std::collections::{BTreeMap, BTreeSet};

pub const BUNDLE_FORMAT: u32 = 1;
const MAX_DOCUMENTS: usize = 10_000;

json_struct! {
    pub struct BundleEntry {
        /// `<domain>/<path>` at the source.
        pub path: String,
        pub uri: Uri,
        pub sha256: String,
        pub size: i64,
    }
}
json_struct! {
    pub struct BundleManifest {
        pub format: u32,
        /// The instance that the documents come from.
        pub instance: String,
        /// Sorted by path.
        pub documents: Vec<BundleEntry>,
    }
}
json_struct! {
    pub struct BundleFile {
        pub path: String,
        pub content_base64: base64::Bytes,
    }
}
json_struct! {
    /// A complete bundle, before it is packed into one file.
    pub struct Bundle {
        pub manifest: BundleManifest,
        pub files: Vec<BundleFile>,
    }
}
json_struct! {
    pub struct ExportReport {
        pub bundle: Bundle,
        /// Documents that stay here, with the reason.
        pub skipped: Vec<Skipped>,
    }
}
json_struct! {
    pub struct ImportReport {
        pub bundle_id: String,
        /// `<domain>/<folder>` where everything waits.
        pub folder: String,
        pub imported: Vec<String>,
        /// Files that an earlier import of the same bundle brought.
        pub present: Vec<String>,
        /// What to look at in the imported files. Older servers leave it out.
        pub warnings: Option<Vec<Skipped>>,
        pub skipped: Vec<Skipped>,
    }
}

impl BundleManifest {
    /// The same documents always give the same name.
    pub fn id(&self) -> String {
        sha256::sha256_hex(self.to_json().to_string().as_bytes())[..16].to_owned()
    }
}

/// What to export.
pub enum Selection<'a> {
    Documents(&'a [String]),
    Project { name: &'a str, domain: Option<&'a str> },
}

fn damaged(why: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError::unprocessable(ErrorPayload::new("DamagedBundle", "The bundle was not imported.", why, "Ask the sender for a new copy"))
}

impl<B: Backend> Engine<B> {
    /// Collects documents for another instance. With `strip` those that may not leave are
    /// left out; without it they stop the export.
    pub fn export_bundle(&self, ctx: &CallerContext, what: &Selection<'_>, strip: bool) -> CpResult<ExportReport> {
        let now = self.now();
        if !ctx.capabilities.contains(&Capability::DocExport) {
            return Err(denied(&ordinatio_policy::Denial::MissingCapability(Capability::DocExport)));
        }
        let mut docs: BTreeMap<String, Document> = BTreeMap::new();
        let mut take = |d: Document| docs.insert(format!("{}/{}", d.domain, d.path), d);
        match what {
            Selection::Documents(all) => {
                for w in *all {
                    let d = self.find(ctx, w)?;
                    let d = self.subject_of(ctx, d).map_err(store_error)?;
                    if let Some(s) = self.description_of(ctx, &d).map_err(store_error)? {
                        take(s);
                    }
                    take(d);
                }
            }
            Selection::Project { name, domain } => {
                for d in self.store.documents(ctx).map_err(store_error)? {
                    let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
                    if d.project.as_deref() == Some(*name) && domain.is_none_or(|x| x == d.domain) && authorize(ctx, &d, &grants, Action::Read, now).is_ok() {
                        take(d);
                    }
                }
            }
        }
        if docs.is_empty() || docs.len() > MAX_DOCUMENTS {
            return Err(unprocessable(
                "NothingToExport",
                "No bundle was made.",
                format!("{} documents match, and a bundle holds 1 to {MAX_DOCUMENTS}.", docs.len()),
                "Name other documents",
            ));
        }
        let mut skipped = Vec::new();
        let mut out = Vec::new();
        for (path, d) in &docs {
            match self.sanitized(ctx, d, now) {
                Ok(b) => out.push((path.clone(), d, b)),
                Err(e) if strip && e.status != 500 => skipped.push(Skipped { path: path.clone(), error: *e.error }),
                Err(e) => return Err(e),
            }
        }
        if out.is_empty() {
            return Err(unprocessable("NothingToExport", "No bundle was made.", "None of these documents may leave.", "Share them first, or choose others"));
        }
        for (_, d, _) in &out {
            let e = AuditEntry {
                actor: &ctx.principal_id,
                act_as: ctx.act_chain.last().map(String::as_str),
                action: "doc_export",
                target: Some(&d.uri.to_string()),
                domain: Some(&d.domain),
                details: "{\"transfer\":true}",
                at: now,
            };
            self.store.record_audit(ctx, &e).map_err(store_error)?;
        }
        let entry = |(path, d, b): &(String, &Document, Vec<u8>)| BundleEntry {
            path: path.clone(),
            uri: d.uri.clone(),
            sha256: sha256::sha256_hex(b),
            size: b.len() as i64,
        };
        let manifest = BundleManifest { format: BUNDLE_FORMAT, instance: self.cfg.instance_id.clone(), documents: out.iter().map(entry).collect() };
        let files = out.into_iter().map(|(path, _, b)| BundleFile { path, content_base64: base64::Bytes(b) }).collect();
        Ok(ExportReport { bundle: Bundle { manifest, files }, skipped })
    }

    /// The bytes that may leave: no owner, no access settings, no text for some readers only.
    fn sanitized(&self, ctx: &CallerContext, d: &Document, now: Timestamp) -> CpResult<Vec<u8>> {
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, d, &grants, Action::Export, now).map_err(|e| denied(&e))?;
        let no = |why: &str, fix: &str| unprocessable("NotExportable", format!("`{}/{}` was not exported.", d.domain, d.path), why, fix);
        if d.visibility != Visibility::Shared {
            return Err(no("Only documents that are shared with everyone here can leave.", "Share it, or add --strip-private to leave it out"));
        }
        let q = QuadFilter { sources: Some([d.uri.to_string()].into()), ..Default::default() };
        for q in self.store.query_quads(ctx, &q, now).map_err(store_error)?.iter().filter(|q| q.object_kind == ObjectKind::Uri) {
            // Links to other systems are fine. A link to a guarded document may name it.
            if Uri::parse(&q.object_value).is_some()
                && self.store.any(ctx, &q.object_value).map_err(store_error)?.is_none_or(|t| t.visibility != Visibility::Shared)
            {
                return Err(no("It links to a document that is private, limited to some people, or gone.", "Remove the link, or share its target"));
            }
        }
        let bytes = self.blobs.get(&d.blob_sha256).and_then(|b| b.ok_or(StoreError::NotFound)).map_err(store_error)?;
        let bare: Vec<(&'static str, Option<String>)> = IDENTITY.iter().chain(&["model_policy", "no_dream"]).map(|k| (*k, None)).collect();
        let heal = |e: ordinatio_parser::HealError| ControlPlaneError::unprocessable(e.payload(&d.path));
        let out = if self.is_markdown(&d.path) {
            let bytes = set_fields(&bytes, &bare).map_err(heal)?;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let at = commit::body_start(&text);
            let a = conditional::analyze(&text[at..]);
            // As someone reads it who has no role, no group and no rights.
            let nobody = RenderContext {
                roles: BTreeSet::new(),
                groups: BTreeSet::new(),
                capabilities: BTreeSet::new(),
                domain: String::new(),
                project: None,
                tier: String::new(),
            };
            if a.has_conditionals { format!("{}{}", &text[..at], a.render(&text[at..], &nobody).text).into_bytes() } else { bytes }
        } else if self.described(&d.path).is_some() {
            asset::unwrap(&set_fields(&asset::wrap(&bytes), &bare).map_err(heal)?)
        } else {
            bytes
        };
        let found = scan_secret_bytes(&out);
        if !found.is_empty() {
            return Err(ControlPlaneError::unprocessable(Finding::payload(&d.path, &found)));
        }
        Ok(out)
    }

    /// Puts the documents of a bundle into the quarantine folder of a domain.
    pub fn import_bundle(&self, ctx: &CallerContext, b: &Bundle, domain: &str) -> CpResult<ImportReport> {
        let Some(folder) = &self.cfg.transfers_path else {
            return Err(unprocessable(
                "NoTransferFolder",
                "The bundle was not imported.",
                "This instance has no folder for documents from elsewhere.",
                "Set `policy.transfers_path` in scriptorium.toml",
            ));
        };
        let Some(dom) = self.cfg.domains.get(domain).filter(|_| ctx.domains.contains(domain)) else { return Err(hidden()) };
        let m = &b.manifest;
        if m.format != BUNDLE_FORMAT {
            return Err(damaged(format!("Its format {} is not known here.", m.format)));
        }
        if m.documents.len() > MAX_DOCUMENTS || m.documents.len() != b.files.len() {
            return Err(damaged("Its list and its files differ."));
        }
        let mut seen = BTreeSet::new();
        for (e, f) in m.documents.iter().zip(&b.files) {
            let c = &f.content_base64.0;
            if e.path != f.path || !seen.insert(&e.path) || e.size != c.len() as i64 || e.sha256 != sha256::sha256_hex(c) {
                return Err(damaged(format!("`{}` is not what its list says.", f.path)));
            }
        }
        let _l = self.lock().map_err(store_error)?;
        let id = m.id();
        let one_domain = m.documents.iter().filter_map(|e| e.path.split_once('/')).map(|p| p.0).collect::<BTreeSet<_>>().len() == 1;
        let place = |p: &str| format!("{folder}/{id}/{}", if one_domain { p.split_once('/').map_or(p, |x| x.1) } else { p });
        let mut r = ImportReport {
            bundle_id: id.clone(),
            folder: format!("{domain}/{folder}/{id}"),
            imported: vec![],
            present: vec![],
            warnings: Some(vec![]),
            skipped: vec![],
        };

        // New addresses first, so that links between the documents go on working.
        let mut address: BTreeMap<String, Uri> = BTreeMap::new();
        for e in &m.documents {
            let path = place(&e.path);
            let rule = ordinatio_parser::PathRule::best(&self.cfg.path_rules, &path).and_then(|r| r.doc_type.clone());
            let own = e.uri.doc_type().to_owned();
            let ty = if dom.allowed_types.is_empty() || dom.allowed_types.contains(&own) { own } else { rule.unwrap_or_else(|| dom.defaults.doc_type.clone()) };
            let asset = !self.is_markdown(&path);
            // A file without frontmatter gets the type of its folder, like any other.
            let ty = if asset { self.asset_record(ctx, domain, &path, None, new_id(self.now()), self.now())?.doc_type } else { ty };
            let u = match self.store.holder(ctx, domain, &path).map_err(store_error)? {
                Some(d) => d.uri,
                None => Uri::new(domain, &ty, new_id(self.now())).ok_or_else(|| damaged(format!("`{}` has no valid type.", e.path)))?,
            };
            address.insert(e.uri.to_string(), u);
        }
        let moved = |t: &str| address.iter().fold(t.to_owned(), |t, (from, to)| t.replace(from, &to.to_string()));
        let visibility = |path: &str| {
            let rule = ordinatio_parser::PathRule::best(&self.cfg.path_rules, path).and_then(|r| r.visibility);
            rule.unwrap_or(Visibility::Private).to_string()
        };
        let settings = |path: &str, uri: &Uri, from: &Uri| {
            let mut f: Vec<(&'static str, Option<String>)> = IDENTITY.iter().map(|k| (*k, None)).collect();
            f.retain(|x| !matches!(x.0, "uri" | "domain" | "visibility" | "source_trust" | "tier"));
            f.extend([
                ("uri", Some(uri.to_string())),
                ("type", Some(uri.doc_type().to_owned())),
                ("domain", Some(domain.to_owned())),
                ("tier", Some(Tier::Working.to_string())),
                ("visibility", Some(visibility(path))),
                ("model_policy", Some(ModelPolicy::LocalOnly.to_string())),
                ("no_dream", Some("true".into())),
                ("source_trust", Some(SourceTrust::UntrustedExternal.to_string())),
                ("external_ref", Some(from.to_string())),
            ]);
            f
        };
        let given: BTreeMap<String, &[u8]> = b.files.iter().map(|f| (place(&f.path), &f.content_base64.0[..])).collect();
        for e in &m.documents {
            let path = place(&e.path);
            let (uri, bytes) = (&address[&e.uri.to_string()], given[&path]);
            let shown = format!("{domain}/{path}");
            if self.described(&path).is_some_and(|a| given.contains_key(&a)) {
                continue; // Goes with its file.
            }
            if let Some(d) = self.store.holder(ctx, domain, &path).map_err(store_error)? {
                if authorize(ctx, &d, &self.store.grants(ctx, &d.uri).map_err(store_error)?, Action::Read, self.now()).is_ok() {
                    r.present.push(shown);
                } else {
                    r.skipped.push(Skipped { path: shown, error: *hidden().error });
                }
                continue;
            }
            let refuse = |e: ordinatio_parser::HealError| ControlPlaneError::unprocessable(e.payload(&path));
            let mut noted = Vec::new();
            let done = (|| {
                let mut opts = SaveOptions { minted: Some(uri.ulid()), ..Default::default() };
                if self.is_markdown(&path) {
                    let t = std::str::from_utf8(bytes).map_err(|_| refuse(ordinatio_parser::HealError::NotUtf8))?;
                    let t = set_fields(moved(t).as_bytes(), &settings(&path, uri, &e.uri)).map_err(refuse)?;
                    return self.save(ctx, domain, &path, &t, None, opts);
                }
                // The settings of a file without frontmatter stand beside it.
                let at = format!("{path}{}", asset::SUFFIX);
                if self.described(&at).is_some() {
                    let t = given.get(&at).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                    let t = set_fields(&asset::wrap(moved(&t).as_bytes()), &settings(&path, uri, &e.uri)).map_err(refuse)?;
                    noted = self.save(ctx, domain, &at, &asset::unwrap(&t), None, SaveOptions::default())?.response.warnings;
                }
                opts.minted = Some(uri.ulid());
                self.save(ctx, domain, &path, bytes, None, opts)
            })();
            match done {
                Ok(s) => {
                    noted.extend(s.response.warnings);
                    r.warnings.get_or_insert_default().extend(noted.into_iter().map(|error| Skipped { path: shown.clone(), error }));
                    r.imported.push(shown);
                }
                Err(e) if e.status == 500 => return Err(e),
                Err(e) => r.skipped.push(Skipped { path: shown, error: *e.error }),
            }
        }
        let details = Json::Obj(vec![("bundle".into(), Json::Str(id)), ("from".into(), Json::Str(m.instance.clone()))]).to_string();
        let e = AuditEntry {
            actor: &ctx.principal_id,
            act_as: ctx.act_chain.last().map(String::as_str),
            action: "transfer_import",
            target: Some(&r.folder),
            domain: Some(domain),
            details: &details,
            at: self.now(),
        };
        self.store.record_audit(ctx, &e).map_err(store_error)?;
        Ok(r)
    }
}

/// Reads the JSON form of a manifest.
pub fn parse_manifest(t: &str) -> CpResult<BundleManifest> {
    let j = Json::parse(t).map_err(|e| damaged(format!("Its list cannot be read: {e}.")))?;
    BundleManifest::from_json(&j).map_err(|e| damaged(format!("Its list cannot be read: {}.", e.0)))
}
