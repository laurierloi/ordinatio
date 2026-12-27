//! `ord migrate`: moves a synced folder into a team database (FR-23).

use crate::*;
use ordinatio_store::PostgresStore;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Migrated {
    pub documents: usize,
    pub already_there: usize,
    pub versions: usize,
    pub aliases: usize,
    pub tombstones: usize,
    pub objects: usize,
}

impl Engine {
    /// Copies every document with its history. The folder stays as it is, and running
    /// the command again adds only what is missing.
    pub fn migrate_to(&self, target: &PostgresStore, objects: &dyn BlobStore) -> StoreResult<Migrated> {
        let _l = self.lock()?;
        let (_, waiting) = self.catch_up(false)?;
        if !waiting.is_empty() {
            return Err(StoreError::Io(format!("files from {} have not all arrived; sync first", waiting.join(", "))));
        }
        let forks = self.store.forks()?;
        if let Some(f) = forks.first() {
            return Err(StoreError::Io(format!("{} conflicts are open, for example {}; resolve them first", forks.len(), f.uri)));
        }
        let mut out = Migrated::default();
        // Objects first, so that no document ever points at missing content.
        let anyone = CallerContext {
            principal_id: String::new(),
            kind: PrincipalKind::Service,
            act_chain: vec![],
            roles: Default::default(),
            groups: Default::default(),
            capabilities: Default::default(),
            domains: Scope::All,
            projects: Scope::All,
            model_policy_floor: ModelPolicy::None,
            is_dreaming: false,
            expires_at: None,
        };
        let docs = self.store.all_documents()?;
        for d in &docs {
            for v in self.store.versions(&anyone, &d.uri)? {
                if let Some(b) = self.blobs.get(&v.blob_sha256)? {
                    objects.put(&b)?;
                    out.objects += 1;
                }
            }
        }
        for d in &docs {
            let versions = self.store.versions(&anyone, &d.uri)?;
            let grants = self.store.grants(&anyone, &d.uri)?;
            let bytes = self.blobs.get(&d.blob_sha256)?.ok_or_else(|| StoreError::Corrupt(format!("object {} of {} is missing", d.blob_sha256, d.uri)))?;
            let rec = self.record_from_document(&anyone, d, d.updated_at)?;
            let derived = if d.deleted_at.is_some() { Derived::default() } else { self.derive(&rec, &bytes) };
            if target.import(d, &versions, &grants, &self.store.all_shares(&d.uri)?, &derived)? {
                out.documents += 1;
                out.versions += versions.len();
            } else {
                out.already_there += 1;
            }
        }
        for a in self.store.aliases()? {
            target.import_alias(&a)?;
            out.aliases += 1;
        }
        for t in self.store.tombstones()? {
            target.import_tombstone(&t)?;
            out.tombstones += 1;
        }
        Ok(out)
    }
}
