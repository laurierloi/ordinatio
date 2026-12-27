//! The engine over a team database and object storage. Only what differs from a synced
//! folder is here: one transaction instead of a journal, and work done on a schedule.

use crate::maintain::{Finding, Severity};
use crate::*;
use ordinatio_policy::{Action, authorize, may_share};
use std::collections::{BTreeMap, BTreeSet};

/// The server side. `machine` names this server in records.
pub struct Team {
    pub machine: String,
}

pub type TeamEngine = Engine<Team>;

impl Backend for Team {
    type Store = PostgresStore;
    type Blobs = Box<dyn BlobStore>;
    type Guard = ();

    /// Writers do not wait for each other: the database refuses a stale base version.
    fn guard(&self) -> StoreResult<()> {
        Ok(())
    }
    fn machine(&self) -> &str {
        &self.machine
    }
    fn newest(_: &TeamEngine) -> StoreResult<Timestamp> {
        Ok(Timestamp(0))
    }

    fn persist(e: &TeamEngine, ctx: &CallerContext, c: Change<'_>) -> StoreResult<i64> {
        match c {
            Change::Save { rec, alias, bytes, .. } => {
                e.step(Step::Checked)?;
                e.blobs.put(bytes)?;
                e.step(Step::BlobStored)?;
                let sharer = may_share(ctx, &rec.owner_id).is_ok();
                let alias = alias.map(AliasRecord::alias);
                let seq = e.store.commit_atomic(
                    ctx,
                    &AtomicCommit {
                        doc: &rec.document(),
                        version: &rec.version(),
                        derived: &e.derive(rec, bytes),
                        alias: alias.as_ref(),
                        expected_version_id: rec.parent_version_id.as_deref(),
                        // Who may only edit the text leaves the shares alone.
                        grants: sharer.then_some(&rec.grants),
                        shares: sharer.then_some(&rec.shares),
                        event: &rec.event(),
                    },
                )?;
                e.step(Step::Indexed)?;
                // Clean-up may have removed the object just before the transaction made
                // it needed again. From now on it is in use, so this settles it.
                if !e.blobs.has(&rec.sha256)? {
                    e.blobs.put(bytes)?;
                }
                Ok(seq)
            }
            Change::Delete(rec) => {
                let expected = rec.parent_version_id.as_deref().unwrap_or_default();
                e.store.soft_delete(ctx, &rec.uri, expected, &rec.version(), &rec.event())
            }
            Change::Feedback(f) => e.store.put_feedback(ctx, f).map(|()| 0),
        }
    }

    fn has_unsaved_edits(_: &TeamEngine, _: &Document) -> StoreResult<bool> {
        Ok(false)
    }
}

/// Objects seen without a user, with the time of the first sighting.
pub type Unused = BTreeMap<String, Timestamp>;

impl TeamEngine {
    /// Removes expired documents. An edit, a pin or a promotion that comes first wins.
    pub fn reap(&self) -> StoreResult<Vec<String>> {
        let now = self.now();
        let mut out = Vec::new();
        for d in self.store.expired(now)? {
            let open = open_to_domain(&d);
            let cited = self.store.is_cited(&d.uri, &self.cfg.prefix_map.derived_from_predicate)?;
            let stone = DocumentTombstone {
                uri: d.uri.clone(),
                domain: d.domain.clone(),
                doc_type: d.doc_type.clone(),
                // Markers are visible to the whole domain, so private ones say nothing.
                title: open.then(|| d.display_path.clone().unwrap_or_else(|| d.path.clone())),
                author_id: open.then(|| d.owner_id.clone()),
                act_as_id: None,
                last_version_id: Some(d.current_version_id.clone()),
                last_blob_sha256: Some(d.blob_sha256.clone()),
                summary_hint: None,
                reason: TombstoneReason::TtlExpired,
                created_at: now,
                expired_at: d.expires_at.unwrap_or(now),
            };
            let event = expire_event(&d, &new_id(now).to_string(), now);
            if self.store.expire_cas(&d.uri, &d.current_version_id, now, cited.then_some(&stone), &event)? {
                out.push(format!("{}/{}", d.domain, d.path));
            }
        }
        Ok(out)
    }

    /// Deletes objects that have had no user for `grace_ms`. `seen` carries over from the
    /// last call. Uploads whose transaction is still running stay safe.
    pub fn collect_garbage(&self, seen: &mut Unused, grace_ms: i64) -> StoreResult<usize> {
        let now = self.now();
        let used = self.store.used_blobs()?;
        let idle: BTreeSet<String> = self.blobs.list()?.into_iter().filter(|s| !used.contains(s)).collect();
        seen.retain(|s, _| idle.contains(s));
        let mut n = 0;
        for s in idle {
            if now.0 - seen.entry(s.clone()).or_insert(now).0 < grace_ms {
                continue;
            }
            if self.store.if_unused(&s, || self.blobs.delete(&s))? {
                seen.remove(&s);
                n += 1;
            }
        }
        Ok(n)
    }

    /// Erases a document and its history for good (FR-32). The caller must ask the
    /// person first; nothing can bring it back.
    pub fn purge(&self, ctx: &CallerContext, what: &str) -> CpResult<Uri> {
        let now = self.now();
        let d = match Uri::parse(what) {
            Some(u) => self.store.any(ctx, &u.to_string()).map_err(store_error)?,
            None => None,
        };
        let d = d.map_or_else(|| self.find(ctx, what), Ok)?;
        let mut seen = d.clone();
        seen.deleted_at = None;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        authorize(ctx, &seen, &grants, Action::HardDelete, now).map_err(|e| denied(&e))?;
        if d.legal_hold {
            return Err(unprocessable(
                "LegalHold",
                format!("`{}` was not erased.", d.path),
                "It is on legal hold.",
                format!("When the hold may end: ord hold {} --off", d.uri),
            ));
        }
        let shas: BTreeSet<String> = self.store.versions(ctx, &d.uri).map_err(store_error)?.into_iter().map(|v| v.blob_sha256).collect();
        let uri = d.uri.to_string();
        let entry = AuditEntry {
            actor: &ctx.principal_id,
            act_as: ctx.act_chain.last().map(String::as_str),
            action: "hard_purge",
            target: Some(&uri),
            domain: Some(&d.domain),
            details: "{}",
            at: now,
        };
        self.store.purge(&d.uri, now, &entry).map_err(store_error)?;
        for s in shas {
            self.store.if_unused(&s, || self.blobs.delete(&s)).map_err(store_error)?;
        }
        Ok(d.uri)
    }

    /// A document under legal hold does not expire and cannot be erased.
    pub fn hold(&self, ctx: &CallerContext, what: &str, on: bool) -> CpResult<Uri> {
        let d = self.may_hold(ctx, what)?;
        let uri = d.uri.to_string();
        self.store.set_legal_hold(&d.uri, on, &Self::hold_entry(ctx, &uri, &d.domain, on, self.now())).map_err(store_error)?;
        Ok(d.uri)
    }

    /// Compares the database with the object storage (T4-07). Changes nothing.
    pub fn fsck_team(&self) -> StoreResult<Vec<Finding>> {
        let mut out = Vec::new();
        let there: BTreeSet<String> = self.blobs.list()?.into_iter().collect();
        for sha in self.store.used_blobs()? {
            let state = if !there.contains(&sha) {
                "is missing"
            } else if matches!(self.blobs.get(&sha), Err(StoreError::Corrupt(_))) {
                "is damaged"
            } else {
                continue;
            };
            let fix = "Restore it from the storage's version history or the latest backup".to_owned();
            out.push(Finding { severity: Severity::Error, code: "MissingObject", what: format!("object {sha} {state}"), fix });
        }
        for (kind, what) in self.store.contradictions()? {
            let (severity, code, fix) = match kind.as_str() {
                "MissingVersion" => (Severity::Error, "MissingVersion", "Restore the database to an earlier moment"),
                "BrokenLink" => (Severity::Warning, "BrokenLink", "Correct or remove the link"),
                "DanglingAlias" => (Severity::Warning, "DanglingAlias", "The target expired without being cited; no action is needed"),
                _ => (Severity::Warning, "IncompleteTombstone", "No action is possible"),
            };
            out.push(Finding { severity, code, what, fix: fix.into() });
        }
        out.extend(self.cautions());
        Ok(out)
    }
}

/// The identities of a configuration, in the form in which the database holds them.
pub fn desired_identities(c: &Config) -> iam::Desired {
    let list = |s: &Scope| match s {
        Scope::All => vec!["*".to_owned()],
        Scope::Only(v) => v.iter().cloned().collect(),
    };
    let principals = c
        .principals
        .values()
        .map(|p| iam::DesiredPrincipal {
            id: p.id.clone(),
            kind: p.kind,
            floor: p.model_policy_floor,
            domains: list(&p.domains),
            projects: list(&p.projects),
            roles: p.roles.clone(),
            groups: p.groups.clone(),
            capabilities: p.capabilities.clone(),
            identities: p.identities.clone(),
            tools: p.tools.iter().cloned().collect(),
            export_systems: p.export_systems.iter().cloned().collect(),
        })
        .collect();
    let provider = |p: &ordinatio_config::Provider| iam::DesiredProvider {
        id: p.id.clone(),
        kind: p.kind.to_string(),
        issuer: p.issuer.clone(),
        settings: p.settings.clone(),
    };
    iam::Desired { principals, providers: c.providers.values().map(provider).collect() }
}
