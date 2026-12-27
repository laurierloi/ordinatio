//! Leases and runs of scheduled agents (T3-05), and exports to other systems (T3-04).
//! These rows have no row security of their own, so callers check rights first.

use crate::postgres::PostgresStore;
use crate::traits::{StoreError, StoreResult};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_pg::Param;

fn t(x: impl ToString) -> Param {
    Some(x.to_string())
}

pub struct NewRun<'a> {
    pub id: &'a str,
    pub role: &'a str,
    /// Names the scheduled moment. One window is worked on once.
    pub window: &'a str,
    pub agent: &'a str,
    pub act_as: Option<&'a str>,
    pub until: Timestamp,
    /// So many failures in a row stop a role for a day.
    pub max_failures: u64,
    pub now: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    Yours,
    /// Someone else works on this window, or it is done.
    Taken,
    /// The role failed too often.
    Stopped,
}

json_struct! {
    pub struct RunResult {
        /// `succeeded`, `failed` or `aborted`.
        pub status: String,
        pub model: Option<String>,
        pub prompt_sha256: Option<String>,
        pub uris_read: Vec<String>,
        pub tokens_in: i64,
        pub tokens_out: i64,
        /// Millionths of a US dollar, since fractions are inexact in JSON.
        pub cost_micro_usd: i64,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Export {
    /// Do it now, then report the result.
    New,
    /// It was done before; this was the answer.
    Done(String),
    /// Another worker is at it.
    Running,
}

json_struct! {
    pub struct Binding {
        pub uri: Uri,
        pub system: String,
        pub external_id: String,
        /// `pull`, `push` or `bidirectional`.
        pub direction: String,
        pub last_exported_version_id: Option<String>,
        pub last_etag: Option<String>,
        /// `active`, `stale`, `deleted_upstream` or `conflict`.
        pub upstream_state: String,
    }
}

/// How long a started export blocks others.
const EXPORT_MS: i64 = 10 * 60_000;

pub fn export_key(uri: &Uri, version: &str, system: &str, action: &str) -> String {
    sha256_hex(format!("{uri}\n{version}\n{system}\n{action}").as_bytes())
}

impl PostgresStore {
    pub fn claim_run(&self, r: &NewRun<'_>) -> StoreResult<Claim> {
        self.maintain(|c| {
            c.query("SELECT pg_advisory_xact_lock(hashtext('ordinatio:role:' || $1))", &[t(r.role)])?;
            let last = c.query(
                "SELECT status, finished_at > $2::TIMESTAMPTZ - interval '1 day' FROM runs WHERE role_id = $1 AND status <> 'running' ORDER BY started_at DESC LIMIT $3",
                &[t(r.role), t(r.now), t(r.max_failures)],
            )?;
            let failed = |x: &Vec<Option<String>>| x[0].as_deref() == Some("failed") && x[1].as_deref() == Some("t");
            if r.max_failures > 0 && last.len() as u64 >= r.max_failures && last.iter().all(failed) {
                return Ok(Claim::Stopped);
            }
            let n = c.execute(
                "INSERT INTO cron_leases VALUES ($1, $2, $3, $4, 'leased') ON CONFLICT (job_id, window_key) DO UPDATE \
                 SET lease_owner = excluded.lease_owner, leased_until = excluded.leased_until, status = 'leased' \
                 WHERE cron_leases.status = 'failed' OR (cron_leases.status = 'leased' AND cron_leases.leased_until <= $5)",
                &[t(r.role), t(r.window), t(r.id), t(r.until), t(r.now)],
            )?;
            if n == 0 {
                return Ok(Claim::Taken);
            }
            // A run whose lease ended without a report was cut off.
            c.execute(
                "UPDATE runs SET status = 'aborted', finished_at = $2 WHERE role_id = $1 AND status = 'running' \
                 AND NOT EXISTS (SELECT 1 FROM cron_leases l WHERE l.job_id = $1 AND l.lease_owner = runs.run_id AND l.leased_until > $2)",
                &[t(r.role), t(r.now)],
            )?;
            c.execute(
                "INSERT INTO runs (run_id, role_id, principal_id, act_as_id, status, started_at) VALUES ($1, $2, $3, $4, 'running', $5)",
                &[t(r.id), t(r.role), t(r.agent), r.act_as.map(str::to_owned), t(r.now)],
            )?;
            Ok(Claim::Yours)
        })
    }

    /// Role and number of proposals of a run that is still going on.
    pub fn open_run(&self, id: &str) -> StoreResult<Option<(String, u64)>> {
        let sql = "SELECT role_id, jsonb_array_length(proposals_created_json) FROM runs WHERE run_id = $1 AND status = 'running'";
        let r = self.maintain(|c| Ok(c.query(sql, &[t(id)])?))?;
        Ok(r.into_iter().next().and_then(|mut r| Some((r.remove(0)?, r.remove(0)?.parse().ok()?))))
    }

    /// Counts a proposal before it is written, so that parallel requests cannot pass the
    /// limit together. False when the limit is reached.
    pub fn count_proposal(&self, id: &str, path: &str, max: u64) -> StoreResult<bool> {
        let sql = "UPDATE runs SET proposals_created_json = CASE WHEN proposals_created_json ? $2 THEN proposals_created_json \
                   ELSE proposals_created_json || to_jsonb($2::TEXT) END WHERE run_id = $1 AND status = 'running' \
                   AND (proposals_created_json ? $2 OR jsonb_array_length(proposals_created_json) < $3::BIGINT)";
        self.maintain(|c| Ok(c.execute(sql, &[t(id), t(path), t(max)])? > 0))
    }

    /// Records how a run ended. False if it was not going on any more.
    pub fn finish_run(&self, id: &str, r: &RunResult, now: Timestamp) -> StoreResult<bool> {
        if !["succeeded", "failed", "aborted"].contains(&r.status.as_str()) {
            return Err(StoreError::Denied(format!("`{}` is not a way for a run to end", r.status)));
        }
        self.maintain(|c| {
            let n = c.execute(
                "UPDATE runs SET status = $2, model = $3, prompt_sha256 = $4, uris_read_json = $5, tokens_in = $6, tokens_out = $7, \
                 cost_usd = $8::NUMERIC / 1000000, finished_at = $9 WHERE run_id = $1 AND status = 'running'",
                &[
                    t(id),
                    t(&r.status),
                    r.model.clone(),
                    r.prompt_sha256.clone(),
                    t(r.uris_read.to_json()),
                    t(r.tokens_in),
                    t(r.tokens_out),
                    t(r.cost_micro_usd),
                    t(now),
                ],
            )?;
            let state = if r.status == "succeeded" { "done" } else { "failed" };
            c.execute("UPDATE cron_leases SET status = $2 WHERE lease_owner = $1", &[t(id), t(state)])?;
            Ok(n > 0)
        })
    }

    /// The newest runs, as JSON objects.
    pub fn runs(&self, limit: u32) -> StoreResult<Vec<Json>> {
        let sql = "SELECT to_jsonb(r) FROM runs r ORDER BY started_at DESC, run_id DESC LIMIT $1";
        Ok(self.maintain(|c| Ok(c.query(sql, &[t(limit)])?))?.into_iter().filter_map(|mut r| Json::parse(&r.pop().flatten()?).ok()).collect())
    }

    /// Starts an export unless the same one was made before.
    pub fn begin_export(&self, uri: &Uri, version: &str, system: &str, action: &str, now: Timestamp) -> StoreResult<(String, Export)> {
        let key = export_key(uri, version, system, action);
        let e = self.maintain(|c| {
            let n = c.execute(
                "INSERT INTO external_exports (idempotency_key, uri, system, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (idempotency_key) DO UPDATE \
                 SET created_at = excluded.created_at WHERE external_exports.response_json IS NULL AND external_exports.created_at <= $5",
                &[t(&key), t(uri), t(system), t(now), t(Timestamp(now.0 - EXPORT_MS))],
            )?;
            if n > 0 {
                return Ok(Export::New);
            }
            let r = c.query("SELECT response_json FROM external_exports WHERE idempotency_key = $1", &[t(&key)])?;
            Ok(match r.into_iter().next().and_then(|mut r| r.pop().flatten()) {
                Some(j) => Export::Done(j),
                None => Export::Running,
            })
        })?;
        Ok((key, e))
    }

    /// Stores the other system's answer, and which object there belongs to the document.
    pub fn finish_export(&self, key: &str, version: &str, external_id: &str, etag: Option<&str>, response: &Json, now: Timestamp) -> StoreResult<bool> {
        self.maintain(|c| {
            let r = c.query(
                "UPDATE external_exports SET external_id = $2, response_json = $3 WHERE idempotency_key = $1 AND response_json IS NULL RETURNING uri, system",
                &[t(key), t(external_id), t(response)],
            )?;
            let Some(mut r) = r.into_iter().next() else { return Ok(false) };
            let (system, uri) = (r.pop().flatten().unwrap_or_default(), r.pop().flatten().unwrap_or_default());
            let id = sha256_hex(format!("{uri}\n{system}\n{external_id}").as_bytes());
            c.execute(
                "INSERT INTO external_bindings (binding_id, uri, system, external_id, direction, last_exported_version_id, last_etag, last_synced_at) \
                 SELECT $1, $2, $3, $4, 'push', $5, $6, $7 WHERE EXISTS (SELECT 1 FROM documents WHERE uri = $2) \
                 ON CONFLICT (uri, system, external_id) DO UPDATE SET last_exported_version_id = excluded.last_exported_version_id, \
                 last_etag = excluded.last_etag, last_synced_at = excluded.last_synced_at, upstream_state = 'active', \
                 direction = CASE WHEN external_bindings.direction = 'pull' THEN 'bidirectional' ELSE external_bindings.direction END",
                &[t(id), t(uri), t(system), t(external_id), t(version), etag.map(str::to_owned), t(now)],
            )?;
            Ok(true)
        })
    }

    pub fn put_binding(&self, b: &Binding, now: Timestamp) -> StoreResult<()> {
        let id = sha256_hex(format!("{}\n{}\n{}", b.uri, b.system, b.external_id).as_bytes());
        self.maintain(|c| {
            c.execute(
                "INSERT INTO external_bindings (binding_id, uri, system, external_id, direction, last_exported_version_id, last_etag, upstream_state, last_synced_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (uri, system, external_id) DO UPDATE SET direction = excluded.direction, \
                 last_exported_version_id = coalesce(excluded.last_exported_version_id, external_bindings.last_exported_version_id), \
                 last_etag = excluded.last_etag, upstream_state = excluded.upstream_state, last_synced_at = excluded.last_synced_at",
                &[
                    t(id),
                    t(&b.uri),
                    t(&b.system),
                    t(&b.external_id),
                    t(&b.direction),
                    b.last_exported_version_id.clone(),
                    b.last_etag.clone(),
                    t(&b.upstream_state),
                    t(now),
                ],
            )?;
            Ok(())
        })
    }

    pub fn bindings(&self, uri: &Uri) -> StoreResult<Vec<Binding>> {
        let sql =
            "SELECT system, external_id, direction, last_exported_version_id, last_etag, upstream_state FROM external_bindings WHERE uri = $1 ORDER BY 1, 2";
        let rows = self.maintain(|c| Ok(c.query(sql, &[t(uri)])?))?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let mut r = r.into_iter();
                let mut n = || r.next().flatten();
                Binding {
                    uri: uri.clone(),
                    system: n().unwrap_or_default(),
                    external_id: n().unwrap_or_default(),
                    direction: n().unwrap_or_default(),
                    last_exported_version_id: n(),
                    last_etag: n(),
                    upstream_state: n().unwrap_or_default(),
                }
            })
            .collect())
    }

    /// Limits an imported document to those who can see its original (FR-35).
    pub fn set_upstream_acl(&self, uri: &Uri, acl: Option<&Json>) -> StoreResult<()> {
        self.maintain(|c| {
            c.execute("UPDATE documents SET upstream_acl_json = $2 WHERE uri = $1", &[t(uri), acl.map(ToString::to_string)])?;
            c.execute(
                "INSERT INTO events (event_id, event_type, domain, visibility, owner_id, emitted_at) \
                 SELECT 'refresh-' || gen_random_uuid(), 'policy_refresh', domain, 'shared', 'system', now() FROM documents WHERE uri = $1",
                &[t(uri)],
            )?;
            Ok(())
        })
    }
}
