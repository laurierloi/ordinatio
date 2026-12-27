//! Principals, sign-ins and their state in the database. Runs as `scr_auth`, which can
//! read identities and write nothing but the state of sign-ins.

use crate::token::scope_from;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_pg::{Param, array};
use ordinatio_policy::{DelegationError, agent_may_hold, delegate};
use ordinatio_store::postgres::Pool;
use ordinatio_store::{StoreError, StoreResult};
use std::collections::BTreeMap;

pub struct People {
    pool: Pool,
    pub max_depth: usize,
}

/// What a principal may do at this moment.
#[derive(Clone, Debug)]
pub struct Live {
    pub ctx: CallerContext,
    pub epoch: i64,
    pub tools: Vec<String>,
    /// Systems for `connector:export`; empty means all.
    pub systems: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Provider {
    pub id: String,
    pub kind: String,
    pub issuer: String,
    settings: BTreeMap<String, Vec<String>>,
}
impl Provider {
    pub fn all(&self, k: &str) -> &[String] {
        self.settings.get(k).map_or(&[], Vec::as_slice)
    }
    pub fn one(&self, k: &str) -> Option<&str> {
        self.all(k).first().map(String::as_str)
    }
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub principal: String,
}

pub struct NewSession<'a> {
    pub id: &'a str,
    pub principal: &'a str,
    pub provider: &'a str,
    pub sub: &'a str,
    /// The sign-in service's own name for its session.
    pub idp_session: Option<&'a str>,
    pub refresh: &'a str,
    pub expires: Timestamp,
}

pub enum Refreshed {
    Ok(Session),
    /// The token is unknown, used before, or its session has ended.
    No,
}

fn t(x: impl ToString) -> Param {
    Some(x.to_string())
}

fn list(x: Option<String>) -> Vec<String> {
    x.and_then(|x| Vec::from_json(&Json::parse(&x).ok()?).ok()).unwrap_or_default()
}

impl People {
    pub fn connect(info: &str, max_depth: usize) -> StoreResult<Self> {
        Ok(People { pool: Pool::connect(info, "scr_auth", 8)?, max_depth })
    }

    /// `None` for unknown and suspended principals alike.
    pub fn live(&self, id: &str, now: Timestamp) -> StoreResult<Option<Live>> {
        let rows = self.pool.run(|c| {
            Ok(c.query(
                "SELECT kind, token_epoch, model_policy_floor, to_json(domains), to_json(projects), to_json(tools), \
                 (SELECT json_agg(role_id) FROM principal_roles r WHERE r.principal_id = p.principal_id), \
                 (SELECT json_agg(group_id) FROM group_memberships m WHERE m.principal_id = p.principal_id), \
                 (SELECT json_agg(DISTINCT cap_id) FROM capability_grants g WHERE g.principal_id = p.principal_id AND (expires_at IS NULL OR expires_at > $2)), \
                 (SELECT json_agg(resource_filter) FROM capability_grants g WHERE g.principal_id = p.principal_id AND cap_id = 'connector:export' \
                    AND (expires_at IS NULL OR expires_at > $2)) \
                 FROM principals p WHERE principal_id = $1 AND NOT suspended",
                &[t(id), t(now)],
            )?)
        })?;
        let Some(r) = rows.into_iter().next() else { return Ok(None) };
        let mut r = r.into_iter();
        let mut next = move || r.next().flatten();
        let bad = || StoreError::Corrupt(format!("the principal `{id}` is damaged"));
        let kind = next().and_then(|k| PrincipalKind::parse(&k)).ok_or_else(bad)?;
        let epoch = next().and_then(|e| e.parse().ok()).ok_or_else(bad)?;
        let floor = next().and_then(|f| ModelPolicy::parse(&f)).ok_or_else(bad)?;
        let (domains, projects, tools) = (list(next()), list(next()), list(next()));
        let (roles, groups, caps) = (list(next()), list(next()), list(next()));
        // One grant without a limit lifts the limits of the others.
        let filters = next().and_then(|f| Json::parse(&f).ok());
        let systems = match filters {
            Some(Json::Arr(v)) if v.iter().all(|f| matches!(f, Json::Obj(_))) => {
                v.iter().filter_map(|f| Vec::<String>::from_json(f.get("systems")?).ok()).flatten().collect()
            }
            _ => vec![],
        };
        let capabilities = caps.iter().filter_map(|c| Capability::parse(c)).filter(|c| kind != PrincipalKind::Agent || agent_may_hold(*c)).collect();
        Ok(Some(Live {
            ctx: CallerContext {
                principal_id: id.to_owned(),
                kind,
                act_chain: vec![],
                roles: roles.into_iter().collect(),
                groups: groups.into_iter().collect(),
                capabilities,
                domains: scope_from(domains),
                projects: scope_from(projects),
                model_policy_floor: floor,
                is_dreaming: false,
                expires_at: None,
            },
            epoch,
            tools,
            systems,
        }))
    }

    /// Every principal of a chain, or `None` if one of them cannot act now.
    pub fn chain(&self, ids: &[String], now: Timestamp) -> StoreResult<Option<Vec<Live>>> {
        let mut out = Vec::new();
        for id in ids {
            match self.live(id, now)? {
                Some(l) => out.push(l),
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    pub fn delegate(&self, chain: &[Live], now: Timestamp) -> Result<CallerContext, DelegationError> {
        delegate(&chain.iter().map(|l| l.ctx.clone()).collect::<Vec<_>>(), self.max_depth, now)
    }

    pub fn providers(&self) -> StoreResult<Vec<Provider>> {
        let rows = self.pool.run(|c| Ok(c.query("SELECT provider_id, kind, issuer, settings FROM identity_providers ORDER BY provider_id", &[])?))?;
        let one = |r: Vec<Option<String>>| {
            let mut r = r.into_iter().map(Option::unwrap_or_default);
            let (id, kind, issuer) = (r.next()?, r.next()?, r.next()?);
            let Ok(Json::Obj(o)) = Json::parse(&r.next()?) else { return None };
            let settings = o.into_iter().filter_map(|(k, v)| Some((k, Vec::from_json(&v).ok()?))).collect();
            Some(Provider { id, kind, issuer, settings })
        };
        Ok(rows.into_iter().filter_map(one).collect())
    }

    /// INV-06: only the provider and its fixed subject lead to a principal.
    pub fn by_subject(&self, provider: &str, sub: &str) -> StoreResult<Option<String>> {
        let sql = "SELECT principal_id FROM external_identities WHERE provider_id = $1 AND external_sub = $2";
        Ok(self.pool.run(|c| Ok(c.query(sql, &[t(provider), t(sub)])?))?.pop().and_then(|mut r| r.pop().flatten()))
    }

    /// Remembers one step of a sign-in under a secret. Only the secret's hash is stored.
    pub fn remember(&self, secret: &str, step: &str, data: &Json, until: Timestamp, now: Timestamp) -> StoreResult<()> {
        self.pool.run(|c| {
            c.execute("DELETE FROM auth_pending WHERE expires_at <= $1", &[t(now)])?;
            c.execute("INSERT INTO auth_pending VALUES ($1, $2, $3, $4)", &[t(sha256_hex(secret.as_bytes())), t(step), t(data), t(until)])?;
            Ok(())
        })
    }

    /// Returns a step and forgets it, so that it works once.
    pub fn take(&self, secret: &str, step: &str, now: Timestamp) -> StoreResult<Option<Json>> {
        let sql = "DELETE FROM auth_pending WHERE key_sha256 = $1 AND step = $2 AND expires_at > $3 RETURNING data";
        let r = self.pool.run(|c| Ok(c.query(sql, &[t(sha256_hex(secret.as_bytes())), t(step), t(now)])?))?;
        Ok(r.into_iter().next().and_then(|mut r| Json::parse(&r.pop().flatten()?).ok()))
    }

    pub fn look(&self, secret: &str, step: &str, now: Timestamp) -> StoreResult<Option<Json>> {
        self.look_hashed(&sha256_hex(secret.as_bytes()), step, now)
    }
    pub fn look_hashed(&self, hash: &str, step: &str, now: Timestamp) -> StoreResult<Option<Json>> {
        let sql = "SELECT data FROM auth_pending WHERE key_sha256 = $1 AND step = $2 AND expires_at > $3";
        let r = self.pool.run(|c| Ok(c.query(sql, &[t(hash), t(step), t(now)])?))?;
        Ok(r.into_iter().next().and_then(|mut r| Json::parse(&r.pop().flatten()?).ok()))
    }
    pub fn replace_hashed(&self, hash: &str, data: &Json) -> StoreResult<bool> {
        self.pool.run(|c| Ok(c.execute("UPDATE auth_pending SET data = $2 WHERE key_sha256 = $1", &[t(hash), t(data)])? > 0))
    }

    pub fn begin(&self, s: &NewSession<'_>, now: Timestamp) -> StoreResult<()> {
        self.pool.run(|c| {
            c.execute("DELETE FROM auth_sessions WHERE expires_at <= $1", &[t(now)])?;
            c.execute(
                "INSERT INTO auth_sessions (session_id, principal_id, provider_id, external_sub, idp_session, refresh_sha256, token_epoch, created_at, expires_at) \
                 SELECT $1, principal_id, $3, $4, $5, $6, token_epoch, $7, $8 FROM principals WHERE principal_id = $2",
                &[
                    t(s.id),
                    t(s.principal),
                    t(s.provider),
                    t(s.sub),
                    s.idp_session.map(str::to_owned),
                    t(sha256_hex(s.refresh.as_bytes())),
                    t(now),
                    t(s.expires),
                ],
            )?;
            Ok(())
        })
    }

    /// Exchanges a refresh token for a new one.
    pub fn refresh(&self, old: &str, new: &str, now: Timestamp) -> StoreResult<Refreshed> {
        let (old, new) = (sha256_hex(old.as_bytes()), sha256_hex(new.as_bytes()));
        self.pool.run(|c| {
            let r = c.query(
                "UPDATE auth_sessions s SET refresh_sha256 = $2, used_sha256 = (array_append(used_sha256, $1::TEXT))[greatest(1, cardinality(used_sha256) - 98):] \
                 FROM principals p WHERE p.principal_id = s.principal_id AND NOT p.suspended AND p.token_epoch = s.token_epoch \
                 AND refresh_sha256 = $1 AND ended_at IS NULL AND expires_at > $3 RETURNING session_id, s.principal_id",
                &[t(&old), t(&new), t(now)],
            )?;
            if let Some(mut r) = r.into_iter().next() {
                let principal = r.pop().flatten().unwrap_or_default();
                return Ok(Refreshed::Ok(Session { id: r.pop().flatten().unwrap_or_default(), principal }));
            }
            // A token that was used before is in the wrong hands, on one side or the other.
            c.execute("UPDATE auth_sessions SET ended_at = $2 WHERE $1 = ANY (used_sha256) AND ended_at IS NULL", &[t(&old), t(now)])?;
            Ok(Refreshed::No)
        })
    }

    pub fn is_open(&self, session: &str, now: Timestamp) -> StoreResult<bool> {
        let sql = "SELECT 1 FROM auth_sessions WHERE session_id = $1 AND ended_at IS NULL AND expires_at > $2";
        Ok(!self.pool.run(|c| Ok(c.query(sql, &[t(session), t(now)])?))?.is_empty())
    }

    pub fn end(&self, session: &str, now: Timestamp) -> StoreResult<()> {
        let sql = "UPDATE auth_sessions SET ended_at = $2 WHERE session_id = $1 AND ended_at IS NULL";
        self.pool.run(|c| Ok(c.execute(sql, &[t(session), t(now)]).map(|_| ())?))
    }

    /// Ends sessions because the sign-in service says so: one of its sessions, or all of a
    /// person's.
    pub fn end_external(&self, provider: &str, sub: Option<&str>, idp_session: Option<&str>, now: Timestamp) -> StoreResult<u64> {
        let sql = "UPDATE auth_sessions SET ended_at = $4 WHERE provider_id = $1 AND ended_at IS NULL \
                   AND ($2::TEXT IS NULL OR external_sub = $2) AND ($3::TEXT IS NULL OR idp_session = $3) AND ($2::TEXT IS NOT NULL OR $3::TEXT IS NOT NULL)";
        self.pool.run(|c| Ok(c.execute(sql, &[t(provider), sub.map(str::to_owned), idp_session.map(str::to_owned), t(now)])?))
    }

    /// Current `token_epoch` values, for noticing revocations quickly.
    pub fn epochs(&self, ids: &[String]) -> StoreResult<Vec<i64>> {
        let sql = "SELECT principal_id, token_epoch FROM principals WHERE principal_id = ANY ($1::TEXT[]) AND NOT suspended";
        let r = self.pool.run(|c| Ok(c.query(sql, &[Some(array(ids))])?))?;
        let m: BTreeMap<String, i64> = r.into_iter().filter_map(|mut r| Some((r.remove(0)?, r.remove(0)?.parse().ok()?))).collect();
        Ok(ids.iter().map(|i| m.get(i).copied().unwrap_or(-1)).collect())
    }
}
