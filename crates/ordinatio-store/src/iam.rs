//! Brings the identity tables in line with `identities/*.yaml` (section 7.5), and makes
//! single changes by hand.
//!
//! Everything runs as `scr_admin`, in one transaction, under a lock, and leaves a line in
//! `iam_audit_log`. Rows marked `imperative` belong to `ord admin grant` and are never
//! touched when files are applied.

use crate::traits::{StoreError, StoreResult};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_pg::{Connection, Param, array};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredPrincipal {
    pub id: String,
    pub kind: PrincipalKind,
    pub floor: ModelPolicy,
    /// `*` stands for all.
    pub domains: Vec<String>,
    pub projects: Vec<String>,
    pub roles: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    /// Provider and subject.
    pub identities: BTreeSet<(String, String)>,
    pub tools: Vec<String>,
    /// Limits `connector:export`; empty means no limit.
    pub export_systems: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredProvider {
    pub id: String,
    pub kind: String,
    pub issuer: String,
    pub settings: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Desired {
    pub principals: Vec<DesiredPrincipal>,
    pub providers: Vec<DesiredProvider>,
}

/// One difference, for example `+ grant user:me doc:read`.
pub type Change = String;

pub struct IamAdmin {
    c: Connection,
}

type Facts = BTreeMap<String, BTreeSet<String>>;

const KINDS: [&str; 7] = ["provider", "principal", "group", "member", "role", "grant", "identity"];

fn t(s: impl ToString) -> Param {
    Some(s.to_string())
}

fn settings_json(m: &BTreeMap<String, Vec<String>>) -> Json {
    Json::Obj(m.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
}

fn filter_json(systems: &[String]) -> Option<String> {
    (!systems.is_empty()).then(|| Json::Obj(vec![("systems".into(), systems.to_vec().to_json())]).to_string())
}

fn filter_of(p: &DesiredPrincipal, c: Capability) -> Option<String> {
    if c == Capability::ConnectorExport { filter_json(&p.export_systems) } else { None }
}

fn wanted(want: &Desired) -> Facts {
    let mut f = Facts::new();
    let mut add = |k: &str, v: String| {
        f.entry(k.into()).or_default().insert(v);
    };
    for p in &want.providers {
        add("provider", format!("{} {} {} {}", p.id, p.kind, p.issuer, settings_json(&p.settings)));
    }
    for p in &want.principals {
        add("principal", format!("{} {} {} {} {} {}", p.id, p.kind, p.floor, array(&p.domains), array(&p.projects), array(&p.tools)));
        for g in &p.groups {
            add("group", g.clone());
            add("member", format!("{g} {}", p.id));
        }
        for r in &p.roles {
            add("role", format!("{} {r}", p.id));
        }
        for c in &p.capabilities {
            let filter = filter_of(p, *c).map(|x| format!(" {x}")).unwrap_or_default();
            add("grant", format!("{} {c}{filter}", p.id));
        }
        for (provider, sub) in &p.identities {
            add("identity", format!("{provider} {sub} {}", p.id));
        }
    }
    f
}

/// PostgreSQL quotes list items only when needed, and JSON with spaces. Use one form.
fn plain_list(l: &str) -> String {
    array(l.trim_matches(['{', '}']).split(',').filter(|x| !x.is_empty()).map(|x| x.trim_matches('"')))
}
fn plain_json(l: &str) -> String {
    let Ok(Json::Obj(mut o)) = Json::parse(l) else { return l.to_owned() };
    o.sort_by(|a, b| a.0.cmp(&b.0));
    Json::Obj(o).to_string()
}

fn stored(c: &mut Connection) -> StoreResult<Facts> {
    let mut f = Facts::new();
    for (k, sql) in [
        ("provider", "SELECT provider_id, kind, issuer, settings FROM identity_providers WHERE managed_by = 'declarative'"),
        ("principal", "SELECT principal_id, kind, model_policy_floor, domains, projects, tools FROM principals WHERE managed_by = 'declarative'"),
        ("group", "SELECT group_id FROM groups WHERE managed_by = 'declarative'"),
        ("member", "SELECT group_id, principal_id FROM group_memberships WHERE managed_by = 'declarative'"),
        ("role", "SELECT principal_id, role_id FROM principal_roles WHERE managed_by = 'declarative'"),
        ("grant", "SELECT principal_id, cap_id, resource_filter FROM capability_grants WHERE managed_by = 'declarative'"),
        ("identity", "SELECT provider_id, external_sub, principal_id FROM external_identities WHERE linked_by = 'identities'"),
    ] {
        for r in c.query(sql, &[])? {
            let mut v: Vec<String> = r.into_iter().flatten().collect();
            match k {
                "principal" => v[3..].iter_mut().for_each(|l| *l = plain_list(l)),
                "provider" => v[3] = plain_json(&v[3]),
                "grant" if v.len() > 2 => v[2] = plain_json(&v[2]),
                _ => {}
            }
            f.entry(k.into()).or_default().insert(v.join(" "));
        }
    }
    Ok(f)
}

fn changes(have: &Facts, want: &Facts) -> Vec<Change> {
    let none = BTreeSet::new();
    let mut out = Vec::new();
    for k in KINDS {
        let (h, w) = (have.get(k).unwrap_or(&none), want.get(k).unwrap_or(&none));
        out.extend(h.difference(w).map(|x| format!("- {k} {x}")));
        out.extend(w.difference(h).map(|x| format!("+ {k} {x}")));
    }
    out
}

/// Checks that need no database. The configuration loader has already checked names.
pub fn validate(want: &Desired) -> Result<(), String> {
    let admin = |p: &DesiredPrincipal| p.kind == PrincipalKind::Human && p.capabilities.contains(&Capability::AdminIam);
    if !want.principals.iter().any(admin) {
        return Err("no person holds admin:iam, so nobody could change identities afterwards".into());
    }
    for p in want.principals.iter().filter(|p| p.kind == PrincipalKind::Agent) {
        if let Some(c) = p.capabilities.iter().find(|c| !ordinatio_policy::agent_may_hold(**c)) {
            return Err(format!("the agent {} cannot hold {c}", p.id));
        }
    }
    if let Some(p) = want.principals.iter().find(|p| p.id.contains(' ')) {
        return Err(format!("the name `{}` contains a space", p.id));
    }
    let mut seen = BTreeSet::new();
    for p in &want.principals {
        for i in &p.identities {
            check_subject(&i.1)?;
            if !want.providers.iter().any(|x| x.id == i.0) {
                return Err(format!("`{}` uses the unknown provider `{}`", p.id, i.0));
            }
            if !seen.insert(i) {
                return Err(format!("the subject `{}` of `{}` is used twice", i.1, i.0));
            }
        }
    }
    Ok(())
}

/// INV-06: subjects are fixed names, never addresses that can change hands.
fn check_subject(sub: &str) -> Result<(), String> {
    if sub.is_empty() || sub.contains('@') || sub.contains(char::is_whitespace) {
        return Err(format!("`{sub}` is not a fixed subject. Use the number or code that the provider never changes, not an e-mail address"));
    }
    Ok(())
}

/// Who asks for a change, for the log and the event.
pub struct Actor<'a> {
    pub id: &'a str,
    pub event_id: &'a str,
    pub now: Timestamp,
}

/// Ends all sessions of `who`, tells clients to look again, and writes the log line. If
/// any part fails, the change itself is undone.
fn finish(c: &mut Connection, a: &Actor<'_>, action: &str, target: Option<&str>, details: Json, who: &BTreeSet<&str>) -> StoreResult<()> {
    c.execute("UPDATE principals SET token_epoch = token_epoch + 1 WHERE principal_id = ANY ($1::TEXT[])", &[Some(array(who))])?;
    c.execute(
        "INSERT INTO iam_audit_log (actor_id, action, target, details, created_at) VALUES ($1, $2, $3, $4, $5)",
        &[t(a.id), t(action), target.map(str::to_owned), t(details), t(a.now)],
    )?;
    c.execute(
        "INSERT INTO events (event_id, event_type, domain, visibility, owner_id, emitted_at) VALUES ($1, 'policy_refresh', '*', 'shared', $2, $3)",
        &[t(a.event_id), t(a.id), t(a.now)],
    )?;
    Ok(())
}

fn lock(c: &mut Connection) -> StoreResult<()> {
    c.query("SELECT pg_advisory_xact_lock(hashtext('ordinatio:iam_sync'))", &[])?;
    Ok(())
}

fn known(c: &mut Connection, principal: &str) -> StoreResult<()> {
    match c.query("SELECT 1 FROM principals WHERE principal_id = $1", &[t(principal)])?.is_empty() {
        true => Err(StoreError::Denied(format!("there is no principal `{principal}`"))),
        false => Ok(()),
    }
}

/// An active person who can still administer identities (no lockout).
fn has_admin(c: &mut Connection) -> StoreResult<bool> {
    let sql = "SELECT 1 FROM principals p JOIN capability_grants g USING (principal_id) WHERE p.kind = 'human' AND NOT p.suspended \
               AND g.cap_id = 'admin:iam' AND g.managed_by = 'declarative' LIMIT 1";
    Ok(!c.query(sql, &[])?.is_empty())
}

impl IamAdmin {
    /// `info` must log in as a member of `scr_admin`.
    pub fn connect(info: &str) -> StoreResult<Self> {
        let mut c = Connection::connect(info)?;
        c.exec("SET ROLE scr_admin; SET search_path = public, pg_temp; SET client_min_messages = warning")?;
        Ok(Self { c })
    }

    pub fn diff(&mut self, want: &Desired) -> StoreResult<Vec<Change>> {
        Ok(changes(&stored(&mut self.c)?, &wanted(want)))
    }

    /// Applies all differences or none. Returns what changed.
    pub fn apply(&mut self, want: &Desired, a: &Actor<'_>) -> StoreResult<Vec<Change>> {
        validate(want).map_err(StoreError::Denied)?;
        self.c.transaction(|c| {
            lock(c)?;
            let done = changes(&stored(c)?, &wanted(want));
            if done.is_empty() {
                return Ok(done);
            }
            // Removals first: a subject may move from one principal to another.
            for x in done.iter().filter(|x| x.starts_with("- ")) {
                let w: Vec<&str> = x[2..].splitn(4, ' ').collect();
                match w[0] {
                    "grant" => {
                        c.execute("DELETE FROM capability_grants WHERE principal_id = $1 AND cap_id = $2 AND managed_by = 'declarative'", &[t(w[1]), t(w[2])])?
                    }
                    "role" => {
                        c.execute("DELETE FROM principal_roles WHERE principal_id = $1 AND role_id = $2 AND managed_by = 'declarative'", &[t(w[1]), t(w[2])])?
                    }
                    "member" => c.execute(
                        "DELETE FROM group_memberships WHERE group_id = $1 AND principal_id = $2 AND managed_by = 'declarative'",
                        &[t(w[1]), t(w[2])],
                    )?,
                    "identity" => c.execute(
                        "DELETE FROM external_identities WHERE provider_id = $1 AND external_sub = $2 AND linked_by = 'identities'",
                        &[t(w[1]), t(w[2])],
                    )?,
                    "group" => c.execute("DELETE FROM groups WHERE group_id = $1 AND managed_by = 'declarative'", &[t(w[1])])?,
                    "provider" if !want.providers.iter().any(|p| p.id == w[1]) => {
                        c.execute("DELETE FROM identity_providers WHERE provider_id = $1 AND managed_by = 'declarative'", &[t(w[1])])?
                    }
                    "principal" if !want.principals.iter().any(|p| p.id == w[1]) => {
                        c.execute("DELETE FROM principals WHERE principal_id = $1 AND managed_by = 'declarative'", &[t(w[1])])?
                    }
                    _ => 0,
                };
            }
            for p in &want.providers {
                c.execute(
                    "INSERT INTO identity_providers (provider_id, kind, issuer, settings) VALUES ($1,$2,$3,$4) ON CONFLICT (provider_id) DO UPDATE \
                     SET kind = excluded.kind, issuer = excluded.issuer, settings = excluded.settings, managed_by = 'declarative'",
                    &[t(&p.id), t(&p.kind), t(&p.issuer), t(settings_json(&p.settings))],
                )?;
            }
            for p in &want.principals {
                c.execute(
                    "INSERT INTO principals (principal_id, kind, model_policy_floor, domains, projects, tools) \
                     VALUES ($1,$2,$3,$4::TEXT[],$5::TEXT[],$6::TEXT[]) ON CONFLICT (principal_id) DO UPDATE SET kind = excluded.kind, \
                     model_policy_floor = excluded.model_policy_floor, domains = excluded.domains, projects = excluded.projects, tools = excluded.tools, \
                     managed_by = 'declarative'",
                    &[t(&p.id), t(p.kind), t(p.floor), Some(array(&p.domains)), Some(array(&p.projects)), Some(array(&p.tools))],
                )?;
                for g in &p.groups {
                    c.execute("INSERT INTO groups (group_id, display_name) VALUES ($1, $1) ON CONFLICT DO NOTHING", &[t(g)])?;
                    c.execute("INSERT INTO group_memberships (group_id, principal_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[t(g), t(&p.id)])?;
                }
                for r in &p.roles {
                    c.execute("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[t(&p.id), t(r)])?;
                }
                for x in &p.capabilities {
                    c.execute(
                        "INSERT INTO capability_grants (principal_id, cap_id, source_key, resource_filter) VALUES ($1, $2, 'identities', $3) \
                         ON CONFLICT DO NOTHING",
                        &[t(&p.id), t(x), filter_of(p, *x)],
                    )?;
                }
                for (provider, sub) in &p.identities {
                    let n = c.execute(
                        "INSERT INTO external_identities (provider_id, external_sub, principal_id, linked_by) VALUES ($1, $2, $3, 'identities') \
                         ON CONFLICT (provider_id, external_sub) DO UPDATE SET linked_by = 'identities' WHERE external_identities.principal_id = $3",
                        &[t(provider), t(sub), t(&p.id)],
                    )?;
                    if n == 0 {
                        return Err(StoreError::Denied(format!("the subject `{sub}` of `{provider}` is already linked to someone else")));
                    }
                }
            }
            if !has_admin(c)? {
                return Err(StoreError::Denied("nobody could administer identities afterwards".into()));
            }
            let who: BTreeSet<&str> = done
                .iter()
                .filter_map(|x| {
                    let w: Vec<&str> = x[2..].split(' ').collect();
                    match w[0] {
                        "group" | "provider" => None,
                        "member" => w.get(2).copied(),
                        "identity" => w.get(3).copied(),
                        _ => w.get(1).copied(),
                    }
                })
                .collect();
            finish(c, a, "iam_apply", None, Json::Obj(vec![("changes".into(), done.to_json())]), &who)?;
            Ok(done)
        })
    }

    /// Gives a right for a limited time.
    pub fn grant(&mut self, who: &str, cap: Capability, systems: &[String], until: Timestamp, a: &Actor<'_>) -> StoreResult<()> {
        if until <= a.now {
            return Err(StoreError::Denied("a right given by hand must end in the future".into()));
        }
        self.c.transaction(|c| {
            lock(c)?;
            known(c, who)?;
            c.execute(
                "INSERT INTO capability_grants (principal_id, cap_id, resource_filter, managed_by, expires_at) VALUES ($1, $2, $3, 'imperative', $4) \
                 ON CONFLICT (principal_id, cap_id, managed_by) DO UPDATE SET resource_filter = excluded.resource_filter, expires_at = excluded.expires_at",
                &[t(who), t(cap), filter_json(systems), t(until)],
            )?;
            let d = Json::Obj(vec![("capability".into(), cap.to_json()), ("until".into(), until.to_json()), ("systems".into(), systems.to_vec().to_json())]);
            finish(c, a, "grant", Some(who), d, &[who].into())
        })
    }

    /// Takes back a right that was given by hand. False if there was none.
    pub fn revoke(&mut self, who: &str, cap: Capability, a: &Actor<'_>) -> StoreResult<bool> {
        self.c.transaction(|c| {
            lock(c)?;
            let n = c.execute("DELETE FROM capability_grants WHERE principal_id = $1 AND cap_id = $2 AND managed_by = 'imperative'", &[t(who), t(cap)])?;
            if n > 0 {
                finish(c, a, "revoke", Some(who), Json::Obj(vec![("capability".into(), cap.to_json())]), &[who].into())?;
            }
            Ok(n > 0)
        })
    }

    /// Stops a principal at once, or lets it work again.
    pub fn suspend(&mut self, who: &str, on: bool, a: &Actor<'_>) -> StoreResult<()> {
        self.c.transaction(|c| {
            lock(c)?;
            known(c, who)?;
            c.execute("UPDATE principals SET suspended = $2 WHERE principal_id = $1", &[t(who), t(on)])?;
            if !has_admin(c)? {
                return Err(StoreError::Denied("nobody could administer identities afterwards".into()));
            }
            finish(c, a, if on { "suspend" } else { "unsuspend" }, Some(who), Json::Obj(vec![]), &[who].into())
        })
    }

    /// Lets a sign-in service's account act as a principal.
    pub fn link(&mut self, provider: &str, sub: &str, who: &str, a: &Actor<'_>) -> StoreResult<()> {
        check_subject(sub).map_err(StoreError::Denied)?;
        self.c.transaction(|c| {
            lock(c)?;
            known(c, who)?;
            if c.query("SELECT 1 FROM identity_providers WHERE provider_id = $1", &[t(provider)])?.is_empty() {
                return Err(StoreError::Denied(format!("there is no provider `{provider}`")));
            }
            let n = c.execute(
                "INSERT INTO external_identities (provider_id, external_sub, principal_id, linked_by) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                &[t(provider), t(sub), t(who), t(a.id)],
            )?;
            if n == 0 {
                return Err(StoreError::Denied(format!("the subject `{sub}` of `{provider}` is already linked")));
            }
            let d = Json::Obj(vec![("provider".into(), Json::Str(provider.into())), ("sub".into(), Json::Str(sub.into()))]);
            finish(c, a, "link_identity", Some(who), d, &[who].into())
        })
    }

    /// Newest lines of both logs: time, log, actor, action, target, details.
    pub fn audit(&mut self, limit: u32) -> StoreResult<Vec<Vec<String>>> {
        let at = "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
        let sql = format!(
            "SELECT at, log, actor_id, action, coalesce(target, ''), details FROM ( \
               SELECT {at} AS at, created_at, id, 'identity' AS log, actor_id, action, target, details::TEXT FROM iam_audit_log \
               UNION ALL SELECT {at}, created_at, id, 'data', actor_id || coalesce(' for ' || act_as_id, ''), action, target_uri, details::TEXT FROM data_audit_log) x \
             ORDER BY created_at DESC, id DESC LIMIT $1"
        );
        Ok(self.c.query(&sql, &[t(limit)])?.into_iter().map(|r| r.into_iter().map(Option::unwrap_or_default).collect()).collect())
    }

    /// Every fact in the tables, and the rights given by hand, for `ord admin export`.
    pub fn export(&mut self) -> StoreResult<Vec<String>> {
        let mut out: Vec<String> =
            stored(&mut self.c)?.into_iter().flat_map(|(k, v)| v.into_iter().map(move |x| format!("{k} {x}")).collect::<Vec<_>>()).collect();
        let by_hand = "SELECT principal_id || ' ' || cap_id || coalesce(' ' || resource_filter::TEXT, '') || ' until ' || expires_at FROM capability_grants \
                       WHERE managed_by = 'imperative' ORDER BY 1";
        out.extend(self.c.query(by_hand, &[])?.into_iter().filter_map(|mut r| r.pop().flatten()).map(|x| format!("grant-by-hand {x}")));
        let linked = "SELECT provider_id || ' ' || external_sub || ' ' || principal_id || ' by ' || linked_by FROM external_identities WHERE linked_by <> 'identities' ORDER BY 1";
        out.extend(self.c.query(linked, &[])?.into_iter().filter_map(|mut r| r.pop().flatten()).map(|x| format!("identity-by-hand {x}")));
        let stopped = "SELECT principal_id FROM principals WHERE suspended ORDER BY 1";
        out.extend(self.c.query(stopped, &[])?.into_iter().filter_map(|mut r| r.pop().flatten()).map(|x| format!("suspended {x}")));
        Ok(out)
    }
}
