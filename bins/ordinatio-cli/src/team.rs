//! Commands for the team database.

use crate::args::{Args, usage};
use crate::instance::{Fail, Instance, load_config, problem};
use crate::{Global, Out, Output, done, obj, st, strs};
use ordinatio_core::Capability;
use ordinatio_core::json::Json;
use ordinatio_engine::{desired_identities, new_id, system_clock};
use ordinatio_store::iam::{self, IamAdmin};
use ordinatio_store::postgres::{PostgresStore, migrate_schema};
use ordinatio_store::{LocalBlobs, StoreError};
use std::path::Path;

const HOW: &str = "ord admin setup, bootstrap, validate, diff, apply, export, grant, revoke, suspend, link-identity, or audit";

fn refused(e: StoreError) -> Fail {
    match e {
        StoreError::Denied(why) => problem("NotChanged", "Nothing was changed.", format!("{why}."), "Correct the command or `identities/`, then try again"),
        e => st(e),
    }
}

/// `90d`, `12h` or `30m`.
pub fn duration_ms(s: &str) -> Option<i64> {
    let (n, unit) = s.split_at_checked(s.len().checked_sub(1)?)?;
    let n: i64 = n.parse().ok().filter(|n| (1..=100_000).contains(n))?;
    Some(
        n * match unit {
            "d" => 86_400_000,
            "h" => 3_600_000,
            "m" => 60_000,
            _ => return None,
        },
    )
}

/// What is allowed, but rarely meant.
fn cautions(c: &[String]) -> String {
    c.iter().map(|x| format!("Caution: {x}\n")).collect()
}

pub fn admin(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["db", "for", "system", "limit", "config"], &["off"])?;
    let db = || a.get("db").ok_or_else(|| usage("--db is missing.", "Add --db \"host=... dbname=... user=...\"; put the password in ~/.pgpass"));
    let what = a.need(0, "command")?;
    let words = match what {
        "grant" | "revoke" => 3,
        "link-identity" => 4,
        "suspend" => 2,
        _ => 1,
    };
    a.at_most(words)?;
    if what == "setup" {
        let n = migrate_schema(db()?).map_err(st)?;
        return done(
            format!(
                "The database is ready ({n} new steps).\nNext: create login users that are members of scr_runtime, scr_maintenance, scr_auth and scr_admin\n"
            ),
            obj(vec![("ready", Json::Bool(true)), ("steps", Json::Int(n as i64))]),
        );
    }
    // On a server there is no synced folder, so the configuration can be named.
    let (cfg, me) = match a.get("config") {
        Some(d) => {
            let c = load_config(Path::new(d))?;
            (c, g.acting.clone().ok_or_else(|| usage("--as is missing.", "Add --as <your principal>, for example --as user:lead"))?)
        }
        None => {
            let i = Instance::find(g.ctx.as_deref())?;
            (i.config()?, g.acting.clone().unwrap_or_else(|| i.settings.principal.clone()))
        }
    };
    let want = desired_identities(&cfg);
    if what == "validate" {
        iam::validate(&want).map_err(|e| refused(StoreError::Denied(e)))?;
        let n = (want.principals.len(), want.providers.len());
        let c = cfg.cautions();
        let text = format!("`identities/` is valid: {} principals, {} sign-in services.\n{}", n.0, n.1, cautions(&c));
        return done(text, obj(vec![("valid", Json::Bool(true)), ("cautions", strs(&c))]));
    }
    let holds = |c: Capability| cfg.principals.get(&me).is_some_and(|p| p.capabilities.contains(&c));
    let need = match what {
        "audit" => Capability::AdminAudit,
        "link-identity" => Capability::AdminProviders,
        _ => Capability::AdminIam,
    };
    if !["diff", "export"].contains(&what) && !holds(need) {
        return Err(problem("Forbidden", "You cannot use this command.", format!("`{me}` does not hold `{need}`."), "Ask an administrator"));
    }
    if what == "bootstrap" {
        // A superuser connection prepares the schema and the first identities at once.
        iam::validate(&want).map_err(|e| refused(StoreError::Denied(e)))?;
        migrate_schema(db()?).map_err(st)?;
    }
    let mut adm = IamAdmin::connect(db()?).map_err(st)?;
    let now = system_clock();
    let event = new_id(now).to_string();
    let actor = iam::Actor { id: &me, event_id: &event, now };
    let cap = |n: usize| {
        let s = a.need(n, "capability")?;
        ordinatio_policy::parse_capability(s).map_err(|e| e.payload().boxed())
    };
    let empty = || obj(vec![("changed", Json::Bool(true))]);
    match what {
        "diff" => {
            let d = adm.diff(&want).map_err(st)?;
            let text = if d.is_empty() { "In sync.\n".into() } else { d.iter().map(|x| format!("{x}\n")).collect() };
            Ok(Output { text, json: obj(vec![("changes", strs(&d))]), code: if d.is_empty() { 0 } else { 2 } })
        }
        "apply" | "bootstrap" => {
            let d = adm.apply(&want, &actor).map_err(refused)?;
            let c = cfg.cautions();
            done(format!("Applied {} changes.\n{}", d.len(), cautions(&c)), obj(vec![("changes", strs(&d)), ("cautions", strs(&c))]))
        }
        "export" => {
            let f = adm.export().map_err(st)?;
            done(f.iter().map(|x| format!("{x}\n")).collect::<String>(), obj(vec![("facts", strs(&f))]))
        }
        "grant" => {
            let (who, cap) = (a.need(1, "principal")?, cap(2)?);
            let ms = a.get("for").and_then(duration_ms).ok_or_else(|| usage("Say for how long.", "ord admin grant <principal> <capability> --for 8h"))?;
            let systems: Vec<String> = a.all("system").into_iter().map(str::to_owned).collect();
            let until = ordinatio_core::Timestamp(now.0 + ms);
            adm.grant(who, cap, &systems, until, &actor).map_err(refused)?;
            done(format!("{who} holds {cap} until {until}\n"), obj(vec![("until", Json::Str(until.to_string()))]))
        }
        "revoke" => {
            let (who, cap) = (a.need(1, "principal")?, cap(2)?);
            if !adm.revoke(who, cap, &actor).map_err(refused)? {
                return Err(problem(
                    "NotGranted",
                    "Nothing was changed.",
                    format!("`{who}` was not given `{cap}` by hand."),
                    "Remove it from `identities/`, then run: ord admin apply",
                ));
            }
            done(format!("{who} no longer holds {cap} by hand\n"), empty())
        }
        "suspend" => {
            let who = a.need(1, "principal")?;
            adm.suspend(who, !a.flag("off"), &actor).map_err(refused)?;
            done(format!("{who} {}\n", if a.flag("off") { "can work again" } else { "is suspended, and all sessions have ended" }), empty())
        }
        "link-identity" => {
            let (provider, sub, who) = (a.need(1, "provider")?, a.need(2, "subject")?, a.need(3, "principal")?);
            adm.link(provider, sub, who, &actor).map_err(refused)?;
            done(format!("The account {sub} of {provider} now signs in as {who}\n"), empty())
        }
        "audit" => {
            let n = a.get("limit").map_or(Ok(50), |x| x.parse().map_err(|_| usage("--limit needs a number.", "--limit 50")))?;
            let rows = adm.audit(n).map_err(st)?;
            let text = rows.iter().map(|r| format!("{}\n", r.join("  "))).collect::<String>();
            let row =
                |r: &Vec<String>| obj(["at", "log", "actor", "action", "target", "details"].into_iter().zip(r.iter().map(|x| Json::Str(x.clone()))).collect());
            done(text, Json::Arr(rows.iter().map(row).collect()))
        }
        x => Err(usage(format!("There is no command `ord admin {x}`."), HOW)),
    }
}

pub fn migrate(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["to", "maintenance", "objects"], &[])?;
    a.at_most(0)?;
    let need =
        |n: &str| a.get(n).ok_or_else(|| usage(format!("--{n} is missing."), "ord migrate --to <connection> --maintenance <connection> --objects <dir>"));
    let s = g.open()?;
    let target = PostgresStore::connect(need("to")?, need("maintenance")?).map_err(st)?;
    let m = s.e.migrate_to(&target, &LocalBlobs::new(Path::new(need("objects")?))).map_err(st)?;
    let n = |v: usize| Json::Int(v as i64);
    done(
        format!(
            "Copied {} documents with {} versions, {} old addresses and {} markers. {} were there already.\n",
            m.documents, m.versions, m.aliases, m.tombstones, m.already_there
        ),
        obj(vec![
            ("documents", n(m.documents)),
            ("versions", n(m.versions)),
            ("aliases", n(m.aliases)),
            ("tombstones", n(m.tombstones)),
            ("already_there", n(m.already_there)),
        ]),
    )
}
