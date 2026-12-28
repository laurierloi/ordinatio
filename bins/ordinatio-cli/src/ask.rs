//! `ord request`, `ord approve` and `ord action`: an agent asks, a person decides, and the
//! command runs once with the person's rights.

use crate::args::{Args, usage};
use crate::instance::{Fail, io_problem, problem};
use crate::{Global, Out, Output, clean, cp, done, obj, run, validate};
use ordinatio_config::Config;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::{ErrorPayload, PrincipalKind};
use ordinatio_engine::{RequestView, command_line};
use std::path::Path;
use std::process::{Command, Stdio};

const HOW: &str = "ord request \"<why>\" -- promote <uri> --to canonical";

/// Where requests are kept: here, or on a server.
pub trait Requests {
    fn ask(&self, command: &[String], why: &str, domain: Option<&str>) -> Result<(String, RequestView), Fail>;
    fn all(&self) -> Result<Vec<RequestView>, Fail>;
    fn one(&self, what: &str) -> Result<RequestView, Fail>;
    fn approve(&self, what: &str, version: &str) -> Result<RequestView, Fail>;
}

/// Some commands exist only with a team server.
fn not_here(command: &[String]) -> Option<ErrorPayload> {
    let what = if command.first().is_some_and(|c| c == "purge") {
        "`ord purge`"
    } else if command.first().is_some_and(|c| c.ends_with("share")) && command.iter().any(|a| a == "--link") {
        "`--link`"
    } else {
        return None;
    };
    Some(ErrorPayload::new("NotHere", format!("{what} needs a team server."), "This is a synced folder.", "ord help"))
}

fn here(mut v: RequestView) -> RequestView {
    v.problem = v.problem.or_else(|| not_here(&v.command));
    v
}

impl Requests for crate::Session {
    fn ask(&self, command: &[String], why: &str, domain: Option<&str>) -> Result<(String, RequestView), Fail> {
        if let Some(p) = not_here(command) {
            return Err(p.boxed());
        }
        let (path, r) = self.e.request(&self.ctx, command, why, domain).map_err(cp)?;
        Ok((path, self.e.request_view(&self.ctx, &r.uri.to_string()).map_err(cp)?))
    }
    fn all(&self) -> Result<Vec<RequestView>, Fail> {
        Ok(self.e.requests(&self.ctx).map_err(cp)?.into_iter().map(here).collect())
    }
    fn one(&self, what: &str) -> Result<RequestView, Fail> {
        self.e.request_view(&self.ctx, what).map(here).map_err(cp)
    }
    fn approve(&self, what: &str, version: &str) -> Result<RequestView, Fail> {
        // Closing a request that cannot run would lose the decision.
        if let Some(p) = self.one(what)?.problem {
            return Err(p.boxed());
        }
        self.e.approve(&self.ctx, what, version).map_err(cp)
    }
}

pub fn request(raw: &[String], at: &dyn Requests) -> Out {
    let a = Args::parse(raw, &["domain"], &[])?;
    a.at_most(1)?;
    let why = a.positional.first().ok_or_else(|| usage("The reason is missing.", HOW))?;
    if a.rest.is_empty() {
        return Err(usage("The command is missing.", HOW));
    }
    let (path, v) = at.ask(&a.rest, why, a.get("domain"))?;
    let t = format!("Asked for: {}\n{path}\nNothing has happened yet. A person decides with: ord approve {}\n", command_line(&v.command), v.uri);
    done(t, obj(vec![("path", Json::Str(path)), ("request", v.to_json())]))
}

fn describe(v: &RequestView) -> String {
    let about: String = v.about.iter().map(|p| format!("About     {p}\n")).collect();
    let mut t = format!("{}\n\n{about}Asked by  {}\nRisk      {}: {}\n\n{}\n", command_line(&v.command), v.by, v.risk, v.risk_why, indent(&v.reason));
    match (&v.replaces, &v.text) {
        (Some(old), Some(new)) => t.push_str(&format!("\nWhat would change:\n\n{}", crate::diff::unified(old, new, "now", "proposed"))),
        (None, Some(text)) => t.push_str(&format!("\nThe text that it is about:\n\n{}\n", indent(text))),
        (_, None) if !v.about.is_empty() => t.push_str(&format!("\n{} is not a text, so it is not shown here. Look at it before you decide.\n", v.about[0])),
        _ => {}
    }
    t
}

/// What an agent wrote is set apart, so that it cannot pass for a line of this program.
fn indent(t: &str) -> String {
    t.lines().map(|l| format!("  | {l}\n")).collect::<String>().trim_end().to_owned()
}

pub fn approve(raw: &[String], at: &dyn Requests, g: &Global) -> Out {
    let a = Args::parse(raw, &["version", "config"], &[])?;
    a.at_most(1)?;
    let Some(what) = a.positional.first() else {
        let all = at.all()?;
        let line = |v: &RequestView| {
            let next = if v.problem.is_some() { "It cannot be approved. See why: " } else { "" };
            format!("{}\n    by {}, risk {}: {}\n    {next}ord approve {}\n", command_line(&v.command), v.by, v.risk, v.risk_why, v.uri)
        };
        let t = if all.is_empty() { "Nothing waits for your approval.\n".into() } else { all.iter().map(line).collect::<String>() };
        return done(t, all.to_json());
    };
    let Some(version) = a.get("version") else {
        let v = at.one(what)?;
        let mut t = describe(&v);
        match &v.problem {
            Some(p) => t.push_str(&format!("\nThis cannot be approved. {} {}\n", p.what, p.why)),
            None => t.push_str(&format!("\nNothing has happened yet. To run exactly this:\n  ord approve {} --version {}\n", v.uri, v.version_id)),
        }
        t.push_str(&format!("To say no:\n  ord promote {} --reject \"<reason>\"\n", v.uri));
        return done(t, v.to_json());
    };
    let v = at.approve(what, version)?;
    let mut cmd = v.command.clone();
    if let Some(c) = a.get("config").filter(|_| cmd[0] == "action") {
        cmd.splice(1..1, ["--config".to_owned(), c.to_owned()]);
    }
    // Approved requests are closed first, so that none can run twice.
    let mut r = run(&cmd, g).map_err(|mut e| {
        e.why.push_str(" The request is closed. If the command should still run, start it yourself.");
        e
    })?;
    r.text = format!("Approved: {}\n{}", command_line(&v.command), r.text);
    r.json = obj(vec![("approved", v.to_json()), ("result", r.json)]);
    Ok(r)
}

/// `ord action`: processes of the instance's own repository, by name.
pub fn action(raw: &[String], cfg: Option<&Config>, who: &str, json: bool) -> Out {
    // The arguments belong to the program, so only an option before the name is read here.
    let (dir, rest) = match raw {
        [o, d, rest @ ..] if o == "--config" => (Some(d), rest),
        _ => (None, raw),
    };
    let given = dir.map(|d| Config::load(Path::new(d)).map_err(|e| Fail::from(e.payload()))).transpose()?;
    let Some(cfg) = given.as_ref().or(cfg) else {
        return Err(usage("--config is missing.", "ord action --config <folder with scriptorium.toml> <name>"));
    };
    let Some((name, args)) = rest.split_first() else {
        let t: String = cfg.actions.values().map(|a| format!("{:<16} risk {:<5} {}\n", a.id, a.risk, a.description)).collect();
        let j = cfg
            .actions
            .values()
            .map(|a| obj(vec![("id", Json::Str(a.id.clone())), ("risk", Json::Str(a.risk.to_string())), ("description", Json::Str(a.description.clone()))]));
        return done(if t.is_empty() { "There are no actions.\n".into() } else { t }, Json::Arr(j.collect()));
    };
    // An agent has no entry in the configuration of a computer that only knows a server.
    if who.starts_with("agent:") || cfg.principals.get(who).is_some_and(|p| p.kind != PrincipalKind::Human) {
        return Err(problem(
            "PersonNeeded",
            format!("`ord action {name}` was not run."),
            format!("Only a person can start it, and here you are `{who}`."),
            "Ask for it",
        ));
    }
    let Some(a) = cfg.actions.get(name) else {
        return Err(problem("UnknownAction", format!("There is no action `{name}`."), "Actions are defined in scriptorium.toml.", "ord action"));
    };
    let copy = validate::checked_copy(&cfg.root, &a.run, "[[actions]]")?;
    let mut c = Command::new(copy.program());
    c.args(args).current_dir(&cfg.root).stdin(Stdio::null());
    clean::clean(&mut c, &a.env);
    if json {
        c.stdout(Stdio::from(std::io::stderr()));
    }
    let status = validate::patiently(|| c.status()).map_err(|e| io_problem(&format!("`{}` cannot be started.", a.run.file), e))?;
    let j = obj(vec![("action", Json::Str(name.clone())), ("status", status.code().map_or(Json::Null, |c| Json::Int(c.into())))]);
    let text = if status.success() { format!("{name} is done.\n") } else { format!("{name} ended with {status}.\n") };
    Ok(Output { text, json: j, code: u8::from(!status.success()) })
}
