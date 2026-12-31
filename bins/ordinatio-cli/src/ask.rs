//! `ord request`, `ord approve` and `ord action`: an agent asks, a person decides, and the
//! command runs once with the person's rights.

use crate::args::{Args, usage};
use crate::instance::{Fail, io_problem, problem};
use crate::{Global, Out, Output, clean, cp, done, obj, run, validate};
use ordinatio_config::Config;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::{PrincipalKind, Uri};
use ordinatio_engine::{REQUESTABLE, RequestView, command_line};
use ordinatio_policy::reveal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const HOW: &str = "ord request \"<why>\" -- promote <uri> --to canonical";

/// Where requests are kept: here, or on a server.
pub trait Requests {
    /// The settings of an instance on this computer. A server keeps its own.
    fn config(&self) -> Option<&Config>;
    fn ask(&self, command: &[String], why: &str, domain: Option<&str>) -> Result<(String, RequestView), Fail>;
    fn all(&self) -> Result<Vec<RequestView>, Fail>;
    fn one(&self, what: &str) -> Result<RequestView, Fail>;
    fn approve(&self, what: &str, version: &str, note: Option<&str>) -> Result<RequestView, Fail>;
}

impl Requests for crate::Session {
    fn config(&self) -> Option<&Config> {
        Some(&self.e.cfg)
    }
    fn ask(&self, command: &[String], why: &str, domain: Option<&str>) -> Result<(String, RequestView), Fail> {
        let (path, r) = self.e.request(&self.ctx, command, why, domain, |_| Ok(())).map_err(cp)?;
        Ok((path, self.e.request_view(&self.ctx, &r.uri.to_string()).map_err(cp)?))
    }
    fn all(&self) -> Result<Vec<RequestView>, Fail> {
        self.e.requests(&self.ctx).map_err(cp)
    }
    fn one(&self, what: &str) -> Result<RequestView, Fail> {
        self.e.request_view(&self.ctx, what).map_err(cp)
    }
    fn approve(&self, what: &str, version: &str, note: Option<&str>) -> Result<RequestView, Fail> {
        self.e.approve(&self.ctx, what, version, note).map_err(cp)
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
    let about: String = v.about.iter().map(|p| format!("About     {p}\n")).chain(v.after.iter().map(|p| format!("After     {p}\n"))).collect();
    let about = about + &v.program.iter().map(|p| format!("Starts    {p}\n")).collect::<String>();
    let env = if v.env.is_empty() { String::new() } else { format!("Gets      {} from your environment\n", v.env.join(", ")) };
    let about = about + &env;
    let mut t = format!("{}\n\n{about}Asked by  {}\nRisk      {}: {}\n\n{}\n", command_line(&v.command), v.by, v.risk, v.risk_why, indent(&v.reason));
    match (&v.replaces, &v.text) {
        (Some(old), Some(new)) => t.push_str(&format!("\nWhat would change:\n\n{}", crate::diff::unified(old, new, "now", "proposed"))),
        (None, Some(text)) => {
            let what = match v.command.first().map(String::as_str) {
                Some("share") => "The text that others could read",
                Some("purge") => "The newest text that would be erased",
                _ => "The text that would be stored",
            };
            t.push_str(&format!("\n{what}:\n\n{}\n", indent(text)));
        }
        _ => {}
    }
    t
}

/// What an agent wrote is set apart, so that it cannot pass for a line of this program.
fn indent(t: &str) -> String {
    t.lines().map(|l| format!("  | {l}\n")).collect::<String>().trim_end().to_owned()
}

/// A request, if it is what its version says and what can be asked for. A server that was taken
/// over can still lie about a text, but it can start nothing else here.
fn read(at: &dyn Requests, what: &str) -> Result<RequestView, Fail> {
    let v = at.one(what)?;
    if v.version_id.as_deref() != Some(&v.seal()) || (v.problem.is_none() && !v.is_sound()) {
        return Err(problem(
            "BadAnswer",
            "The request cannot be trusted, and nothing was done.",
            "The answer does not fit together, or asks for something that `ord request` does not allow.",
            "Check that `ord` here and on the server have the same version. If they do, find out what happened to the server",
        ));
    }
    Ok(v)
}

const GUARDED: &str = "It may not go to a model in the cloud, so most of it is left out. To read it yourself:";

/// `ord` cannot know whether a person or a model reads this, so a helper says so. What is left
/// names the request and its document, and nothing that anyone wrote. A request can be a file that
/// an agent wrote by hand, so its words stay only if they are what `ord request` writes: a command
/// that can be asked for, and an address or the name of an action in the settings.
fn for_cloud(v: RequestView) -> RequestView {
    if !v.local_only {
        return v;
    }
    let known = |(i, w): &(usize, String)| match i {
        0 => REQUESTABLE.contains(&w.as_str()),
        _ => v.problem.is_none() && (v.program.is_some() || Uri::parse(w).is_some()),
    };
    RequestView {
        command: v.command.iter().take(2).cloned().enumerate().take_while(known).map(|x| x.1).collect(),
        version_id: None,
        path: String::new(),
        about: vec![],
        after: vec![],
        reason: String::new(),
        risk_why: String::new(),
        text: None,
        replaces: None,
        problem: None,
        ..v
    }
}

pub fn approve(raw: &[String], at: &dyn Requests, g: &Global) -> Out {
    let a = Args::parse(raw, &["version", "config", "note"], &["cloud"])?;
    a.at_most(1)?;
    let cloud = a.flag("cloud");
    let asked = |v: &RequestView| {
        if cloud && v.command.len() < 2 { "Its command is left out, since it cannot be approved as it is".into() } else { command_line(&v.command) }
    };
    let Some(what) = a.positional.first() else {
        let mut all = at.all()?;
        if cloud {
            all = all.into_iter().map(for_cloud).collect();
        }
        let line = |v: &RequestView| {
            let next = if v.problem.is_some() { "It cannot be approved. See why: " } else { "" };
            format!("{}\n    by {}, risk {}: {}\n    {next}ord approve {}\n", asked(v), v.by, v.risk, v.risk_why, v.uri)
        };
        let t = if all.is_empty() { "Nothing waits for your approval.\n".into() } else { all.iter().map(line).collect::<String>() };
        return done(reveal(&t), all.to_json());
    };
    let Some(version) = a.get("version") else {
        let v = read(at, what)?;
        if v.local_only && cloud {
            let v = for_cloud(v);
            let t = format!("{}\n\nAsked by  {}\n\n{}\n  ord approve {}\n", asked(&v), v.by, GUARDED, v.uri);
            return done(reveal(&t), v.to_json());
        }
        let mut t = describe(&v);
        match &v.problem {
            Some(p) => t.push_str(&format!("\nThis cannot be approved. {} {}\n", p.what, p.why)),
            None => t.push_str(&format!(
                "\nNothing has happened yet. To run exactly this:\n  ord approve {} --version {}\n",
                v.uri,
                v.version_id.as_deref().unwrap_or_default()
            )),
        }
        t.push_str(&format!("To say no:\n  ord promote {} --reject \"<reason>\"\n", v.uri));
        return done(reveal(&t), v.to_json());
    };
    // What runs is what this program read itself, and what the person saw. An approval counts
    // only once, so a program that is not ready is found out before.
    let v = read(at, what)?;
    if v.version_id.as_deref() != Some(version) {
        return Err(problem(
            "VersionConflict",
            "Nothing was approved, because the request is not what was shown.",
            "It, a document or who can read one has changed since.",
            format!("Read it again: ord approve {}", v.uri),
        ));
    }
    if v.local_only && cloud {
        return Err(problem("GuardedText", "Nothing was approved.", GUARDED, format!("The person reads and approves it: ord approve {}", v.uri)));
    }
    if let Some(p) = v.problem {
        return Err(p.boxed());
    }
    let ready = match &v.program {
        Some(_) => {
            let given = given(a.get("config"))?;
            let cfg = given.as_ref().or(at.config());
            Some(prepare(cfg.ok_or_else(no_config)?, &v.command[1], Some(&v))?)
        }
        None => None,
    };
    at.approve(what, version, a.get("note"))?;
    // The request is closed by now, so that it cannot run twice.
    let r = match &ready {
        Some(p) => p.start(&v.command[2..], g.json),
        None => run(&v.command, g),
    };
    let mut r = r.map_err(|mut e| {
        e.why.push_str(&format!(" The request is closed. If the command should still run, start it yourself: {}", command_line(&v.command)));
        e
    })?;
    r.text = format!("Approved: {}\n{}", command_line(&v.command), r.text);
    r.json = obj(vec![("approved", v.to_json()), ("result", r.json)]);
    Ok(r)
}

fn no_config() -> Fail {
    usage("--config is missing.", "Name the folder with the scriptorium.toml that defines the action: --config <folder>")
}

fn given(dir: Option<&str>) -> Result<Option<Config>, Fail> {
    dir.map(|d| Config::load(Path::new(d)).map_err(|e| Fail::from(e.payload()))).transpose()
}

/// An action whose program was checked, and copied so that nobody can change it any more.
struct Ready {
    name: String,
    copy: validate::Copy,
    root: PathBuf,
    env: Vec<String>,
}

/// `shown` is what the person read, which another configuration could define differently.
fn prepare(cfg: &Config, name: &str, shown: Option<&RequestView>) -> Result<Ready, Fail> {
    let Some(a) = cfg.actions.get(name) else {
        return Err(problem("UnknownAction", format!("There is no action `{name}`."), "Actions are defined in scriptorium.toml.", "ord action"));
    };
    let program = format!("{} sha256:{}", a.run.file, a.run.sha256);
    if shown.is_some_and(|v| v.program.as_ref() != Some(&program) || v.env != a.env) {
        return Err(problem(
            "ProgramChanged",
            format!("`{}` was not run.", a.run.file),
            "The settings here name another program, or other variables, than those that were shown.",
            "Bring the settings here and on the server to the same state",
        ));
    }
    Ok(Ready { name: name.to_owned(), copy: validate::checked_copy(&cfg.root, &a.run, "[[actions]]")?, root: cfg.root.clone(), env: a.env.clone() })
}

impl Ready {
    fn start(&self, args: &[String], json: bool) -> Out {
        let mut c = Command::new(self.copy.program());
        c.args(args).current_dir(&self.root).stdin(Stdio::null());
        clean::clean(&mut c, &self.env);
        if json {
            c.stdout(Stdio::from(std::io::stderr()));
        }
        let name = &self.name;
        let status = validate::patiently(|| c.status()).map_err(|e| io_problem(&format!("The action `{name}` cannot be started."), e))?;
        let j = obj(vec![("action", Json::Str(name.clone())), ("status", status.code().map_or(Json::Null, |c| Json::Int(c.into())))]);
        let text = if status.success() { format!("{name} is done.\n") } else { format!("{name} ended with {status}.\n") };
        Ok(Output { text, json: j, code: u8::from(!status.success()) })
    }
}

/// `ord action`: processes of the instance's own repository, by name.
pub fn action(raw: &[String], cfg: Option<&Config>, who: &str, json: bool) -> Out {
    // The arguments belong to the program, so only an option before the name is read here.
    let (dir, rest) = match raw {
        [o, d, rest @ ..] if o == "--config" => (Some(&d[..]), rest),
        _ => (None, raw),
    };
    let other = given(dir)?;
    let cfg = other.as_ref().or(cfg).ok_or_else(no_config)?;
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
    prepare(cfg, name, None)?.start(args, json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(command: &[&str]) -> RequestView {
        let mut v = RequestView {
            uri: Uri::parse("scr://work/request/01JGY8X9K2M4N5P6Q7R8S9T0V1").unwrap(),
            version_id: None,
            path: "work/r.md".into(),
            by: "agent:helper".into(),
            command: command.iter().map(|x| (*x).to_owned()).collect(),
            program: None,
            env: vec![],
            risk: "low".into(),
            risk_why: "fine".into(),
            reason: "x".into(),
            about: vec![],
            after: vec![],
            text: None,
            replaces: None,
            local_only: false,
            problem: None,
        };
        v.version_id = Some(v.seal());
        v
    }

    /// A server that shows `one`, and answers an approval with `then`.
    struct Server {
        one: RequestView,
        then: RequestView,
    }
    impl Requests for Server {
        fn config(&self) -> Option<&Config> {
            None
        }
        fn ask(&self, _: &[String], _: &str, _: Option<&str>) -> Result<(String, RequestView), Fail> {
            unreachable!()
        }
        fn all(&self) -> Result<Vec<RequestView>, Fail> {
            unreachable!()
        }
        fn one(&self, _: &str) -> Result<RequestView, Fail> {
            Ok(self.one.clone())
        }
        fn approve(&self, _: &str, _: &str, _: Option<&str>) -> Result<RequestView, Fail> {
            Ok(self.then.clone())
        }
    }

    /// A server that was taken over decides what a person reads, but not what runs here.
    #[test]
    fn a_server_cannot_start_what_was_not_shown() {
        let g = Global { ctx: Some("no-such-instance".into()), acting: None, json: false };
        let good = view(&["promote", "scr://work/proposal/01JGY8X9K2M4N5P6Q7R8S9T0V1", "--to", "working"]);
        let evil = view(&["run", "exec", "x", "--", "sh", "-c", "touch owned"]);
        let approve = |one: &RequestView, version: &str| {
            let at = Server { one: one.clone(), then: evil.clone() };
            super::approve(&["r".to_owned(), "--version".to_owned(), version.to_owned()], &at, &g).err().unwrap()
        };
        let seal = good.version_id.clone().unwrap();
        // The answer to the approval is not what runs. This instance does not exist, so nothing does.
        let e = approve(&good, &seal);
        assert!(e.why.contains("start it yourself: ord promote scr://work/") && !e.why.contains("exec"), "{e:?}");
        // Another command under the version that was shown.
        let swapped = RequestView { command: evil.command.clone(), ..good.clone() };
        assert_eq!(approve(&swapped, &seal).code, "BadAnswer");
        assert_eq!(approve(&view(&["promote", &good.command[1], "--to", "canonical"]), &seal).code, "VersionConflict");
        // Neither is such a command shown as something to approve.
        for c in [
            &evil.command[..],
            &["promote".into(), good.command[1].clone(), "--domain".into(), "b".into()],
            &["promote".into(), "~/a.md".into()],
            &["purge".into(), "~/a.md".into(), "--confirm".into(), "--version".into(), "x".into()],
            &["purge".into(), good.command[1].clone(), "--confirm".into()],
            &["share".into(), good.command[1].clone(), "--with".into(), "link".into(), "--version".into(), "x".into()],
            &["share".into(), good.command[1].clone(), "--link".into(), "--version".into(), "x".into()],
            &["action".into(), "x".into()],
        ] {
            let v = view(&c.iter().map(String::as_str).collect::<Vec<_>>());
            let at = Server { one: v.clone(), then: v.clone() };
            assert_eq!(super::approve(&["r".to_owned()], &at, &g).err().unwrap().code, "BadAnswer");
        }
    }
}
