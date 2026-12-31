//! `ord`: the command line of Ordinatio.
//!
//! Every command prints text for people, or one JSON object with `--json`. Exit codes:
//! 0 success, 1 failure, 2 differences found by `ord diff`.

mod args;
mod ask;
mod bundle;
mod clean;
mod diff;
mod dream;
mod instance;
mod packs;
#[cfg(feature = "remote")]
mod remote;
mod storage;
#[cfg(feature = "postgres")]
mod team;
mod transfer;
mod validate;

use args::{Args, usage};
use instance::{Fail, Instance, io_problem, problem};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_driver_sync::{DiskWorkspace, StateFile, watch, watch_every};
use ordinatio_engine::{
    Engine, History, REQUESTABLE, Resolution, Severity, ShareItem, ShareReport, SharedDocument, Skipped, SyncReport, block_on, command_line,
};
use ordinatio_gateway_core::{GatewayCore, GatewayError, Keep, MountState, Report};
use ordinatio_parser::conditional;
use ordinatio_parser::ignore::Ignore;
use ordinatio_protocol::*;
use ordinatio_store::{MetadataStore, QuadFilter};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const HELP: &str = "\
ord - documents for people and agents in one folder of Markdown files

Set up
  ord init <sync-dir> --config <repo> [--as <principal>] [--machine <name>] [--remote <remote:folder>]
  ord remote [set <remote:folder> | off]      Sync through Google Drive, Dropbox and others with rclone
Every day
  ord sync [--watch] [--confirm-deletes]      Store edits and fetch changes
           [--local] [--every <seconds>]      Leave out the remote, or how often to ask it
  ord new <type> \"<title>\" [--domain <d>] [--project <p>] [--print]
  ord search \"<words or question>\" [--domain] [--project] [--type] [--tier] [--limit 20]
  ord lint <path>                             Check a file without storing it
  ord diff <path>                             Compare with the newest or other version
  ord log <uri|path>                          The versions of a document, also of a deleted one
  ord show <uri|path> [--version <id>]        Print its text
  ord restore <uri|path> [--version <id>]     Bring back a deleted document or an older text
  ord resolve <path> --ours|--theirs|--merged [--version <id>]
  ord promote <uri|path> --to working|canonical [--type] [--domain] [--path] [--derived]
              [--version <id>]                Only if this is still the newest version
              [--attest-trust]                You read it and answer for it. Shows the text first
  ord promote <proposal> --into <uri|path> [--version <id>] [--attest-trust]
                                              Use a proposal as the new text of a document
  ord promote <proposal> --reject \"<reason>\"
  ord pin <uri|path> [--off]
  ord hold <uri|path> [--off]                 Legal hold: never expires, cannot be erased
  ord digest [--all] [--format md|json]       What needs your attention
Asking and approving
  ord request \"<why>\" -- promote <proposal> ...  Ask a person to accept a proposal
  ord request \"<why>\" -- restore|share|unshare|purge <uri|path> ...
                                              Or to bring back, share or erase one document
  ord request \"<why>\" [--domain <domain>] -- action <name> [<argument>...]
  ord approve [<request>]                     What waits for you, or one request with its text
              [--cloud]                       Leave out what no model in the cloud may read
  ord approve <request> --version <id>        Run exactly that, once, with your rights
              [--note \"<how you decided>\"]      Kept with the decision
  ord action [<name> [<argument>...]]         Start a process that scriptorium.toml names
Sharing your own documents
  ord share <uri|path> [--with <person|group:name>]... [--write]
                                              With everyone, or with those named
  ord share <uri|path|folder> --link          A web address that opens without signing in
  ord share <uri|path|folder> --recursive [--yes]
                                              Also what it links to, or a whole folder
  ord unshare <uri|path|folder> [--with <name>]... [--recursive] [--dry-run]
  ord shares                                  What is shared, with whom, since when
Folders for agents
  ord mount <slice> <dir> [--watch] [--dreaming] [--ephemeral [--env <NAME>]... -- <command>...]
  ord dream [<role>] [--with <folder>]... [--env <NAME>]... [-- <command>...]
                                              Let an agent read across everything once and
                                              propose what to use, improve or structure
  ord push <dir> [--confirm-deletes]          Store what changed in the folder; until then nobody else sees it
           [--remove]                         Then remove the folder, if nothing in it would be lost
  ord render <path> --role <r> [--group <g>]  Preview conditional text
  ord blob fetch <uri> [--out <file>]
Packs and templates
  ord pack update [<name>] [--config <repo>] [--dry-run]
                                              Pin packs to their configured tags
  ord apply [--dry-run]                       Bring starter documents in line
  ord pack export <uri|path> [--out <file>]   A document without private details
  ord migrate-docs --template <type> --to <n> --dry-run|--apply-as-proposals
Links and graph
  ord links normalize <path> [--dry-run]
  ord graph export --format jsonl|nquads|trig|jsonld|turtle|dot|mermaid [--slice <s>]
  ord validate [--slice <s>] [--config <dir>] Check the graph with the allowed validators
Care
  ord fsck [--fix-safe] [--confirm-purge]
  ord snapshot
  ord reindex [--full]

Other instances
  ord transfer export <uri|path>... --out <file.scr.tar.zst>
  ord transfer export --project <p> [--domain <d>] [--strip-private] [--sign <key file>] --out <file>
  ord transfer import <file> [--domain <d>] [--from <public key>]
                                              Documents wait in quarantine for a person
  ord transfer keygen <key file>              Make a key for signing
  ord bundle <slice> --out <file> [--sign <key file>]
  ord bundle open <file> <dir> [--from <public key>]
                                              A slice as one file, for places without a connection

Team server
  ord login <https://server> [--provider <p>] [--device] [--workload <p> [--token-file <f>]]
  ord whoami | logout
  ord purge <uri|path> --confirm              Erase a document and its history for good
  ord token mint --agent <agent> [--slice <s>] [--ttl 1h]
  ord run exec <role> [--env <NAME>]... -- <command>
                                              Do a scheduled agent's work, if it is due
  ord run claim <role> | finish [--status failed] | list
Most commands above work with a server as well. Files are edited in a mounted folder.

Server administration (build with --features postgres)
  ord admin setup|bootstrap --db <superuser connection>
  ord admin validate
  ord admin diff|apply|export --db <connection as scr_admin member>
  ord admin grant <principal> <capability> --for 8h [--system <s>]... --db <...>
  ord admin revoke <principal> <capability> --db <...>
  ord admin suspend <principal> [--off] --db <...>
  ord admin link-identity <provider> <subject> <principal> --db <...>
  ord admin audit [--limit 50] --db <...>
  ord migrate --to <runtime connection> --maintenance <connection> --objects <dir>

Options for every command: --json, --ctx=<instance>, --as=<agent>
";

/// What a command prints: text for people and data for programs.
struct Output {
    text: String,
    json: Json,
    code: u8,
}

type Out = Result<Output, Fail>;

fn done(text: impl Into<String>, json: Json) -> Out {
    Ok(Output { text: text.into(), json, code: 0 })
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn strs(v: &[String]) -> Json {
    v.to_vec().to_json()
}

fn cp(e: ControlPlaneError) -> Fail {
    e.error
}

fn gw(e: GatewayError) -> Fail {
    e.payload().boxed()
}

fn st(e: ordinatio_store::StoreError) -> Fail {
    problem("StorageError", "The storage could not complete the operation.", format!("{e}."), "ord fsck")
}

fn main() -> ExitCode {
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    // Global options may stand anywhere before a lone `--`.
    let stop = raw.iter().position(|a| a == "--").unwrap_or(raw.len());
    let mut tail = raw.split_off(stop);
    let mut json = false;
    let (mut ctx, mut acting) = (None, None);
    let mut keep = Vec::new();
    let mut it = raw.into_iter();
    // `init` has its own meaning for --as.
    let mut is_init = false;
    while let Some(a) = it.next() {
        if a == "init" && keep.is_empty() {
            is_init = true;
        }
        if a == "--json" {
            json = true;
        } else if let Some(v) = a.strip_prefix("--ctx=") {
            ctx = Some(v.to_owned());
        } else if a == "--ctx" {
            ctx = it.next();
        } else if let Some(v) = a.strip_prefix("--as=").filter(|_| !is_init) {
            acting = Some(v.to_owned());
        } else if a == "--as" && !is_init {
            acting = it.next();
        } else {
            keep.push(a);
        }
    }
    keep.append(&mut tail);
    let r = who_acts(keep.first().map_or("", String::as_str), acting).and_then(|acting| {
        let agent = acting.as_ref().is_some_and(|a| a.starts_with("agent:"));
        run(&keep, &Global { ctx, acting, json }).map_err(|e| if agent { suggest_request(e, &keep) } else { e })
    });
    let mut out = std::io::stdout().lock();
    // A closed pipe, as in `ord search x | head`, is not an error.
    let (code, _) = match r {
        Ok(o) => (o.code, if json { writeln!(out, "{}", o.json) } else { write!(out, "{}", o.text) }),
        Err(e) => (
            1,
            if json {
                writeln!(out, "{}", obj(vec![("error", e.to_json())]))
            } else {
                eprintln!("{}\n{}\nFix: {}", e.what, e.why, e.fix_command);
                Ok(())
            },
        ),
    };
    ExitCode::from(code)
}

/// An agent that may not do something can ask for it instead of giving up.
fn suggest_request(mut e: Fail, a: &[String]) -> Fail {
    if a.first().is_some_and(|c| REQUESTABLE.contains(&c.as_str())) && ["Forbidden", "NotYours", "PersonNeeded"].contains(&e.code.as_str()) {
        e.fix_command = format!("Ask a person: ord request \"<why>\" -- {}", command_line(a).trim_start_matches("ord "));
    }
    e
}

/// Whoever a program was started for. `ord mount --ephemeral` and `ord run exec` set it.
const ACTING: &str = "ORD_AS";

/// A program that works for an agent should not become the person by leaving out a word.
/// So inside a folder that an agent has mounted, its commands are the agent's. This guards
/// against mistakes. A program with the person's own account can always get around it.
fn who_acts(cmd: &str, given: Option<String>) -> Result<Option<String>, Fail> {
    let fixed = std::env::var(ACTING).ok().filter(|a| !a.is_empty());
    if let (Some(f), Some(g)) = (&fixed, &given)
        && f != g
    {
        return Err(problem(
            "NotYou",
            format!("You cannot act as `{g}` here."),
            format!("This program was started for `{f}`."),
            "Leave out --as, or ask the person to run the command",
        ));
    }
    let is_agent = |a: &String| a.starts_with("agent:");
    let who = fixed.or(given.clone()).or_else(|| mounted_for().filter(is_agent));
    if let Some(a) = who.as_ref().filter(|a| is_agent(a))
        && given.is_none()
        && ["init", "login", "logout", "migrate", "remote"].contains(&cmd)
    {
        return Err(problem(
            "PersonNeeded",
            format!("`ord {cmd}` was not run."),
            format!("Only a person can do this, and here you are `{a}`."),
            "Ask the person to run the command in a folder of their own",
        ));
    }
    Ok(who)
}

/// The principal that the mounted folder around this one belongs to.
fn mounted_for() -> Option<String> {
    let here = std::env::current_dir().ok()?.canonicalize().ok()?;
    let homes: Vec<PathBuf> = fs::read_dir(instance::base().ok()?).ok()?.flatten().map(|e| e.path()).collect();
    here.ancestors().find_map(|dir| homes.iter().find_map(|h| StateFile::new(h, dir).load()?.principal.into_iter().next()))
}

/// An agent works in its own folders only.
fn check_mount(acting: Option<&String>, m: &MountState) -> Result<(), Fail> {
    match acting.filter(|a| m.principal.first() != Some(*a)) {
        Some(a) if a.starts_with("agent:") => Err(problem(
            "NotYou",
            "This folder was mounted by someone else.",
            format!("It belongs to `{}`, and here you are `{a}`.", m.principal.join(" for ")),
            "Use a folder that you mounted yourself",
        )),
        _ => Ok(()),
    }
}

#[derive(Clone)]
struct Global {
    ctx: Option<String>,
    acting: Option<String>,
    json: bool,
}

/// An opened instance with its caller.
struct Session {
    inst: Instance,
    e: Engine,
    ctx: CallerContext,
    chain: Vec<String>,
}

impl Global {
    fn open(&self) -> Result<Session, Fail> {
        let inst = Instance::find(self.ctx.as_deref())?;
        let e = inst.open()?;
        let (ctx, chain) = inst.caller(&e, self.acting.as_deref())?;
        Ok(Session { inst, e, ctx, chain })
    }
}

/// Commands that need no instance, or choose their own.
#[cfg(feature = "remote")]
const FREE: [&str; 9] = ["help", "--help", "-h", "--version", "version", "init", "migrate", "admin", "login"];

fn run(a: &[String], g: &Global) -> Out {
    let Some(cmd) = a.first() else { return done(HELP, Json::Str(HELP.into())) };
    let rest = &a[1..];
    #[cfg(feature = "remote")]
    if !FREE.contains(&cmd.as_str())
        && let Some(link) = remote::find(g)?
    {
        return remote::run(cmd, rest, link, g).unwrap_or_else(|| {
            Err(problem(
                "NotHere",
                format!("`ord {cmd}` does not exist for a team server."),
                "It works on synced folders, or is the server's own task.",
                "ord help",
            ))
        });
    }
    if cmd == "purge" {
        return Err(ordinatio_engine::not_erasable().boxed());
    }
    let server_only = ["login", "logout", "whoami", "token", "run"];
    if server_only.contains(&cmd.as_str()) && !(cfg!(feature = "remote") && cmd == "login") {
        return Err(problem(
            "NotSignedIn",
            format!("`ord {cmd}` needs a team server."),
            "This computer is not signed in to one.",
            "ord login https://<server>",
        ));
    }
    match cmd.as_str() {
        "help" | "--help" | "-h" => done(HELP, Json::Str(HELP.into())),
        "--version" | "version" => done(format!("ord {}\n", env!("CARGO_PKG_VERSION")), Json::Str(env!("CARGO_PKG_VERSION").into())),
        "init" => init(rest),
        "bundle" => bundle::local(rest, g),
        "validate" => validate::local(rest, g),
        "transfer" => transfer::local(rest, g),
        #[cfg(feature = "remote")]
        "login" => remote::login(rest, g),
        "sync" => sync(rest, g),
        "remote" => storage::remote(rest, g),
        "new" => new(rest, g),
        "search" => search(rest, g),
        "lint" => lint(rest, g),
        "diff" => diff_cmd(rest, g),
        "log" => log(rest, g),
        "show" => show(rest, g),
        "restore" => restore(rest, g),
        "resolve" => resolve(rest, g),
        "promote" => promote(rest, g),
        "pin" => pin(rest, g),
        "hold" => hold(rest, g),
        "share" => share(rest, g),
        "unshare" => unshare(rest, g),
        "shares" => shares(rest, g),
        "mount" => mount(rest, g),
        "dream" => dream::dream(rest, g),
        "push" => push(rest, g),
        "render" => render(rest, g),
        "blob" => blob(rest, g),
        "links" => links(rest, g),
        "graph" => graph(rest, g),
        "fsck" => fsck(rest, g),
        "apply" => packs::apply(rest, g),
        "pack" => packs::pack(rest, g),
        "migrate-docs" => packs::migrate_docs(rest, g),
        "digest" => packs::digest(rest, g),
        "request" => ask::request(rest, &g.open()?),
        "approve" => ask::approve(rest, &g.open()?, g),
        "action" => {
            let s = g.open()?;
            ask::action(rest, Some(&s.e.cfg), &s.chain[0], g.json)
        }
        "snapshot" => {
            Args::parse(rest, &[], &[])?.at_most(0)?;
            let p = g.open()?.e.snapshot().map_err(st)?;
            done(format!("Wrote {}\n", p.display()), obj(vec![("snapshot", Json::Str(p.display().to_string()))]))
        }
        "reindex" => reindex(rest, g),
        #[cfg(feature = "postgres")]
        "migrate" => team::migrate(rest, g),
        #[cfg(feature = "postgres")]
        "admin" => team::admin(rest, g),
        #[cfg(not(feature = "postgres"))]
        "migrate" | "admin" => Err(problem(
            "NotBuiltIn",
            format!("`ord {cmd}` is not part of this build."),
            "It needs PostgreSQL support.",
            "cargo build --release -p ordinatio-cli --features postgres",
        )),
        x => Err(usage(format!("There is no command `{x}`."), "ord help")),
    }
}

fn init(raw: &[String]) -> Out {
    let a = Args::parse(raw, &["config", "as", "machine", "remote"], &[])?;
    a.at_most(1)?;
    let dir = Path::new(a.need(0, "sync-dir")?);
    let repo = a.get("config").ok_or_else(|| usage("--config is missing.", "ord init <sync-dir> --config <repo>"))?;
    fs::create_dir_all(dir).map_err(|e| io_problem("The synced folder cannot be created.", e))?;
    let (inst, cfg) = Instance::create(dir, Path::new(repo), a.get("as"), a.get("machine"))?;
    Engine::init(&cfg, dir).map_err(st)?;
    let e = inst.open()?;
    let (ctx, _) = inst.caller(&e, None)?;
    // Take in what other machines or the folder already have, before adding anything.
    let remote = match a.get("remote") {
        Some(r) => Some(storage::Remote::set(&inst.data, &inst.id, r).map_err(storage::init_again)?),
        None => storage::Remote::load(&inst.data)?,
    };
    let unused = e.store.all_documents().map_err(st)?.is_empty();
    let r = storage::take_in(&e, &ctx, remote.as_ref()).map_err(storage::init_again)?;
    // Starter documents are rules and skills. Only a new instance gets them here, from someone who may release them.
    // Joining one that is in use changes nothing: that takes `ord apply`, which can show its changes first.
    let new = unused && r.received == 0;
    let may_seed = new && ctx.capabilities.contains(&Capability::DocPromoteCanonical);
    let seeded = if r.waiting.is_empty() && may_seed { e.seed(&ctx).map_err(cp)? } else { vec![] };
    let mut text = format!("Instance `{}` is ready in {}\nYou are {} on {}\n", inst.id, inst.settings.sync_dir, inst.settings.principal, inst.settings.machine);
    if !seeded.is_empty() {
        text.push_str(&format!("Added {} starter documents\n", seeded.len()));
    }
    if !may_seed && e.apply_packs(&ctx, true).is_ok_and(|p| !p.created.is_empty()) {
        text.push_str("Some starter documents are missing here. A person can list them with `ord apply --dry-run` and add them with `ord apply`\n");
    }
    if let Some(r) = &remote {
        text.push_str(&format!("It is exchanged with {}\n", r.remote));
        if !seeded.is_empty() {
            storage::take_in(&e, &ctx, remote.as_ref()).map_err(storage::init_again)?;
        }
    }
    text.push_str("Next: ord sync --watch\n");
    let mut j = vec![("instance", Json::Str(inst.id.clone())), ("settings", inst.settings.to_json()), ("seeded", strs(&seeded))];
    j.push(("sync", report_json(&r)));
    done(text, obj(j))
}

fn problems(v: &[(String, ErrorPayload)]) -> Json {
    Json::Arr(v.iter().map(|(f, e)| obj(vec![("file", Json::Str(f.clone())), ("error", e.to_json())])).collect())
}

fn report_json(r: &SyncReport) -> Json {
    obj(vec![
        ("received", Json::Int(r.received as i64)),
        ("saved", strs(&r.saved)),
        ("refreshed", strs(&r.refreshed)),
        ("deleted", strs(&r.deleted)),
        ("expired", strs(&r.expired)),
        ("conflicts", strs(&r.conflicts)),
        ("waiting", strs(&r.waiting)),
        ("errors", problems(&r.errors)),
        ("warnings", problems(&r.warnings)),
    ])
}

fn list(out: &mut String, verb: &str, v: &[String]) {
    for f in v {
        out.push_str(&format!("{verb:<10}{f}\n"));
    }
}

fn problem_text(out: &mut String, e: &[(String, ErrorPayload)], w: &[(String, ErrorPayload)]) {
    for (f, x) in e {
        out.push_str(&format!(
            "error     {f}\n          {} {}\n          Fix: {}\n",
            x.what,
            x.why.replace('\n', "\n          "),
            x.fix_command.replace('\n', "\n          ")
        ));
    }
    for (f, x) in w {
        out.push_str(&format!("warning   {f}\n          {} {}\n", x.what, x.fix_command.replace('\n', "\n          ")));
    }
}

fn sync_output(r: &SyncReport) -> Output {
    let mut t = String::new();
    list(&mut t, "saved", &r.saved);
    list(&mut t, "updated", &r.refreshed);
    list(&mut t, "deleted", &r.deleted);
    list(&mut t, "expired", &r.expired);
    list(&mut t, "conflict", &r.conflicts);
    for m in &r.waiting {
        t.push_str(&format!("waiting   files from {m} have not all arrived yet\n"));
    }
    problem_text(&mut t, &r.errors, &r.warnings);
    if t.is_empty() {
        t.push_str("Everything is up to date.\n");
    }
    Output { text: t, json: report_json(r), code: u8::from(!r.errors.is_empty()) }
}

fn emit(o: &Output, json: bool) {
    let mut out = std::io::stdout().lock();
    let _ = if json { writeln!(out, "{}", o.json) } else { write!(out, "{}", o.text) };
    let _ = out.flush();
}

fn sync(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["every"], &["watch", "confirm-deletes", "local"])?;
    a.at_most(0)?;
    let every = parse_opt(a.get("every"), "every", "a number of seconds from 5 to 86400", |x| x.parse().ok().filter(|n| (5..=86_400).contains(n)))?;
    let s = g.open()?;
    let remote = if a.flag("local") { None } else { storage::Remote::load(&s.inst.data)? };
    let first = storage::sync(&s, remote.as_ref(), a.flag("confirm-deletes"))?;
    if !a.flag("watch") {
        return Ok(first);
    }
    emit(&first, g.json);
    let mut failed = None;
    let mut shown = first.text;
    let roots = [s.e.files_dir(), s.e.root.join(".ordinatio/journal"), s.e.root.join(".ordinatio/objects")];
    let every = remote.is_some().then(|| Duration::from_secs(every.unwrap_or(60)));
    watch_every(&roots, Duration::from_millis(500), Duration::from_millis(300), every, || match storage::sync(&s, remote.as_ref(), false) {
        Ok(o) => {
            // A conflict or a missing connection may last. Saying so once is enough.
            if storage::is_news(&o) || o.text != shown {
                emit(&o, g.json);
            }
            shown = o.text;
            true
        }
        Err(e) => {
            failed = Some(e);
            false
        }
    });
    match failed {
        Some(e) => Err(e),
        None => done("", Json::Null),
    }
}

fn new(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["domain", "project"], &["print"])?;
    a.at_most(2)?;
    let s = g.open()?;
    let domain = match a.get("domain") {
        Some(d) => d.to_owned(),
        None => {
            let mut open = s.e.cfg.domains.keys().filter(|d| s.ctx.domains.contains(d));
            match (open.next(), open.next()) {
                (Some(d), None) => d.clone(),
                _ => {
                    return Err(usage(
                        "There are several domains.",
                        format!("Add --domain with one of: {}", s.e.cfg.domains.keys().cloned().collect::<Vec<_>>().join(", ")),
                    ));
                }
            }
        }
    };
    let n = s.e.from_template(a.need(0, "type")?, a.need(1, "title")?, &domain, a.get("project")).map_err(cp)?;
    if a.flag("print") {
        return done(n.text.clone(), obj(vec![("path", Json::Str(format!("{domain}/{}", n.path))), ("text", Json::Str(n.text))]));
    }
    if let Place::Mount { root, state, .. } = place(&s, "./_") {
        return draft(&root, &state, &domain, &n.path, &n.text);
    }
    let q = CommitRequest {
        domain: domain.clone(),
        path: n.path.clone(),
        content_base64: base64::Bytes(n.text.into_bytes()),
        base_version_id: None,
        mime_type: None,
    };
    let r = block_on(s.e.commit(&s.ctx, q)).map_err(cp)?;
    let file = s.e.files_dir().join(&domain).join(&n.path);
    done(
        format!("{}\n", file.display()),
        obj(vec![
            ("uri", r.uri.to_json()),
            ("path", Json::Str(format!("{domain}/{}", n.path))),
            ("file", Json::Str(file.display().to_string())),
            ("version_id", Json::Str(r.version_id)),
        ]),
    )
}

/// A new document in a mounted folder, for `ord push` to store once it is filled in.
fn draft(root: &Path, m: &MountState, domain: &str, path: &str, text: &str) -> Out {
    let rel = if m.domain_prefixed { format!("{domain}/{path}") } else { path.to_owned() };
    let file = root.join(&rel);
    let failed = |e| io_problem(&format!("`{rel}` cannot be written."), e);
    if let Some(d) = file.parent() {
        fs::create_dir_all(d).map_err(failed)?;
    }
    // Never over an existing file.
    fs::File::create_new(&file).and_then(|mut f| f.write_all(text.as_bytes())).map_err(failed)?;
    done(
        format!("{}\nNot stored yet. Fill it in, then: ord push {}\n", file.display(), root.display()),
        obj(vec![("path", Json::Str(format!("{domain}/{path}"))), ("file", Json::Str(file.display().to_string()))]),
    )
}

fn parse_opt<T>(v: Option<&str>, name: &str, all: &str, f: impl Fn(&str) -> Option<T>) -> Result<Option<T>, Fail> {
    match v {
        None => Ok(None),
        Some(x) => f(x).map(Some).ok_or_else(|| usage(format!("`{x}` is not valid for --{name}."), format!("Use one of: {all}"))),
    }
}

fn search_request(raw: &[String]) -> Result<(SearchRequest, Args), Fail> {
    let a = Args::parse(raw, &["domain", "project", "type", "tier", "limit", "slice"], &[])?;
    a.at_most(1)?;
    let limit = parse_opt(a.get("limit"), "limit", "a whole number up to 1000", |x| x.parse().ok().filter(|n| (1..=1000).contains(n)))?;
    let q = SearchRequest {
        query: a.need(0, "words")?.to_owned(),
        domain: a.get("domain").map(str::to_owned),
        project: a.get("project").map(str::to_owned),
        doc_type: a.get("type").map(str::to_owned),
        tier: parse_opt(a.get("tier"), "tier", "session, working, canonical", Tier::parse)?,
        limit: limit.unwrap_or(20),
        active_slice: a.get("slice").map(str::to_owned),
    };
    Ok((q, a))
}

fn search(raw: &[String], g: &Global) -> Out {
    let (q, _) = search_request(raw)?;
    let s = g.open()?;
    search_output(&block_on(s.e.search(&s.ctx, q)).map_err(cp)?)
}

fn search_output(r: &SearchResponse) -> Out {
    let mut t = String::new();
    if r.only_some_words == Some(true) {
        t.push_str("No document has all these words. Closest first:\n\n");
    }
    for h in &r.hits {
        t.push_str(&format!("{}\n    {} [{}, {}]\n", h.path, h.title, h.tier, h.source_trust));
        if let Some(why) = &h.outdated {
            t.push_str(&format!("    Outdated: {why}\n"));
        }
        t.push_str(&format!("    {}\n", h.snippet.replace('\n', " ")));
    }
    if r.hits.is_empty() {
        t.push_str("Nothing found.\n");
    }
    done(t, r.to_json())
}

/// A document file on disk: in the synced folder, or in a mounted one.
enum Place {
    /// `<domain>/<path>`
    Files(String),
    Mount {
        root: PathBuf,
        rel: String,
        state: Box<MountState>,
    },
}

fn place(s: &Session, what: &str) -> Place {
    let abs = std::path::absolute(what).unwrap_or_else(|_| PathBuf::from(what));
    // Resolve links in the folder, but keep the file name: the file may be gone.
    let abs = match (abs.parent().and_then(|p| p.canonicalize().ok()), abs.file_name()) {
        (Some(d), Some(n)) => d.join(n),
        _ => abs,
    };
    let slash = |p: &Path| p.to_string_lossy().replace('\\', "/");
    if let Ok(files) = s.e.files_dir().canonicalize()
        && let Ok(rel) = abs.strip_prefix(&files)
    {
        return Place::Files(slash(rel));
    }
    for up in abs.ancestors().skip(1) {
        if let Some(state) = StateFile::new(&s.inst.data, up).load()
            && let Ok(rel) = abs.strip_prefix(up)
        {
            return Place::Mount { root: up.to_owned(), rel: slash(rel), state: Box::new(state) };
        }
    }
    Place::Files(what.strip_prefix("files/").unwrap_or(what).to_owned())
}

fn read_place(s: &Session, what: &str) -> Result<(String, String, Vec<u8>), Fail> {
    let missing = |e| io_problem(&format!("`{what}` cannot be read."), e);
    let (domain, path, file) = match place(s, what) {
        Place::Files(rel) => {
            let (d, p) = rel.split_once('/').ok_or_else(|| usage(format!("`{what}` is not a document path."), "Use <domain>/<folder>/<file>.md"))?;
            (d.to_owned(), p.to_owned(), s.e.files_dir().join(&rel))
        }
        Place::Mount { root, rel, state } => {
            let own = state.files.iter().find(|f| f.path == rel).map(|f| f.uri.domain().to_owned());
            let (d, p) = match (own, state.domain_prefixed, rel.split_once('/')) {
                (_, true, Some((d, p))) => (d.to_owned(), p.to_owned()),
                (Some(d), _, _) => (d, rel.clone()),
                _ => (state.domains.first().cloned().unwrap_or_default(), rel.clone()),
            };
            (d, p, root.join(rel))
        }
    };
    Ok((domain, path, fs::read(file).map_err(missing)?))
}

fn lint(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["tier"], &[])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "path")?;
    let (domain, path, bytes) = read_place(&s, what)?;
    let tier = parse_opt(a.get("tier"), "tier", "session, working, canonical", Tier::parse)?;
    let r = s.e.check(&s.ctx, &domain, &path, &bytes, tier);
    lint_output(what, &r.errors, &r.warnings)
}

/// Like `done`, with the warnings that an answer carries.
fn done_with(mut t: String, what: &str, j: Json) -> Out {
    let w = j.get("warnings").and_then(|v| Vec::<ErrorPayload>::from_json(v).ok()).unwrap_or_default();
    problem_text(&mut t, &[], &w.into_iter().map(|w| (what.to_owned(), w)).collect::<Vec<_>>());
    done(t, j)
}

fn lint_output(what: &str, errors: &[ErrorPayload], warnings: &[ErrorPayload]) -> Out {
    let mut t = String::new();
    let label = |v: &[ErrorPayload]| v.iter().map(|e| (what.to_owned(), e.clone())).collect::<Vec<_>>();
    problem_text(&mut t, &label(errors), &label(warnings));
    if t.is_empty() {
        t.push_str("No problems found.\n");
    }
    let j = obj(vec![("errors", errors.to_vec().to_json()), ("warnings", warnings.to_vec().to_json())]);
    Ok(Output { text: t, json: j, code: u8::from(!errors.is_empty()) })
}

/// An empty folder, or a new checkout of an empty Git branch.
fn is_free(root: &Path) -> bool {
    fs::read_dir(root).is_ok_and(|mut d| d.all(|e| e.is_ok_and(|e| e.file_name() == ".git")))
}

fn with_gateway<T>(
    s: &Session,
    root: &Path,
    state: MountState,
    f: impl FnOnce(&mut GatewayCore<'_, Engine, DiskWorkspace>) -> Result<T, GatewayError>,
) -> Result<T, Fail> {
    let w = DiskWorkspace::new(root).map_err(|e| io_problem("The mounted folder cannot be used.", e))?;
    let ignore = Ignore::new(&fs::read_to_string(s.e.root.join(".ordignore")).unwrap_or_default());
    let file = StateFile::new(&s.inst.data, w.root());
    let mut g = GatewayCore { control: &s.e, workspace: &w, ctx: &s.ctx, state, ignore };
    let r = f(&mut g);
    // Keep what was achieved, also after an error half-way.
    file.save(&g.state).map_err(|e| io_problem("The mount state cannot be saved.", e))?;
    r.map_err(gw)
}

fn mount_session(s: Session, state: &MountState) -> Result<Session, Fail> {
    // A folder keeps the rights it was mounted with, so that a person's `ord push`
    // does not lend an agent's folder more than the agent has.
    check_mount(s.chain.first(), state)?;
    let chain: Vec<&str> = state.principal.iter().map(String::as_str).collect();
    if chain.last() != Some(&s.inst.settings.principal.as_str()) {
        return Err(problem(
            "NotYou",
            "This folder was mounted by someone else.",
            format!("It belongs to `{}`.", state.principal.join(" for ")),
            "Mount the slice again in a new folder",
        ));
    }
    let mut ctx = s.e.cfg.context(&chain, s.e.now())?;
    ctx.is_dreaming = state.dreaming;
    Ok(Session { chain: state.principal.clone(), ctx, ..s })
}

fn diff_cmd(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["version"], &[])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "path")?;
    let (old, new, from, to) = match place(&s, what) {
        Place::Mount { root, rel, state } => {
            let s = mount_session(s, &state)?;
            let (mine, theirs) = with_gateway(&s, &root, *state, |g| block_on(g.compare(&rel)))?;
            (theirs, mine, format!("{rel} (newest)"), format!("{rel} (yours)"))
        }
        Place::Files(rel) => {
            let d = s.e.find(&s.ctx, &rel).map_err(cp)?;
            let forks: Vec<_> = s.e.store.forks().map_err(st)?.into_iter().filter(|f| f.uri == d.uri.to_string()).collect();
            let disk = fs::read(s.e.files_dir().join(&rel)).map_err(|e| io_problem("The file cannot be read.", e))?;
            let id = match (a.get("version"), forks.first()) {
                (Some(v), _) => v.to_owned(),
                (None, Some(f)) => f.version_id.clone(),
                (None, None) => d.current_version_id.clone(),
            };
            let other = s.e.old_text_for(&s.ctx, &d, &id).map_err(cp)?;
            (other, disk, format!("{rel} (version {id})"), format!("{rel} (your file)"))
        }
    };
    diff_output(&old, &new, from, to)
}

fn diff_output(old: &[u8], new: &[u8], from: String, to: String) -> Out {
    let t = diff::unified(&String::from_utf8_lossy(old), &String::from_utf8_lossy(new), &from, &to);
    // What is no text looks the same for different bytes.
    let same = old == new;
    let lines = |b: &[u8]| b.split(|c| *c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec()).collect::<Vec<_>>();
    let ends = |v: Vec<Vec<u8>>| if v.last().is_some_and(Vec::is_empty) { v[..v.len() - 1].to_vec() } else { v };
    let t = if t.ends_with(diff::ONLY_ENDS) && ends(lines(old)) != ends(lines(new)) {
        t.replace(diff::ONLY_ENDS, "Only line endings and bytes that are not text differ.\n")
    } else {
        t
    };
    let t = if t.is_empty() && !same { format!("{from} and {to} differ only in bytes that are not text.\n") } else { t };
    let j = obj(vec![("equal", Json::Bool(same)), ("from", Json::Str(from)), ("to", Json::Str(to)), ("diff", Json::Str(t.clone()))]);
    Ok(Output { text: if same { "No differences.\n".into() } else { t }, json: j, code: if same { 0 } else { 2 } })
}

/// The rights and the name with which a command reaches the document behind a file. The
/// file may be gone.
fn stored(s: Session, what: &str) -> Result<(Session, String), Fail> {
    if Uri::parse(what).is_some() {
        return Ok((s, what.to_owned()));
    }
    match place(&s, what) {
        Place::Files(rel) => Ok((s, rel)),
        Place::Mount { rel, state, .. } => {
            let name = match state.files.iter().find(|f| f.path == rel) {
                Some(f) => f.uri.to_string(),
                None if state.domain_prefixed => rel,
                None => format!("{}/{rel}", state.domains.first().map_or("", String::as_str)),
            };
            Ok((mount_session(s, &state)?, name))
        }
    }
}

fn log(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &[])?;
    a.at_most(1)?;
    let (s, what) = stored(g.open()?, a.need(0, "uri|path")?)?;
    log_output(&s.e.history(&s.ctx, &what).map_err(cp)?)
}

fn log_output(h: &History) -> Out {
    let mut t = format!("{}\n{}\n\n", h.path, h.uri);
    if let Some(d) = &h.decided {
        t.push_str(&format!(
            "{}  {} by {}{}\n\n",
            d.at,
            d.decision,
            d.by,
            d.reason.iter().map(|r| format!(": {}", r.split_whitespace().collect::<Vec<_>>().join(" "))).collect::<String>()
        ));
    }
    for v in &h.versions {
        let who = v.act_as_id.as_ref().map_or_else(|| v.author_id.clone(), |p| format!("{} for {p}", v.author_id));
        let now = if v.current && h.deleted_at.is_none() { " (current)" } else { "" };
        t.push_str(&format!("{}  {}  {who}  {}{now}\n", v.version_id, v.at, v.change));
    }
    done(t, h.to_json())
}

fn show(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["version"], &[])?;
    a.at_most(1)?;
    let (s, what) = stored(g.open()?, a.need(0, "uri|path")?)?;
    let (d, b) = match a.get("version") {
        Some(v) => {
            let d = s.e.find_any(&s.ctx, &what).map_err(cp)?;
            let b = s.e.old_text_for(&s.ctx, &d, v).map_err(cp)?;
            (d, b)
        }
        None => {
            let d = s.e.find(&s.ctx, &what).map_err(cp)?;
            let b = s.e.text_for(&s.ctx, &d, &d.blob_sha256).map_err(cp)?.0;
            (d, b)
        }
    };
    show_output(&d, b)
}

fn show_output(d: &Document, b: Vec<u8>) -> Out {
    let t =
        String::from_utf8(b).map_err(|_| problem("NotText", format!("`{}` is not a text.", d.path), "It is an asset.", format!("ord blob fetch {}", d.uri)))?;
    done(t.clone(), obj(vec![("document", d.to_json()), ("text", Json::Str(t))]))
}

fn restore(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["version"], &[])?;
    a.at_most(1)?;
    let given = a.need(0, "uri|path")?;
    let (s, what) = stored(g.open()?, given)?;
    restore_output(given, &s.e.restore(&s.ctx, &what, a.get("version")).map_err(cp)?)
}

fn restore_output(what: &str, r: &CommitResponse) -> Out {
    done_with(format!("Restored {what}\n{}\n", r.uri), what, r.to_json())
}

fn resolve(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["version"], &["ours", "theirs", "merged"])?;
    a.at_most(1)?;
    let what = a.need(0, "path")?.to_owned();
    let how = ["ours", "theirs", "merged"].into_iter().filter(|f| a.flag(f)).collect::<Vec<_>>();
    let [how] = how[..] else { return Err(usage("Say which text to keep.", format!("ord resolve {what} --ours, --theirs or --merged"))) };
    let s = g.open()?;
    match place(&s, &what) {
        Place::Mount { root, rel, state } => {
            let s = mount_session(s, &state)?;
            let keep = if how == "theirs" { Keep::Theirs } else { Keep::Ours };
            let r = with_gateway(&s, &root, *state, |g| block_on(g.resolve(&rel, keep)))?;
            Ok(gateway_output(&r))
        }
        Place::Files(rel) => {
            let h = match how {
                "ours" => Resolution::Ours,
                "theirs" => Resolution::Theirs(a.get("version").map(str::to_owned)),
                _ => Resolution::Merged(fs::read(s.e.files_dir().join(&rel)).map_err(|e| io_problem("The file cannot be read.", e))?),
            };
            let r = s.e.resolve(&s.ctx, &rel, h).map_err(cp)?;
            done_with(format!("Resolved {rel}\n"), &rel, r.to_json())
        }
    }
}

fn promote(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, PROMOTE, &["derived", "attest-trust"])?;
    a.at_most(1)?;
    if a.get("reject").is_some() || a.get("into").is_some() {
        return packs::decide(&a, g);
    }
    let s = g.open()?;
    let what = a.need(0, "uri")?;
    let d = s.e.find(&s.ctx, what).map_err(cp)?;
    if a.flag("attest-trust") && a.get("version").is_none() {
        let text = s.e.text_for(&s.ctx, &d, &d.blob_sha256).map_err(cp)?.0;
        return read_first(&a, what, &d.current_version_id, &text, None);
    }
    let r = block_on(s.e.promote(&s.ctx, promote_request(&a, &d)?)).map_err(cp)?;
    promote_output(&r)
}

const PROMOTE: &[&str] = &["to", "type", "domain", "path", "reject", "into", "version"];

/// Nobody can answer for a text that they were not shown. So without a version, the text is
/// shown, and the command that accepts exactly this version.
fn read_first(a: &Args, what: &str, version: &str, new: &[u8], old: Option<&[u8]>) -> Out {
    let show = |b: &[u8]| ordinatio_policy::reveal(&String::from_utf8_lossy(b));
    let text = old.map_or_else(|| show(new), |o| diff::unified(&show(o), &show(new), "now", "proposed"));
    let mut c = vec!["promote".to_owned(), what.to_owned()];
    for k in PROMOTE.iter().filter(|k| **k != "version") {
        c.extend(a.get(k).into_iter().flat_map(|v| [format!("--{k}"), v.to_owned()]));
    }
    if a.flag("derived") {
        c.push("--derived".into());
    }
    c.extend(["--attest-trust".into(), "--version".into(), version.to_owned()]);
    let next = command_line(&c);
    let j = obj(vec![
        ("accepted", Json::Bool(false)),
        ("version_id", Json::Str(version.into())),
        ("text", Json::Str(text.clone())),
        ("command", Json::Str(next.clone())),
    ]);
    Ok(Output { text: format!("{text}\nNothing was accepted yet. If you answer for this text, run:\n  {next}\n"), json: j, code: 1 })
}

fn promote_request(a: &Args, d: &Document) -> Result<PromoteRequest, Fail> {
    let to = parse_opt(a.get("to"), "to", "working, canonical", |x| Tier::parse(x).filter(|t| *t != Tier::Session))?;
    Ok(PromoteRequest {
        uri: d.uri.clone(),
        base_version_id: a.get("version").unwrap_or(&d.current_version_id).to_owned(),
        mode: if a.flag("derived") { PromoteMode::Derived } else { PromoteMode::InPlace },
        to_tier: to.ok_or_else(|| usage("--to is missing.", "ord promote <uri> --to working|canonical"))?,
        to_domain: a.get("domain").map(str::to_owned),
        to_type: a.get("type").map(str::to_owned),
        to_path: a.get("path").map(str::to_owned),
        attest_trust: a.flag("attest-trust"),
    })
}

fn promote_output(r: &PromoteResponse) -> Out {
    let mut t = format!("Promoted to {}\n", r.uri);
    if let Some(o) = &r.aliased_from {
        t.push_str(&format!("The old address {o} still works\n"));
    }
    done_with(t, &r.uri.to_string(), r.to_json())
}

fn pin(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["off"])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "uri")?;
    let r = s.e.pin(&s.ctx, what, !a.flag("off")).map_err(cp)?;
    done(format!("{} {what}\n", if a.flag("off") { "Unpinned" } else { "Pinned" }), r.to_json())
}

fn hold(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["off"])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "uri|path")?;
    let u = s.e.hold(&s.ctx, what, !a.flag("off")).map_err(cp)?;
    hold_output(what, &u.to_string(), !a.flag("off"))
}

fn hold_output(what: &str, uri: &str, on: bool) -> Out {
    let t = if on { format!("{what} is on legal hold. It will not expire or be erased.\n") } else { format!("The legal hold on {what} is lifted.\n") };
    done(t, obj(vec![("uri", Json::Str(uri.to_owned())), ("legal_hold", Json::Bool(on))]))
}

fn share_item(i: &ShareItem) -> Json {
    obj(vec![
        ("uri", Json::Str(i.uri.to_string())),
        ("path", Json::Str(i.path.clone())),
        ("visibility", Json::Str(i.visibility.to_string())),
        ("shared_with", strs(&i.shared_with)),
    ])
}

fn who(i: &ShareItem) -> String {
    if i.shared_with.is_empty() { i.visibility.to_string() } else { i.shared_with.join(", ") }
}

fn share_output(r: &ShareReport, verb: &str, preview: bool) -> Output {
    let mut t = String::new();
    for i in &r.changed {
        t.push_str(&format!("{verb:<14}{}  ->  {}\n", i.path, who(i)));
    }
    list(&mut t, "unchanged", &r.unchanged);
    for Skipped { path: p, error: e } in &r.skipped {
        t.push_str(&format!("{:<14}{p}: {}\n", "skipped", e.why));
    }
    for w in &r.warnings {
        t.push_str(&format!("Note: {} {}\n", w.what, w.why));
    }
    let items = |v: &[ShareItem]| Json::Arr(v.iter().map(share_item).collect());
    let json = obj(vec![
        ("applied", Json::Bool(!preview)),
        ("changed", items(&r.changed)),
        ("unchanged", strs(&r.unchanged)),
        ("skipped", r.skipped.to_json()),
        ("still_shared", items(&r.still_shared)),
        ("warnings", r.warnings.to_json()),
    ]);
    Output { text: t, json, code: 0 }
}

fn share(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["with", "version"], &["write", "recursive", "yes", "dry-run"])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "uri|path|folder")?;
    let with = a.all("with").into_iter().map(|w| s.e.grantee(w)).collect::<Result<Vec<_>, _>>().map_err(cp)?;
    // A link can lead further than expected, so a recursive share is shown first.
    let recursive = a.flag("recursive");
    let apply = !a.flag("dry-run") && (!recursive || a.flag("yes"));
    let r = s.e.share_version(&s.ctx, what, &with, a.flag("write"), recursive, apply, a.get("version")).map_err(cp)?;
    let mut o = share_output(&r, if apply { "shared" } else { "would share" }, !apply);
    match r.changed.as_slice() {
        [] => {}
        [one] if apply => o.text.push_str(&format!("Link: {}\nRevoke it with: ord unshare \"{what}\"\n", one.uri)),
        _ if apply => o.text.push_str(&format!("Revoke it with: ord unshare \"{what}\" --recursive\n")),
        _ if recursive => o.text.push_str("Nothing was shared yet. Add --yes to share these documents.\n"),
        _ => o.text.push_str("Nothing was shared.\n"),
    }
    Ok(o)
}

fn unshare(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["with", "version"], &["recursive", "dry-run"])?;
    a.at_most(1)?;
    let s = g.open()?;
    let what = a.need(0, "uri|path|folder")?;
    let with = a.all("with").into_iter().map(|w| s.e.grantee(w)).collect::<Result<Vec<_>, _>>().map_err(cp)?;
    let apply = !a.flag("dry-run");
    let r = s.e.unshare_version(&s.ctx, what, &with, a.flag("recursive"), apply, a.get("version")).map_err(cp)?;
    Ok(unshare_output(&r, what, apply))
}

fn unshare_output(r: &ShareReport, what: &str, apply: bool) -> Output {
    let mut o = share_output(r, if apply { "revoked" } else { "would revoke" }, !apply);
    if !r.still_shared.is_empty() {
        o.text.push_str(&format!("{} of them are still shared for another reason, as shown.\n", r.still_shared.len()));
    }
    if r.dependents > 0 {
        o.text.push_str(&format!("{} other documents are still shared through this one. Revoke them with: ord unshare \"{what}\" --recursive\n", r.dependents));
    }
    o
}

fn shares(raw: &[String], g: &Global) -> Out {
    Args::parse(raw, &[], &[])?.at_most(0)?;
    let s = g.open()?;
    shares_output(&s.e.shared_documents(&s.ctx).map_err(cp)?)
}

fn shares_output(all: &[SharedDocument]) -> Out {
    let (explicit, default): (Vec<_>, Vec<_>) = all.iter().partition(|d| !d.shares.is_empty());
    let mut t = String::new();
    for d in &explicit {
        t.push_str(&format!("{}  ->  {}\n", d.item.path, who(&d.item)));
        for x in &d.shares {
            let via = if x.via.is_empty() { String::new() } else { format!(", through {}", x.via) };
            t.push_str(&format!("    {} by {} on {}{via}\n", ordinatio_core::Share::labels(std::slice::from_ref(x)).join(", "), x.shared_by, x.shared_at));
        }
    }
    if explicit.is_empty() {
        t.push_str("You have shared nothing.\n");
    }
    if !default.is_empty() {
        t.push_str(&format!("{} more documents are visible to others because of their folder's default or their own text.\n", default.len()));
    }
    let json = all.iter().map(|d| {
        let Json::Obj(mut o) = share_item(&d.item) else { unreachable!() };
        o.push(("shares".into(), d.shares.to_json()));
        Json::Obj(o)
    });
    let json = Json::Arr(json.collect());
    done(t, json)
}

fn gateway_output(r: &Report) -> Output {
    let mut t = String::new();
    list(&mut t, "sent", &r.pushed);
    list(&mut t, "deleted", &r.deleted);
    list(&mut t, "updated", &r.written);
    list(&mut t, "removed", &r.removed);
    list(&mut t, "kept", &r.kept);
    list(&mut t, "local", &r.local);
    if !r.local.is_empty() {
        t.push_str("Names that start with a dot are settings of this folder, so those files are not stored.\n");
    }
    list(&mut t, "conflict", &r.conflicts);
    problem_text(&mut t, &r.errors, &r.warnings);
    if r.truncated {
        t.push_str("Some documents were left out because of the slice's budget.\n");
    }
    if t.is_empty() {
        t.push_str("Everything is up to date.\n");
    }
    let j = obj(vec![
        ("pushed", strs(&r.pushed)),
        ("deleted", strs(&r.deleted)),
        ("written", strs(&r.written)),
        ("removed", strs(&r.removed)),
        ("kept", strs(&r.kept)),
        ("local", strs(&r.local)),
        ("conflicts", strs(&r.conflicts)),
        ("errors", problems(&r.errors)),
        ("warnings", problems(&r.warnings)),
        ("truncated", Json::Bool(r.truncated)),
    ]);
    Output { text: t, json: j, code: u8::from(!r.errors.is_empty() || !r.conflicts.is_empty()) }
}

fn mount(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["driver", "env"], &["watch", "ephemeral", "local", "dreaming"])?;
    a.at_most(2)?;
    if let Some(d) = a.get("driver").filter(|d| !["auto", "sync"].contains(d)) {
        return Err(problem(
            "DriverNotAvailable",
            format!("The driver `{d}` is not part of this version."),
            "Only `sync` exists; `9p` is planned for v2.",
            "Leave out --driver",
        ));
    }
    let mut s = g.open()?;
    s.ctx.is_dreaming = a.flag("dreaming");
    let dreaming = s.ctx.is_dreaming;
    let slice = a.need(0, "slice")?.to_owned();
    let dir = PathBuf::from(a.need(1, "dir")?);
    let w = DiskWorkspace::new(&dir).map_err(|e| io_problem("The folder cannot be used.", e))?;
    let root = w.root().to_owned();
    let sync_root = s.e.root.canonicalize().unwrap_or_else(|_| s.e.root.clone());
    if root.starts_with(&sync_root) || sync_root.starts_with(&root) {
        return Err(problem("BadMountPoint", "A slice cannot be mounted here.", "The folder overlaps with the synced folder.", "Choose a folder elsewhere"));
    }
    let file = StateFile::new(&s.inst.data, &root);
    let chain: Vec<&str> = s.chain.iter().map(String::as_str).collect();
    let state = match file.load() {
        Some(m) if m.slice_id == slice && m.principal == s.chain && m.dreaming == dreaming => m,
        old => {
            let empty = is_free(&root);
            if !empty {
                let why = if old.is_some() { "It holds another slice, or was mounted by someone else." } else { "It is not empty." };
                return Err(problem("BadMountPoint", "A slice cannot be mounted here.", why, "Choose an empty folder"));
            }
            MountState { dreaming, ..MountState::new(&slice, &chain) }
        }
    };
    let r = with_gateway(&s, &root, state, |g| block_on(g.hydrate()))?;
    let out = gateway_output(&r);
    if a.flag("ephemeral") {
        let push = |m| with_gateway(&s, &root, m, |g| block_on(g.push(false)));
        return ephemeral(&push, &s.chain[0], &root, &file, &a, &[], out, g.json);
    }
    if !a.flag("watch") {
        return Ok(Output {
            text: format!(
                "{}Mounted `{slice}` in {}\n",
                if r.written.len() > 20 { format!("{} files written\n", r.written.len()) } else { out.text },
                root.display()
            ),
            ..out
        });
    }
    emit(&out, g.json);
    let mut failed = None;
    let roots = [root.clone(), s.e.root.join(".ordinatio/journal")];
    watch(&roots, Duration::from_millis(500), Duration::from_millis(300), || {
        let again = file.load().ok_or_else(|| problem("NotMounted", "The mount state is gone.", "Its file was deleted.", "Mount the slice again"));
        match again.and_then(|m| with_gateway(&s, &root, m, |g| block_on(g.push(false)))) {
            Ok(r) => {
                if r.pushed.len() + r.deleted.len() + r.written.len() + r.removed.len() + r.conflicts.len() + r.errors.len() > 0 {
                    emit(&gateway_output(&r), g.json);
                }
                true
            }
            Err(e) => {
                failed = Some(e);
                false
            }
        }
    });
    match failed {
        Some(e) => Err(e),
        None => done("", Json::Null),
    }
}

/// Whatever in a mounted folder is not stored exactly as it is there: ignored names, links,
/// settings, a new Git repository. All of it would be lost with the folder.
fn left_behind(root: &Path, state: &MountState) -> Vec<String> {
    let stored: std::collections::BTreeMap<&str, &str> = state.files.iter().map(|f| (f.path.as_str(), f.sha256.as_str())).collect();
    let (mut out, mut todo) = (Vec::new(), vec![String::new()]);
    while let Some(dir) = todo.pop() {
        for e in fs::read_dir(root.join(&dir)).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = format!("{dir}{name}");
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                if name.starts_with('.') { out.push(path) } else { todo.push(path + "/") }
            } else if !(name == ".DS_Store"
                || state.synthesized.contains(&path)
                || e.file_type().is_ok_and(|t| t.is_file())
                    && stored.get(path.as_str()).is_some_and(|s| fs::read(e.path()).is_ok_and(|b| sha256::sha256_hex(&b) == **s)))
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Removes a mounted folder after a push, if nothing is lost with it.
fn remove_folder(root: &Path, file: &StateFile, r: &Report, out: &mut Output) -> Result<(), Fail> {
    let state = file.load().ok_or_else(|| problem("NotMounted", "The mount state is gone.", "Its file was deleted.", "Mount the slice again"))?;
    let left = left_behind(root, &state);
    let whole = r.errors.is_empty() && r.conflicts.is_empty() && left.is_empty();
    let mut kept = !whole;
    if whole {
        // The mount is forgotten first. If only a part can be removed, a later push must not
        // take the missing files for deleted ones.
        file.remove();
        if let Err(e) = fs::remove_dir_all(root) {
            kept = true;
            out.code = 1;
            out.text.push_str(&format!(
                "The folder {} was removed only in part ({e}). Everything in it is stored, and it is no longer a mounted folder.\nFix: Delete what is left of it yourself\n",
                root.display()
            ));
        }
    } else {
        list(&mut out.text, "not sent", &left);
        out.text.push_str(&format!("The folder {} was kept, because not everything in it was sent.\n", root.display()));
    }
    if let Json::Obj(o) = &mut out.json {
        o.push(("folder_kept".into(), Json::Bool(kept)));
        o.push(("not_sent".into(), strs(&left)));
    }
    Ok(())
}

/// Runs a command in a fresh mount, sends its changes and removes the folder.
#[allow(clippy::too_many_arguments)]
fn ephemeral(
    push: &dyn Fn(MountState) -> Result<Report, Fail>,
    who: &str,
    root: &Path,
    file: &StateFile,
    a: &Args,
    own: &[&str],
    mounted: Output,
    json: bool,
) -> Out {
    let Some((prog, args)) = a.rest.split_first() else {
        return Err(usage("--ephemeral needs a command.", "ord mount <slice> <dir> --ephemeral -- <command>"));
    };
    if !json {
        eprint!("{}", mounted.text);
    }
    let mut c = std::process::Command::new(prog);
    clean::clean(&mut c, &[a.all("env"), own.to_vec()].concat());
    let status = c.args(args).current_dir(root).env(ACTING, who).status().map_err(|e| io_problem(&format!("`{prog}` cannot be started."), e))?;
    let state = file.load().ok_or_else(|| problem("NotMounted", "The mount state is gone.", "Its file was deleted.", "Mount the slice again"))?;
    let r = push(state)?;
    let mut out = gateway_output(&r);
    remove_folder(root, file, &r, &mut out)?;
    if !status.success() {
        out.text.push_str(&format!("The command ended with {status}. {}\n", clean::HINT));
        out.code = 1;
    }
    if let Json::Obj(o) = &mut out.json {
        o.push(("command_status".into(), status.code().map_or(Json::Null, |c| Json::Int(c.into()))));
    }
    Ok(out)
}

fn push(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["confirm-deletes", "remove"])?;
    a.at_most(1)?;
    let s = g.open()?;
    let dir = a.need(0, "dir")?;
    let root = Path::new(dir).canonicalize().map_err(|e| io_problem(&format!("`{dir}` cannot be opened."), e))?;
    let file = StateFile::new(&s.inst.data, &root);
    let state = file.load().ok_or_else(|| {
        problem("NotMounted", format!("`{dir}` is not a mounted slice."), "There is no record of a mount in this folder.", "ord mount <slice> <dir>")
    })?;
    let s = mount_session(s, &state)?;
    let r = with_gateway(&s, &root, state, |g| block_on(g.push(a.flag("confirm-deletes"))))?;
    let mut out = gateway_output(&r);
    if a.flag("remove") {
        remove_folder(&root, &file, &r, &mut out)?;
    }
    Ok(out)
}

fn render(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["role", "group", "cap", "tier"], &[])?;
    a.at_most(1)?;
    let s = g.open()?;
    if !ordinatio_policy::may_see_raw(&s.ctx) {
        return Err(problem("Forbidden", "You cannot preview other roles.", "It needs the `doc:read_raw` capability.", "Ask an administrator"));
    }
    let what = a.need(0, "path")?;
    let (domain, path, bytes) = read_place(&s, what)?;
    let text = String::from_utf8(bytes).map_err(|e| io_problem("The file is not text.", e))?;
    let at = ordinatio_engine::body_start(&text);
    let an = conditional::analyze(&text[at..]);
    let own = |k| a.all(k).into_iter().map(str::to_owned).collect();
    let tier = match s.e.store.path_holder(&domain, &nfc::nfc_lower(&path)).map_err(st)? {
        Some(d) => d.tier.to_string(),
        None => Tier::Working.to_string(),
    };
    let c = conditional::RenderContext {
        roles: own("role"),
        groups: own("group"),
        capabilities: own("cap"),
        project: s.e.project_of(&path),
        domain,
        tier: a.get("tier").map_or(tier, str::to_owned),
    };
    let r = an.render(&text[at..], &c);
    let full = format!("{}{}", &text[..at], r.text);
    let lines = text[..at].matches('\n').count();
    let errors: Vec<ErrorPayload> = r.errors.iter().map(|e| e.payload(what, lines)).collect();
    for e in &errors {
        if !g.json {
            eprintln!("{} {}", e.what, e.why);
        }
    }
    Ok(Output { json: obj(vec![("text", Json::Str(full.clone())), ("errors", errors.to_json())]), text: full, code: u8::from(!errors.is_empty()) })
}

fn blob(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["out"], &[])?;
    a.at_most(2)?;
    if a.need(0, "fetch")? != "fetch" {
        return Err(usage("The only blob command is `fetch`.", "ord blob fetch <uri> [--out <file>]"));
    }
    let s = g.open()?;
    let d = s.e.find(&s.ctx, a.need(1, "uri")?).map_err(cp)?;
    let (b, _) = s.e.text_for(&s.ctx, &d, &d.blob_sha256).map_err(cp)?;
    blob_output(&d, &b, a.get("out"))
}

fn blob_output(d: &Document, b: &[u8], out: Option<&str>) -> Out {
    let name = d.path.rsplit('/').next().unwrap_or("blob").to_owned();
    let out = PathBuf::from(out.map_or(name, str::to_owned));
    let mut f = fs::File::create_new(&out).map_err(|e| io_problem(&format!("{} cannot be created.", out.display()), e))?;
    f.write_all(b).map_err(|e| io_problem("The file cannot be written.", e))?;
    done(
        format!("{} ({} bytes)\n", out.display(), b.len()),
        obj(vec![("file", Json::Str(out.display().to_string())), ("size", Json::Int(b.len() as i64)), ("uri", d.uri.to_json())]),
    )
}

fn links(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["dry-run", "to-uri"])?;
    a.at_most(2)?;
    if a.need(0, "normalize")? != "normalize" {
        return Err(usage("The only links command is `normalize`.", "ord links normalize <path> [--dry-run]"));
    }
    let what = a.need(1, "path")?;
    let s = g.open()?;
    let Place::Files(rel) = place(&s, what) else {
        return Err(usage("Links are normalized in the synced folder.", "Use a path below files/"));
    };
    let file = s.e.files_dir().join(&rel);
    let text = fs::read_to_string(&file).map_err(|e| io_problem("The file cannot be read.", e))?;
    let (new, left) = s.e.normalize_links(&s.ctx, &text).map_err(cp)?;
    let mut t = diff::unified(&text, &new, &rel, &rel);
    for l in &left {
        t.push_str(&format!("left      {l}\n"));
    }
    let changed = new != text;
    if changed && !a.flag("dry-run") {
        fs::write(&file, &new).map_err(|e| io_problem("The file cannot be written.", e))?;
        t.push_str("The file was changed. Run `ord sync` to store it.\n");
    }
    if t.is_empty() {
        t.push_str("There is nothing to change.\n");
    }
    done(t, obj(vec![("changed", Json::Bool(changed)), ("left", strs(&left)), ("text", Json::Str(new))]))
}

impl Session {
    /// The number of statements that the caller may see, and their text.
    fn graph(&self, f: ordinatio_engine::graph::GraphFormat, slice: Option<&str>) -> Result<(usize, String), Fail> {
        if !self.ctx.capabilities.contains(&Capability::GraphRead) {
            return Err(problem("Forbidden", "You cannot read the graph.", "It needs the `graph:read` capability.", "Ask an administrator"));
        }
        let sources = match slice {
            Some(x) => Some(self.e.slice_documents(&self.ctx, x, None).map_err(cp)?.0.iter().map(|d| d.uri.to_string()).collect()),
            None => None,
        };
        let q = self.e.store.query_quads(&self.ctx, &QuadFilter { sources, ..Default::default() }, self.e.now()).map_err(st)?;
        Ok((q.len(), ordinatio_engine::graph::export(&q, f, &self.e.cfg.prefix_map.prefixes)))
    }
}

fn graph(raw: &[String], g: &Global) -> Out {
    use ordinatio_engine::graph::GraphFormat;
    let a = Args::parse(raw, &["format", "slice"], &[])?;
    a.at_most(1)?;
    if a.need(0, "export")? != "export" {
        return Err(usage("The only graph command is `export`.", "ord graph export --format <format>"));
    }
    let names: Vec<_> = GraphFormat::ALL.iter().map(|f| f.as_str()).collect();
    let f = parse_opt(a.get("format"), "format", &names.join(", "), GraphFormat::parse)?.unwrap_or(GraphFormat::Jsonl);
    let s = g.open()?;
    let (n, t) = s.graph(f, a.get("slice"))?;
    done(t.clone(), obj(vec![("format", f.to_json()), ("count", Json::Int(n as i64)), ("content", Json::Str(t))]))
}

fn fsck(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["fix-safe", "confirm-purge"])?;
    a.at_most(0)?;
    let s = g.open()?;
    let f = s.e.fsck(a.flag("fix-safe")).map_err(st)?;
    let mut t = String::new();
    for x in &f {
        let k = if x.severity == Severity::Error { "error" } else { "warning" };
        t.push_str(&format!("{k:<10}{}: {}\n          Fix: {}\n", x.code, x.what, x.fix));
    }
    let mut purged = 0;
    if a.flag("confirm-purge") {
        purged = s.e.purge_unused().map_err(st)?;
        t.push_str(&format!("Deleted {purged} unused objects.\n"));
    }
    if t.is_empty() {
        t.push_str("No problems found.\n");
    }
    let row = |x: &ordinatio_engine::Finding| {
        obj(vec![
            ("severity", Json::Str(if x.severity == Severity::Error { "error" } else { "warning" }.into())),
            ("code", Json::Str(x.code.into())),
            ("what", Json::Str(x.what.clone())),
            ("fix_command", Json::Str(x.fix.clone())),
        ])
    };
    let bad = f.iter().any(|x| x.severity == Severity::Error);
    Ok(Output { text: t, json: obj(vec![("findings", Json::Arr(f.iter().map(row).collect())), ("purged", Json::Int(purged as i64))]), code: u8::from(bad) })
}

fn reindex(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["full"])?;
    a.at_most(0)?;
    let i = Instance::find(g.ctx.as_deref())?;
    let (e, notes) = Engine::reindex(i.config()?, Path::new(&i.settings.sync_dir), &i.data, &i.settings.machine, !a.flag("full")).map_err(st)?;
    let n = e.store.all_documents().map_err(st)?.len();
    let mut t: String = notes.iter().map(|n| format!("note      {n}\n")).collect();
    t.push_str(&format!("Rebuilt the index with {n} documents.\n"));
    done(t, obj(vec![("documents", Json::Int(n as i64)), ("notes", strs(&notes))]))
}
