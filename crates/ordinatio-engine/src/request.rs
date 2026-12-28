//! What an agent may not do, it can ask for. A person approves the exact command, and it runs
//! once, with that person's rights (FR-30).
//!
//! A request is a proposal in the folder `policy.requests_path`. So the limits on proposals,
//! rejections and their reasons, synchronization and the history apply to it as they are.
//! Nothing here runs a command: that is the task of the person's own program.

use crate::*;
use ordinatio_config::Risk;
use ordinatio_parser::peek;
use ordinatio_policy::{Action, authorize, find_hidden, reveal};

json_struct! {
    /// A request, as a person needs to see it.
    pub struct RequestView {
        pub uri: Uri,
        /// Names this request and the documents that it is about, exactly as they are shown here.
        pub version_id: String,
        /// `<domain>/<path>`
        pub path: String,
        pub by: String,
        /// The words of the command, without `ord`.
        pub command: Vec<String>,
        /// `low` or `high`.
        pub risk: String,
        pub risk_why: String,
        /// Where the documents are that it names.
        pub about: Vec<String>,
        /// Why the agent asks, in its own words.
        pub reason: String,
        /// What would be accepted or shared, with a sign for each invisible character.
        pub text: Option<String>,
        /// The text that it would replace.
        pub replaces: Option<String>,
        /// Why it cannot be approved, for example because the document has changed.
        pub problem: Option<ErrorPayload>,
    }
}

/// Commands that can be asked for. All others are open to agents, or about this computer.
pub const REQUESTABLE: [&str; 8] = ["action", "hold", "pin", "promote", "purge", "restore", "share", "unshare"];

fn refused(why: impl Into<String>) -> ControlPlaneError {
    unprocessable("BadRequest", "This cannot be asked for.", why, format!("ord request \"<why>\" -- <{}> <uri> <options>", REQUESTABLE.join("|")))
}

/// The options that a request may use: those with a value, and those without. Others would
/// change nothing, such as `--dry-run`, or mislead whoever approves.
fn options_of(cmd: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match cmd {
        "promote" => (&["--to", "--type", "--domain", "--path", "--into", "--version"], &["--derived", "--attest-trust"]),
        "restore" => (&["--version"], &[]),
        "share" => (&["--with"], &["--write", "--recursive", "--yes", "--link"]),
        "unshare" => (&["--with"], &["--recursive", "--link"]),
        "purge" => (&[], &["--confirm"]),
        "hold" | "pin" => (&[], &["--off"]),
        _ => (&[], &[]),
    }
}

/// Reads the options after `<command> <target>` as the command itself will. Anything that could
/// be read in two ways is refused.
fn options(args: &[String]) -> CpResult<Vec<(&str, &str)>> {
    let (valued, flags) = options_of(&args[0]);
    let mut out: Vec<(&str, &str)> = Vec::new();
    let mut it = args[2..].iter();
    while let Some(a) = it.next() {
        let (name, value) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        let value = if flags.contains(&name) && value.is_none() {
            ""
        } else if valued.contains(&name) {
            value
                .or_else(|| it.next().map(String::as_str))
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| refused(format!("`{name}` needs a value.")))?
        } else {
            return Err(refused(format!("`{a}` cannot be part of `{}` here.", args[0])));
        };
        // The last one would count, and the person would read about the first.
        if name != "--with" && out.iter().any(|(n, _)| *n == name) {
            return Err(refused(format!("`{name}` is there twice.")));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// The value of an option, or an empty text for one that takes none.
fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    if args.len() < 2 || args[0] == "action" {
        return None;
    }
    options(args).ok()?.into_iter().find(|(n, _)| *n == name).map(|(_, v)| v)
}

/// The documents that a command names.
pub fn documents_of(args: &[String]) -> Vec<&str> {
    match args {
        [cmd, about, ..] if cmd != "action" => std::iter::once(about.as_str()).chain(option(args, "--into")).collect(),
        _ => vec![],
    }
}

/// The command as someone would type it.
pub fn command_line(args: &[String]) -> String {
    let quote = |a: &String| {
        let plain = !a.is_empty() && a.chars().all(|c| c.is_alphanumeric() || "-_./:=@+,".contains(c));
        if plain { a.clone() } else { format!("'{}'", a.replace('\'', "'\\''")) }
    };
    format!("ord {}", args.iter().map(quote).collect::<Vec<_>>().join(" "))
}

impl<B: Backend> Engine<B> {
    fn requests_path(&self) -> CpResult<&str> {
        self.cfg.requests_path.as_deref().ok_or_else(|| {
            unprocessable(
                "NoRequests",
                "This instance takes no requests.",
                "`policy.requests_path` is not set.",
                "Ask the person directly, or set it in scriptorium.toml to a folder that `proposal_globs` covers",
            )
        })
    }

    fn is_request(&self, d: &Document) -> bool {
        self.cfg.requests_path.as_ref().is_some_and(|p| d.path.starts_with(&format!("{p}/")))
    }

    /// Checks a command that someone asks for, and ties it to the version it is about. The
    /// result is the only command that an approval runs.
    fn exact_command(&self, ctx: &CallerContext, args: &[String]) -> CpResult<Vec<String>> {
        let mut args = args.to_vec();
        let Some(cmd) = args.first().filter(|c| REQUESTABLE.contains(&c.as_str())).cloned() else {
            return Err(refused(format!("Only these commands need a person's approval: {}.", REQUESTABLE.join(", "))));
        };
        if args.len() > 64 || args.iter().map(String::len).sum::<usize>() > 8000 {
            return Err(refused("The command is too long to be read."));
        }
        if args.iter().any(|a| a.contains(['\n', '\r', '\t']) || !find_hidden(a).iter().all(|h| h.kind != ordinatio_policy::HiddenKind::Invisible)) {
            return Err(refused("The command has characters that nobody can see."));
        }
        // Who acts, and where, is for the person to say.
        if let Some(a) = args.iter().find(|a| ["--", "--as", "--ctx", "--json"].contains(&a.split('=').next().unwrap_or(""))) {
            return Err(refused(format!("`{a}` cannot be part of it.")));
        }
        let Some(target) = args.get(1).filter(|a| !a.starts_with('-')).cloned() else {
            return Err(refused(format!("What it is about must come right after `{cmd}`.")));
        };
        if cmd != "action" {
            options(&args)?;
        }
        let add = |args: &mut Vec<String>, flag: &str| {
            if option(args, flag).is_none() {
                args.push(flag.to_owned());
            }
        };
        match cmd.as_str() {
            "action" => {
                if !self.cfg.actions.contains_key(&target) {
                    let all: Vec<_> = self.cfg.actions.keys().cloned().collect();
                    return Err(refused(format!("There is no action `{target}`. Known: {}.", if all.is_empty() { "none".into() } else { all.join(", ") })));
                }
            }
            "promote" => {
                let d = self.find(ctx, &target)?;
                args[1] = d.uri.to_string();
                // Others may read the request, and a path can say too much.
                if let Some(into) = option(&args, "--into").map(str::to_owned) {
                    if let Some((n, _)) = options(&args)?.iter().find(|(n, _)| !["--into", "--version", "--attest-trust"].contains(n)) {
                        return Err(refused(format!("`{n}` does nothing together with `--into`.")));
                    }
                    let u = self.find(ctx, &into)?.uri.to_string();
                    // No value starts with two dashes, so this is the option itself.
                    for i in 2..args.len() {
                        if args[i] == "--into" {
                            args[i + 1].clone_from(&u);
                        } else if args[i].starts_with("--into=") {
                            args[i] = format!("--into={u}");
                        }
                    }
                } else {
                    if !matches!(option(&args, "--to"), Some("working" | "canonical")) {
                        return Err(refused("`--to working`, `--to canonical` or `--into <uri>` is missing."));
                    }
                    let (domain, kind) = (option(&args, "--domain").unwrap_or(&d.domain), option(&args, "--type").unwrap_or(&d.doc_type));
                    if d.uri.relocated(domain, kind).is_none() || !self.cfg.domains.contains_key(domain) {
                        return Err(refused(format!("`{domain}` or `{kind}` is not a valid name.")));
                    }
                }
                // Whoever approves this answers for the text, so the command says so.
                if self.steers(ctx, &args)? && d.source_trust != SourceTrust::HumanAuthored {
                    add(&mut args, "--attest-trust");
                }
                match option(&args, "--version") {
                    None => args.extend(["--version".into(), d.current_version_id]),
                    Some(v) if v == d.current_version_id => {}
                    Some(_) => return Err(stale(Some(&d.current_version_id))),
                }
            }
            _ => {
                match self.find_any(ctx, &target) {
                    Ok(d) => {
                        args[1] = d.uri.to_string();
                        if cmd == "restore" && d.deleted_at.is_none() && option(&args, "--version").is_none() {
                            return Err(refused("The document is not deleted, so `--version <id>` has to name an older text."));
                        }
                    }
                    // A folder has no address.
                    Err(e) => {
                        let Some((domain, folder)) = self.as_folder(&target).filter(|_| option(&args, "--recursive").is_some()) else { return Err(e) };
                        let all = self.store.query_slice(ctx, &SliceFilter::default(), self.now()).map_err(store_error)?;
                        let below: Vec<_> = all.iter().filter(|d| d.domain == domain && d.path.starts_with(&folder)).collect();
                        if below.is_empty() {
                            return Err(e);
                        }
                        // Others may read the request, so it must not be the first to name the folder.
                        if !below.iter().any(|d| d.visibility == Visibility::Shared) {
                            return Err(unprocessable(
                                "PrivateFolder",
                                "This cannot be asked for.",
                                "Nothing in this folder is shared yet, and a request would tell others its name.",
                                "Ask for its documents one by one. A request names them by address",
                            ));
                        }
                    }
                }
                // The approval is the confirmation that these ask for.
                match cmd.as_str() {
                    "share" if option(&args, "--recursive").is_some() => add(&mut args, "--yes"),
                    "purge" => add(&mut args, "--confirm"),
                    _ => {}
                }
            }
        }
        Ok(args)
    }

    /// Whether others will follow the text that a command puts somewhere.
    fn steers(&self, ctx: &CallerContext, args: &[String]) -> CpResult<bool> {
        let d = self.find_any(ctx, &args[1])?;
        let path = match (option(args, "--into"), option(args, "--path")) {
            _ if args[0] != "promote" => d.path,
            (Some(into), _) => self.find(ctx, into)?.path,
            (None, Some(p)) => p.to_owned(),
            (None, None) => match self.promotion_path(&d, option(args, "--type").unwrap_or(&d.doc_type), option(args, "--derived").is_none()) {
                Ok(p) => p,
                Err(_) => return Ok(false),
            },
        };
        Ok(self.cfg.needs_attestation(&nfc::nfc_lower(&path)))
    }

    /// What a recursive share covers now, one line for each document. This includes what is
    /// shared already, since that says nothing about who can read it.
    fn covers(&self, ctx: &CallerContext, args: &[String]) -> CpResult<String> {
        let mut with = options(args)?.into_iter().filter(|(n, _)| *n == "--with").map(|(_, w)| self.grantee(w)).collect::<CpResult<Vec<_>>>()?;
        if option(args, "--link").is_some() {
            with.push(self.grantee("link")?);
        }
        for g in with.iter_mut().filter(|g| g.with == ShareWith::Link) {
            // Stands for the link that is made when the command runs.
            g.id = "new".into();
        }
        let r = self.share(ctx, &args[1], &with, option(args, "--write").is_some(), true, false)?;
        let mut all: Vec<&String> = r.changed.iter().map(|i| &i.path).chain(&r.unchanged).collect();
        all.sort();
        Ok(all.into_iter().map(|p| format!("{p}\n")).collect())
    }

    /// The configuration decides about its own actions. About the commands of `ord`, this does.
    /// Only what is listed as low is low.
    fn risk(&self, ctx: &CallerContext, args: &[String]) -> (Risk, String) {
        let has = |n: &str| option(args, n).is_some();
        let steers = || self.steers(ctx, args).unwrap_or(true);
        let (risk, why) = match args[0].as_str() {
            "action" => match args.get(1).and_then(|a| self.cfg.actions.get(a)) {
                Some(a) => return (a.risk, a.description.clone()),
                None => (Risk::High, "This action does not exist"),
            },
            "purge" => (Risk::High, "The document and its history are gone for good"),
            "share" => (Risk::High, "Whoever can read it may keep a copy"),
            "promote" if has("--derived") => (Risk::High, "It makes a copy that everyone can read, and they may keep it"),
            "promote" if has("--domain") => (Risk::High, "Other people may read it there, and keep a copy"),
            "hold" if has("--off") => (Risk::High, "The document can expire and be erased"),
            "promote" if has("--attest-trust") => (Risk::High, "You answer for the text, and others follow it"),
            "promote" if option(args, "--to") == Some(Tier::Canonical.as_str()) => (Risk::High, "Others rely on accepted documents"),
            "promote" if option(args, "--into").is_some() => (Risk::High, "It replaces the text of a document. `ord restore` brings the old one back"),
            "promote" | "restore" if steers() => (Risk::High, "Others follow this text"),
            "promote" | "restore" | "hold" | "pin" | "unshare" => (Risk::Low, "Another command can take it back"),
            _ => (Risk::High, "It is not known what this does"),
        };
        (risk, why.into())
    }

    /// Stores a request. Returns its path, `<domain>/<path>`. It goes where the document is that
    /// it is about. For an action, `domain` says who can read it.
    pub fn request(&self, ctx: &CallerContext, args: &[String], why: &str, domain: Option<&str>) -> CpResult<(String, CommitResponse)> {
        let folder = self.requests_path()?;
        if why.trim().is_empty() {
            return Err(refused("The person needs a reason to decide."));
        }
        let args = self.exact_command(ctx, args)?;
        let _l = self.lock().map_err(store_error)?;
        let about = args.get(1).and_then(|a| Uri::parse(a));
        let place = match &about {
            Some(u) => Some(u.domain().to_owned()),
            None if args[0] == "action" => None,
            None => self.as_folder(&args[1]).map(|(d, _)| d),
        };
        let domain = match (place, domain) {
            (Some(p), Some(d)) if p != d => return Err(refused(format!("It is about a document in `{p}`, so it belongs there."))),
            (Some(p), _) => p,
            (None, Some(d)) => d.to_owned(),
            (None, None) => {
                let open: Vec<&str> = self.cfg.domains.keys().filter(|d| ctx.domains.contains(d)).map(String::as_str).collect();
                match open[..] {
                    [one] => one.to_owned(),
                    [] => return Err(hidden()),
                    _ => {
                        return Err(unprocessable(
                            "DomainNeeded",
                            "It is not clear who may read this request.",
                            format!("You work in several domains: {}.", open.join(", ")),
                            "Add --domain <domain> before the lone --",
                        ));
                    }
                }
            }
        };
        let id = new_id(self.next_ts().map_err(store_error)?);
        // JSON text is also valid in YAML.
        let words = args.iter().map(|a| json::Json::Str(a.clone()).to_string()).collect::<Vec<_>>().join(", ");
        // Others may read this. An address says nothing about a private document, a path would.
        let title = json::Json::Str(format!("Request: {} {}", args[0], args[1]));
        let refs = about.map_or_else(String::new, |u| format!("refs: [\"{u}\"]\n"));
        let text = format!("---\ntitle: {title}\ncommand: [{words}]\n{refs}---\n# Why\n\n{}\n\n# Command\n\n    {}\n", why.trim(), command_line(&args));
        if peek(text.as_bytes(), "command").map(|v| v.scalars()).as_ref() != Some(&args) {
            return Err(refused("The command has characters that cannot be stored."));
        }
        let tail = id.to_string().to_ascii_lowercase();
        let path = format!("{folder}/{}-{}.md", args[0], &tail[tail.len() - 10..]);
        let r = self.save(ctx, &domain, &path, text.as_bytes(), None, SaveOptions { minted: Some(id), ..Default::default() })?.response;
        Ok((format!("{domain}/{path}"), r))
    }

    /// The requests that wait for a decision.
    pub fn requests(&self, ctx: &CallerContext) -> CpResult<Vec<RequestView>> {
        let Some(p) = &self.cfg.requests_path else { return Ok(vec![]) };
        let f = SliceFilter { include: vec![format!("{p}/**")], ..Default::default() };
        let docs = self.store.query_slice(ctx, &f, self.now()).map_err(store_error)?;
        docs.iter().map(|d| self.view(ctx, d)).collect()
    }

    pub fn request_view(&self, ctx: &CallerContext, what: &str) -> CpResult<RequestView> {
        let d = self.find(ctx, what)?;
        if !self.is_request(&d) {
            return Err(unprocessable("NotARequest", format!("`{}` is not a request.", d.path), "Only requests can be approved.", "ord approve"));
        }
        self.view(ctx, &d)
    }

    fn view(&self, ctx: &CallerContext, d: &Document) -> CpResult<RequestView> {
        let raw = self.text_for(ctx, d, &d.blob_sha256)?.0;
        let body = String::from_utf8_lossy(&raw[body_start(&String::from_utf8_lossy(&raw)).min(raw.len())..]).into_owned();
        let command = peek(&raw, "command").map(|v| v.scalars()).unwrap_or_default();
        let mut problem = None;
        // The file can have been written by hand, so it gets the same checks again.
        match self.exact_command(ctx, &command) {
            Ok(c) if c == command => {}
            Ok(_) => problem = Some(*refused("It does not say exactly what would be accepted.").error),
            Err(e) => problem = Some(*e.error),
        }
        let known = command.first().is_some_and(|c| REQUESTABLE.contains(&c.as_str()));
        let (risk, risk_why) = if known { self.risk(ctx, &command) } else { (Risk::High, "It is not a command that can be asked for".into()) };
        let read = |what: &str| -> Option<String> {
            let d = self.find_any(ctx, what).ok()?;
            if let Some(v) = option(&command, "--version").filter(|_| command[0] == "restore") {
                return Some(reveal(&String::from_utf8(self.old_text_for(ctx, &d, v).ok()?).ok()?));
            }
            let t = String::from_utf8(self.text_for(ctx, &d, &d.blob_sha256).ok()?.0).ok()?;
            Some(reveal(&t))
        };
        // If one of these documents changes, the person has to look again.
        let mut version_id = d.current_version_id.clone();
        let about = if known { documents_of(&command) } else { vec![] };
        let mut places = Vec::new();
        for a in &about {
            if let Ok(d) = self.find_any(ctx, a) {
                places.push(reveal(&views::full_path(&d)));
                version_id.push_str(&format!(".{}", &d.current_version_id[d.current_version_id.len().saturating_sub(8)..]));
            }
        }
        let mut text = about.first().and_then(|a| read(a));
        if known && command[0] == "share" && option(&command, "--recursive").is_some() && problem.is_none() {
            match self.covers(ctx, &command) {
                Ok(t) if t.is_empty() => problem = Some(*refused("Nothing would be shared.").error),
                Ok(t) => {
                    version_id.push_str(&format!(".{}", &sha256::sha256_hex(t.as_bytes())[..8]));
                    text = Some(format!("{}\n\nEverything that it covers now:\n{}", text.unwrap_or_default(), reveal(&t)));
                }
                // Whoever asks may not share, but whoever decides must see this.
                Err(e) if ctx.kind == PrincipalKind::Human => problem = Some(*e.error),
                Err(_) => {}
            }
        }
        // The first version says who asked. A later one could have been saved by someone else.
        let by = self.store.versions(ctx, &d.uri).map_err(store_error)?.into_iter().find(|v| v.version_id == d.current_version_id);
        Ok(RequestView {
            uri: d.uri.clone(),
            version_id,
            path: views::full_path(d),
            by: by.map_or_else(|| d.owner_id.clone(), |v| v.author_id),
            text,
            replaces: option(&command, "--into").and_then(read),
            about: places,
            risk: risk.to_string(),
            risk_why,
            reason: reveal(body.trim()),
            // In a list, one request must not look like two.
            command: command.iter().map(|a| reveal(a).replace('\n', "<U+000A>").replace('\t', "<U+0009>")).collect(),
            problem,
        })
    }

    /// Closes a request as approved and returns its command, for the person's program to run.
    /// `version` is what the person read. Only a person can approve, and only once.
    pub fn approve(&self, ctx: &CallerContext, what: &str, version: &str) -> CpResult<RequestView> {
        if ctx.kind != PrincipalKind::Human || !ctx.act_chain.is_empty() {
            return Err(denied(&Denial::HumanRequired));
        }
        let _l = self.lock().map_err(store_error)?;
        let v = self.request_view(ctx, what)?;
        if v.version_id != version {
            return Err(stale(Some(&v.version_id)));
        }
        if let Some(p) = v.problem {
            return Err(ControlPlaneError::unprocessable(p));
        }
        let d = self.find(ctx, &v.uri.to_string())?;
        let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
        let mut target = d.clone();
        target.tier = Tier::Canonical;
        authorize(ctx, &target, &grants, Action::Promote, self.now()).map_err(|e| denied(&e))?;
        // The decision and the request itself stay in the history, and the command keeps its own record.
        self.close(ctx, &d, Decision::Accepted, None)?;
        Ok(v)
    }
}
