//! What an agent may not do, it can ask for. A person approves the exact command, and it runs
//! once, with that person's rights (FR-30).
//!
//! A request is a proposal in the folder `policy.requests_path`. So the limits on proposals,
//! rejections and their reasons, synchronization and the history apply to it as they are.
//! Nothing here runs a command: that is the task of the person's own program.
//!
//! One rule keeps an approval to what the person saw: a request names each document that it
//! touches, all of them are shown with their text, and approving names the version of each.
//! What cannot be shown like that, such as a whole folder, cannot be asked for.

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
        /// Where the documents are that it touches, and who can read them now.
        pub about: Vec<String>,
        /// Why the agent asks, in its own words.
        pub reason: String,
        /// What would be accepted or shared, with a sign for each invisible character. This,
        /// `replaces` and `about` are only for a person.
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
        "share" => (&["--with"], &["--write", "--link"]),
        "unshare" => (&["--with"], &["--link"]),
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
        if a == "--recursive" {
            return Err(refused("The person has to see each text. Ask for the documents one by one."));
        }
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
        match cmd.as_str() {
            "action" => {}
            "share" => self.may_be_given(&self.grantees(&args)?, option(&args, "--write").is_some())?,
            _ => drop(self.grantees(&args)?),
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
                    let to = self.find(ctx, &into)?;
                    if !self.is_markdown(&d.path) || !self.is_markdown(&to.path) {
                        return Err(refused("Only Markdown can be accepted into another document."));
                    }
                    let u = to.uri.to_string();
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
                    let stays = ["--derived", "--domain", "--type", "--path"].iter().all(|n| option(&args, n).is_none());
                    if stays && option(&args, "--to").and_then(Tier::parse).is_some_and(|t| t <= d.tier) {
                        return Err(refused(format!("The document already has the tier `{}`.", d.tier)));
                    }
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
                let d = self.find_any(ctx, &target)?;
                args[1] = d.uri.to_string();
                if cmd == "restore" {
                    let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
                    match option(&args, "--version") {
                        Some(v) if !all.iter().any(|x| x.version_id == v) => return Err(refused(format!("The document has no version `{v}`."))),
                        None if d.deleted_at.is_none() => {
                            return Err(refused("The document is not deleted, so `--version <id>` has to name an older text."));
                        }
                        _ => {}
                    }
                }
                // The approval is the confirmation that this asks for.
                if cmd == "purge" {
                    add(&mut args, "--confirm");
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

    /// Who a share or its end is for.
    fn grantees(&self, args: &[String]) -> CpResult<Vec<Grantee>> {
        let mut with = Vec::new();
        for (n, v) in options(args)? {
            match n {
                // Stands for the link that is made when the command runs.
                "--link" => with.push(Grantee { with: ShareWith::Link, id: "new".into() }),
                "--with" if v == "link" => return Err(refused("A web address for everyone is asked for with `--link`.")),
                "--with" => with.push(self.grantee(v)?),
                _ => {}
            }
        }
        if with.is_empty() {
            with.push(self.grantee("everyone")?);
        }
        Ok(with)
    }

    /// Every document that a command touches: those that it names, and the file or the
    /// description that always goes with one of them.
    fn touched(&self, ctx: &CallerContext, args: &[String]) -> CpResult<Vec<Document>> {
        let mut out: Vec<Document> = Vec::new();
        for a in documents_of(args) {
            let d = self.find_any(ctx, a)?;
            let file = self.subject_of(ctx, d.clone()).map_err(store_error)?;
            let about = self.description_of(ctx, &file).map_err(store_error)?;
            for d in [Some(d), Some(file), about].into_iter().flatten() {
                if !out.iter().any(|x| x.uri == d.uri) {
                    out.push(d);
                }
            }
        }
        Ok(out)
    }

    /// Who can read a document now, in words.
    fn readers(&self, ctx: &CallerContext, d: &Document) -> CpResult<String> {
        let who = Share::labels(&self.shares_now(ctx, d).map_err(store_error)?);
        Ok(match d.visibility {
            _ if !who.is_empty() => who.join(", "),
            Visibility::Shared => "everyone".into(),
            _ if d.owner_agents_allowed => format!("{} and their own agents", d.owner_id),
            _ => format!("nobody but {}", d.owner_id),
        })
    }

    /// The text of a document for someone who decides about it. All of it, or an error.
    fn whole_text(&self, ctx: &CallerContext, d: &Document) -> CpResult<Vec<u8>> {
        let (b, partly) = self.text_for(ctx, d, &d.blob_sha256)?;
        if partly { Err(denied(&Denial::RawTextRequired)) } else { Ok(b) }
    }

    /// What a command would leave behind, and the text that this replaces. Each document in
    /// `touched` is in one of the two.
    fn outcome(&self, ctx: &CallerContext, args: &[String], touched: &[Document]) -> CpResult<(Option<String>, Option<String>)> {
        let show = |b: Vec<u8>| {
            String::from_utf8(b).map_or_else(
                |e| format!("This is not a text, so it cannot be shown here ({} bytes). Look at it before you decide.", e.as_bytes().len()),
                |t| reveal(&t),
            )
        };
        let Some((first, rest)) = touched.split_first() else { return Ok((None, None)) };
        let now = self.whole_text(ctx, first)?;
        if option(args, "--into").is_some() {
            let [d] = rest else { return Err(refused("It is about more than these two documents.")) };
            let old = self.whole_text(ctx, d)?;
            return Ok((Some(show(self.accepted_text(first, d, option(args, "--attest-trust").is_some())?)), Some(show(old))));
        }
        let new = if args[0] == "restore" { self.restored_text(ctx, first, option(args, "--version"))? } else { now.clone() };
        if rest.is_empty() {
            let replaces = (args[0] == "restore" && first.deleted_at.is_none()).then(|| show(now));
            return Ok((Some(show(new)), replaces));
        }
        let mut all = format!("== {}\n{}\n", reveal(&views::full_path(first)), show(new));
        for d in rest {
            all.push_str(&format!("== {}\n{}\n", reveal(&views::full_path(d)), show(self.whole_text(ctx, d)?)));
        }
        Ok((Some(all), None))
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
            "share" => (Risk::High, "Whoever can read it may keep a copy, and also sees later versions"),
            "promote" if has("--derived") => (Risk::High, "It makes a copy that everyone can read, and they may keep it"),
            "promote" if has("--domain") => (Risk::High, "Other people may read it there, and keep a copy"),
            "hold" if has("--off") => (Risk::High, "The document can expire and be erased"),
            "promote" if has("--attest-trust") => (Risk::High, "You answer for the text, and others follow it"),
            "promote" if option(args, "--to") == Some(Tier::Canonical.as_str()) => (Risk::High, "Others rely on accepted documents"),
            "promote" if option(args, "--into").is_some() => (Risk::High, "It replaces the text of a document. `ord restore` brings the old one back"),
            "promote" | "restore" if steers() => (Risk::High, "Others follow this text"),
            "restore"
                if self
                    .find_any(ctx, &args[1])
                    .is_ok_and(|d| d.visibility != Visibility::Private || self.shares_now(ctx, &d).map_or(true, |s| !s.is_empty())) =>
            {
                (Risk::High, "Whoever can read the document now will also read this text")
            }
            "promote" | "restore" | "hold" | "pin" | "unshare" => (Risk::Low, "Another command can take it back"),
            _ => (Risk::High, "It is not known what this does"),
        };
        (risk, why.into())
    }

    /// Stores a request. Returns its path, `<domain>/<path>`. It goes where the document is that
    /// it is about. For an action, `domain` says who can read it. `before` hears the path when
    /// everything else is checked, and can still say no.
    pub fn request(
        &self,
        ctx: &CallerContext,
        args: &[String],
        why: &str,
        domain: Option<&str>,
        before: impl FnOnce(&str) -> CpResult<()>,
    ) -> CpResult<(String, CommitResponse)> {
        let folder = self.requests_path()?;
        if why.trim().is_empty() {
            return Err(refused("The person needs a reason to decide."));
        }
        let args = self.exact_command(ctx, args)?;
        let _l = self.lock().map_err(store_error)?;
        let about = args.get(1).and_then(|a| Uri::parse(a));
        let place = about.as_ref().map(|u| u.domain().to_owned());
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
        // `save` checks the same again. Here, a refusal costs nothing.
        if let Some(e) = self.check(ctx, &domain, &path, text.as_bytes(), None).errors.into_iter().next() {
            return Err(ControlPlaneError::unprocessable(e));
        }
        self.refuse_rejected(ctx, text.as_bytes())?;
        self.room_for_proposal(ctx)?;
        before(&format!("{domain}/{path}"))?;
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
        // Whoever decides must be able to see all of it. If any of it changes, they look again.
        let mut version_id = d.current_version_id.clone();
        let (mut about, mut text, mut replaces) = (Vec::new(), None, None);
        let mut wrong = |e: ControlPlaneError| {
            if problem.is_none() {
                problem = Some(*e.error);
            }
        };
        // Whoever asks knows what they asked for, and hears nothing more about it here.
        if known && ctx.kind == PrincipalKind::Human {
            let touched = self.touched(ctx, &command).unwrap_or_else(|e| {
                wrong(e);
                vec![]
            });
            for d in &touched {
                let who = self.readers(ctx, d)?;
                let seen = sha256::sha256_hex(who.as_bytes());
                about.push(format!("{} (read by {who})", reveal(&views::full_path(d))));
                version_id.push_str(&format!(".{}{}", &d.current_version_id[d.current_version_id.len().saturating_sub(8)..], &seen[..8]));
            }
            match self.outcome(ctx, &command, &touched) {
                Ok(x) => (text, replaces) = x,
                Err(e) => wrong(e),
            }
            if let Some(a) = command.get(1).filter(|_| command[0] == "action").and_then(|a| self.cfg.actions.get(a)) {
                version_id.push_str(&format!(".{}", &a.run.sha256[..8]));
            }
            if command[0] == "share"
                && let Ok(with) = self.grantees(&command)
                && let Err(e) = self.share(ctx, &command[1], &with, option(&command, "--write").is_some(), false, false)
            {
                wrong(e);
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
            replaces,
            about,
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
