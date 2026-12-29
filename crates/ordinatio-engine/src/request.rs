//! What an agent may not do, it can ask for. A person approves the exact command, and it runs
//! once, with that person's rights (FR-30).
//!
//! A request is a proposal in the folder `policy.requests_path`. So the limits on proposals,
//! rejections and their reasons, synchronization and the history apply to it as they are.
//! Nothing here runs a command: that is the task of the person's own program.
//!
//! An approval names a hash of everything that the person was shown. If any of it is
//! different by then, nothing happens and they look again.

use crate::wish::shown;
use crate::*;
use ordinatio_config::Risk;
use ordinatio_core::json::JsonCodec;
use ordinatio_parser::{peek, set_fields};
use ordinatio_policy::{Action, HiddenKind, authorize, check_promotion, find_hidden, reveal};
use std::collections::BTreeMap;

json_struct! {
    /// A request, as a person needs to see it.
    pub struct RequestView {
        pub uri: Uri,
        /// `seal()` of everything that is shown here. A list has none.
        pub version_id: Option<String>,
        /// `<domain>/<path>`
        pub path: String,
        pub by: String,
        /// The words of the command, without `ord`.
        pub command: Vec<String>,
        /// The file that an action starts, with its hash.
        pub program: Option<String>,
        /// Variables of the person's environment that the program gets.
        pub env: Vec<String>,
        /// `low` or `high`.
        pub risk: String,
        pub risk_why: String,
        /// Why the agent asks, in its own words.
        pub reason: String,
        /// Where the documents are, and who can read them now. This, `after`, `text` and
        /// `replaces` are only for a person.
        pub about: Vec<String>,
        /// What will be so afterwards, for example who can read it then.
        pub after: Vec<String>,
        /// What would be stored, shown to others or erased, with a sign for each invisible
        /// character.
        pub text: Option<String>,
        /// The text that it would replace.
        pub replaces: Option<String>,
        /// Some of it may not go to a model in the cloud.
        pub local_only: bool,
        /// Why it cannot be approved, for example because the document has changed.
        pub problem: Option<ErrorPayload>,
    }
}

impl RequestView {
    /// A name for this request and everything in this view. Whoever shows it and whoever runs
    /// it work it out for themselves, so that a server cannot show one thing and send another.
    pub fn seal(&self) -> String {
        let bare = Self { version_id: None, ..self.clone() };
        sha256::sha256_hex(bare.to_json().to_string().as_bytes())
    }

    /// Whether it asks for nothing but what can be asked for. For whoever got it from elsewhere.
    pub fn is_sound(&self) -> bool {
        let words = match &self.command[..] {
            [a, _, ..] if a == "action" => self.program.is_some(),
            [cmd, uri, rest @ ..] => {
                let whole = |o: Options<'_>| cmd == "promote" || o.has("--version") && !o.all(WITH).contains(&"link");
                Uri::parse(uri).is_some() && self.program.is_none() && options(cmd, rest).is_ok_and(whole)
            }
            _ => false,
        };
        words && plain_words(&self.command).is_ok()
    }
}

/// Commands that can be asked for.
pub const REQUESTABLE: [&str; 6] = ["action", "promote", "restore", "share", "unshare", "purge"];

const ATTEST: &str = "--attest-trust";
/// The only option that can be there more than once.
const WITH: &str = "--with";

/// The options of a command that can be part of a request: with a value, and without one.
fn grammar(cmd: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match cmd {
        "promote" => (&["--into", "--path", "--to", "--type", "--version"], &[ATTEST]),
        "restore" => (&["--version"], &[]),
        "share" => (&["--version", WITH], &["--write"]),
        "unshare" => (&["--version", WITH], &[]),
        "purge" => (&["--version"], &["--confirm"]),
        _ => return None,
    })
}

pub(crate) struct Options<'a>(BTreeMap<&'a str, Vec<&'a str>>);

impl<'a> Options<'a> {
    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
    pub fn get(&self, name: &str) -> Option<&'a str> {
        self.all(name).first().copied()
    }
    pub fn all(&self, name: &str) -> &[&'a str] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }
}

pub(crate) fn refused(why: impl Into<String>) -> ControlPlaneError {
    unprocessable(
        "BadRequest",
        "This cannot be asked for.",
        why,
        "ord request \"<why>\" -- promote <proposal> --to canonical, or --into <document>. Or: restore, share, unshare or purge <document>, or action <name>",
    )
}

/// Reads what follows the document as the command itself will. Anything that could be read in
/// two ways is refused.
fn options<'a>(cmd: &str, args: &'a [String]) -> CpResult<Options<'a>> {
    let Some((valued, flags)) = grammar(cmd) else { return Err(refused(format!("`{cmd}` has no such words."))) };
    let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut it = args.iter();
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
            return Err(refused(format!("`{a}` cannot be part of it.")));
        };
        // The last one would count, and the person would read about the first.
        let all = out.entry(name).or_default();
        if if name == WITH { all.contains(&value) } else { !all.is_empty() } {
            return Err(refused(format!("`{name}` is there twice.")));
        }
        all.push(value);
    }
    Ok(Options(out))
}

/// Refuses words that a person would read wrongly, or that say who acts.
fn plain_words(args: &[String]) -> CpResult<()> {
    if args.len() > 64 || args.iter().map(String::len).sum::<usize>() > 8000 {
        return Err(refused("The command is too long to be read."));
    }
    if args.iter().any(|a| a.contains(['\n', '\r', '\t']) || find_hidden(a).iter().any(|h| h.kind == HiddenKind::Invisible)) {
        return Err(refused("The command has characters that nobody can see."));
    }
    if let Some(a) = args.iter().find(|a| ["--", "--as", "--ctx", "--json"].contains(&a.split('=').next().unwrap_or(""))) {
        return Err(refused(format!("`{a}` cannot be part of it.")));
    }
    match args.get(1) {
        Some(a) if a.starts_with('-') => Err(refused(format!("What it is about must come right after `{}`.", args[0]))),
        _ => Ok(()),
    }
}

/// The documents that a command names, as they are written there.
pub fn documents_of(args: &[String]) -> Vec<&str> {
    match args {
        [cmd, about, rest @ ..] if cmd != "action" => std::iter::once(about.as_str()).chain(options(cmd, rest).ok().and_then(|o| o.get("--into"))).collect(),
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

/// What a request about a document would do.
pub(crate) struct Plan {
    /// The document, or the proposal.
    pub doc: Document,
    pub wish: Wish,
}

#[allow(clippy::large_enum_variant)] // One exists at a time, for the length of a call.
pub(crate) enum Wish {
    Accept(Accept),
    Restore { version: String },
    Share { with: Vec<Grantee>, write: bool },
    Unshare { with: Vec<Grantee> },
    Erase,
}

pub(crate) struct Accept {
    /// The document that it replaces.
    pub into: Option<Document>,
    /// Where the text would be afterwards.
    path: String,
    tier: Tier,
    doc_type: String,
    /// Whether the person answers for the text.
    attest: bool,
    /// Whether others will follow it.
    steers: bool,
}

impl<B: Backend> Engine<B> {
    pub(crate) fn is_request(&self, d: &Document) -> bool {
        self.cfg.requests_path.as_ref().is_some_and(|p| d.path.starts_with(&format!("{p}/")))
    }

    /// Checks a command that someone asks for, and writes it out in full, with the version of
    /// the proposal. An approval runs only what this returns.
    fn exact_command(&self, ctx: &CallerContext, args: &[String]) -> CpResult<(Vec<String>, Option<Plan>)> {
        let [cmd, target, rest @ ..] = args else { return Err(refused("The command is not complete.")) };
        if !REQUESTABLE.contains(&cmd.as_str()) {
            return Err(refused(format!("Only these commands can be asked for: {}.", REQUESTABLE.join(", "))));
        }
        plain_words(args)?;
        if cmd == "action" {
            if !self.cfg.actions.contains_key(target) {
                let all: Vec<_> = self.cfg.actions.keys().cloned().collect();
                return Err(refused(format!("There is no action `{target}`. Known: {}.", if all.is_empty() { "none".into() } else { all.join(", ") })));
            }
            return Ok((args.to_vec(), None));
        }

        let o = options(cmd, rest)?;
        if cmd != "promote" {
            return self.exact_change(ctx, cmd, target, &o).map(|(c, p)| (c, Some(p)));
        }
        let p = self.find(ctx, target)?;
        if !self.cfg.is_proposal_path(&p.path) || self.is_request(&p) {
            return Err(refused("Only a proposal can be accepted. Save the text in a proposal folder first."));
        }
        if !self.is_markdown(&p.path) {
            return Err(refused("Only Markdown can be accepted."));
        }
        if o.get("--version").is_some_and(|v| v != p.current_version_id) {
            return Err(stale(Some(&p.current_version_id)));
        }
        // Others may read the request, and a path can say too much, so it has addresses.
        let mut exact = vec![cmd.clone(), p.uri.to_string()];
        let (into, path, tier, doc_type): (_, String, _, _) = if let Some(into) = o.get("--into") {
            if let Some(n) = ["--to", "--type", "--path"].iter().find(|n| o.has(n)) {
                return Err(refused(format!("`{n}` does nothing together with `--into`.")));
            }
            let d = self.find(ctx, into)?;
            if !self.is_markdown(&d.path) {
                return Err(refused("Only Markdown can be replaced."));
            }
            exact.extend(["--into".into(), d.uri.to_string()]);
            let x = (d.path.clone(), d.tier, d.doc_type.clone());
            (Some(d), x.0, x.1, x.2)
        } else {
            let Some(tier) = o.get("--to").and_then(Tier::parse).filter(|t| *t != Tier::Session) else {
                return Err(refused("`--to working`, `--to canonical` or `--into <document>` is missing."));
            };
            let doc_type = o.get("--type").map_or_else(|| p.doc_type.clone(), str::to_owned);
            if p.uri.relocated(&p.domain, &doc_type).is_none() {
                return Err(refused(format!("`{doc_type}` is not a valid type.")));
            }
            if tier <= p.tier && !o.has("--type") && !o.has("--path") {
                return Err(refused(format!("The document already has the tier `{}`.", p.tier)));
            }
            let path = match o.get("--path") {
                Some(x) => x.to_owned(),
                None => self.promotion_path(&p, &doc_type, true)?,
            };
            exact.extend(["--to".into(), tier.to_string()]);
            for n in ["--type", "--path"] {
                exact.extend(o.get(n).into_iter().flat_map(|v| [n.to_owned(), v.to_owned()]));
            }
            (None, path, tier, doc_type)
        };
        // Whoever approves this answers for the text, so the command says so. Where nobody has to,
        // it does not, whatever the agent wrote.
        let steers = self.cfg.needs_attestation(&nfc::nfc_lower(&path));
        let trust = SourceTrust::combine(std::iter::once(&p).chain(&into).map(|d| d.source_trust));
        let attest = steers && trust != SourceTrust::HumanAuthored;
        if attest {
            exact.push(ATTEST.into());
        }
        exact.extend(["--version".into(), p.current_version_id.clone()]);
        Ok((exact, Some(Plan { doc: p, wish: Wish::Accept(Accept { into, path, tier, doc_type, attest, steers }) })))
    }

    /// The text of a document for someone who decides about it. All of it, or an error.
    pub(crate) fn whole_text(&self, ctx: &CallerContext, d: &Document) -> CpResult<Vec<u8>> {
        self.whole_version(ctx, d, &d.blob_sha256)
    }

    pub(crate) fn whole_version(&self, ctx: &CallerContext, d: &Document, sha: &str) -> CpResult<Vec<u8>> {
        let (b, partly) = self.text_for(ctx, d, sha)?;
        if partly { Err(denied(&Denial::RawTextRequired)) } else { Ok(b) }
    }

    /// The text that would be stored, and the one that it replaces.
    fn outcome(&self, ctx: &CallerContext, proposal: &Document, p: &Accept) -> CpResult<(Vec<u8>, Option<Vec<u8>>)> {
        let new = self.whole_text(ctx, proposal)?;
        if let Some(d) = &p.into {
            let old = self.whole_text(ctx, d)?;
            let new = self.accepted_text(proposal, d, p.attest)?;
            return Ok((self.at_its_place(ctx, proposal, p, &new, Some(&d.uri))?, Some(old)));
        }
        let trust = if p.attest { SourceTrust::HumanAuthored } else { proposal.source_trust };
        // What `promote` writes, too.
        let fields = [
            ("uri", proposal.uri.relocated(&proposal.domain, &p.doc_type).map(|u| u.to_string())),
            ("type", Some(p.doc_type.clone())),
            ("tier", Some(p.tier.to_string())),
            ("source_trust", Some(trust.to_string())),
            ("ttl", None),
        ];
        let new = set_fields(&new, &fields).map_err(|e| ControlPlaneError::unprocessable(e.payload(&proposal.path)))?;
        Ok((self.at_its_place(ctx, proposal, p, &new, None)?, None))
    }

    /// The path decides some lines too, such as the project, or how far a text is trusted.
    fn at_its_place(&self, ctx: &CallerContext, proposal: &Document, p: &Accept, text: &[u8], existing: Option<&Uri>) -> CpResult<Vec<u8>> {
        let domain = &proposal.domain;
        let vp = PathValidator::validate(domain, &p.path).map_err(|e| ControlPlaneError::unprocessable(e.payload(&p.path)))?;
        Ok(self.placed(ctx, &vp, domain, text, existing, new_id(self.now()))?.0.normalized_bytes)
    }

    /// Whether the text would be refused at its place. An approval counts only once, so it
    /// should not be spent on a command that fails.
    fn rehearse(&self, ctx: &CallerContext, proposal: &Document, p: &Accept, text: &[u8]) -> CpResult<()> {
        let person = ctx.kind == PrincipalKind::Human;
        let bad = self.check(ctx, &proposal.domain, &p.path, text, Some(p.tier)).errors.into_iter();
        // The person may write where the agent may not.
        if let Some(e) = bad.into_iter().find(|e| person || e.code != Denial::ReadOnlyPath.payload().code) {
            return Err(ControlPlaneError::unprocessable(e));
        }
        if !person {
            return Ok(());
        }
        if let Some(d) = &p.into {
            self.may_accept(ctx, proposal, d, p.attest)?;
            let grants = self.store.grants(ctx, &d.uri).map_err(store_error)?;
            return authorize(ctx, d, &grants, Action::Write, self.now()).map_err(|e| denied(&e));
        }
        check_promotion(ctx, proposal.source_trust, p.steers, p.attest).map_err(|e| denied(&e))?;
        let grants = self.store.grants(ctx, &proposal.uri).map_err(store_error)?;
        let mut target = proposal.clone();
        target.tier = p.tier;
        let action = if p.tier == Tier::Canonical { Action::Promote } else { Action::Write };
        authorize(ctx, &target, &grants, action, self.now()).map_err(|e| denied(&e))?;
        self.no_unsaved_edits(proposal)?;
        match self.store.holder(ctx, &proposal.domain, &nfc::nfc_lower(&p.path)).map_err(store_error)? {
            Some(d) if d.uri != proposal.uri => Err(unprocessable(
                "PathInUse",
                format!("`{}` is in use already.", p.path),
                "Another document has this path.",
                "Ask with another --path, or with --into",
            )),
            _ => Ok(()),
        }
    }

    /// The configuration decides about its own actions. About documents, this does.
    fn risk(&self, command: &[String], plan: Option<&Plan>) -> (Risk, String) {
        const REPLACES: &str = "It replaces the text of a document. `ord restore` brings the old one back";
        let Some(Plan { doc, wish }) = plan else {
            return match command.get(1).and_then(|a| self.cfg.actions.get(a)) {
                Some(a) => (a.risk, a.description.clone()),
                None => (Risk::High, "It cannot be approved as it is".into()),
            };
        };
        let (risk, why) = match wish {
            Wish::Accept(p) if p.attest => (Risk::High, "You answer for the text, and others follow it"),
            Wish::Accept(p) if p.steers => (Risk::High, "Others follow this text"),
            Wish::Accept(p) if p.into.is_some() => (Risk::High, REPLACES),
            Wish::Accept(p) if p.tier == Tier::Canonical => (Risk::High, "Others rely on accepted documents"),
            Wish::Accept(_) => (Risk::Low, "It becomes an ordinary document"),
            Wish::Restore { .. } if self.cfg.needs_attestation(&doc.path) => (Risk::High, "Others follow this text"),
            Wish::Restore { .. } if doc.deleted_at.is_none() => (Risk::High, REPLACES),
            Wish::Restore { .. } if doc.tier == Tier::Canonical => (Risk::High, "Others rely on accepted documents"),
            Wish::Restore { .. } if doc.visibility != Visibility::Private => (Risk::High, "Others can read it again"),
            Wish::Restore { .. } => (Risk::Low, "A deleted document comes back, for the same readers"),
            Wish::Share { write: true, .. } => (Risk::High, "Others can read it and change it"),
            Wish::Share { .. } => (Risk::High, "Others can read it. What they copy, `ord unshare` does not take back"),
            Wish::Unshare { .. } => (Risk::Low, "Others can no longer read it. `ord share` undoes this"),
            Wish::Erase => (Risk::High, "Nothing can bring it back"),
        };
        (risk, why.into())
    }

    /// Where a request goes. That of a document goes where the document is. For an action, the
    /// domain says who can read it.
    fn request_domain(&self, ctx: &CallerContext, about: Option<&Plan>, given: Option<&str>) -> CpResult<String> {
        match (about.map(|p| &p.doc.domain), given) {
            (Some(p), Some(d)) if p != d => Err(refused(format!("It is about a document in `{p}`, so it belongs there."))),
            (Some(p), _) => Ok(p.clone()),
            (None, Some(d)) if self.cfg.domains.contains_key(d) && ctx.domains.contains(d) => Ok(d.to_owned()),
            (None, Some(_)) => Err(hidden()),
            (None, None) => {
                let open: Vec<&String> = self.cfg.domains.keys().filter(|d| ctx.domains.contains(d.as_str())).collect();
                match open[..] {
                    [one] => Ok(one.clone()),
                    [] => Err(hidden()),
                    _ => Err(unprocessable(
                        "DomainNeeded",
                        "It is not clear who may read this request.",
                        format!("You work in several domains: {}.", open.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", ")),
                        "Add --domain <domain> before the lone --",
                    )),
                }
            }
        }
    }

    /// Stores a request. Returns its path, `<domain>/<path>`. `before` hears that path when
    /// everything else is checked, and can still say no.
    pub fn request(
        &self,
        ctx: &CallerContext,
        args: &[String],
        why: &str,
        domain: Option<&str>,
        before: impl FnOnce(&str) -> CpResult<()>,
    ) -> CpResult<(String, CommitResponse)> {
        let Some(folder) = &self.cfg.requests_path else {
            return Err(unprocessable(
                "NoRequests",
                "This instance takes no requests.",
                "`policy.requests_path` is not set.",
                "Ask the person directly, or set it in scriptorium.toml to a folder that `proposal_globs` covers",
            ));
        };
        if why.trim().is_empty() {
            return Err(refused("The person needs a reason to decide."));
        }
        let _l = self.lock().map_err(store_error)?;
        let (args, plan) = self.exact_command(ctx, args)?;
        if let Some(Plan { doc, wish: Wish::Accept(p) }) = &plan {
            // Whoever cannot see all of a text can still ask. The person sees it.
            match self.outcome(ctx, doc, p) {
                Ok((text, _)) => self.rehearse(ctx, doc, p, &text)?,
                Err(e) if e.status == 403 => {}
                Err(e) => return Err(e),
            }
        }
        let domain = self.request_domain(ctx, plan.as_ref(), domain)?;
        let ts = self.next_ts().map_err(store_error)?;
        let id = new_id(ts);
        // JSON text is also valid in YAML.
        let words = args.iter().map(|a| json::Json::Str(a.clone()).to_string()).collect::<Vec<_>>().join(", ");
        let title = json::Json::Str(format!("Request: {} {}", args[0], args[1]));
        let refs = plan.map_or_else(String::new, |p| format!("refs: [\"{}\"]\n", p.doc.uri));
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
        let mut new = self.asset_record(ctx, &domain, &path, None, id, ts)?.document();
        new.path.clone_from(&path);
        let action = if ctx.is_dreaming { Action::DreamPropose } else { Action::Propose };
        authorize(ctx, &new, &[], action, self.now()).map_err(|d| denied(&d))?;
        self.refuse_rejected(ctx, text.as_bytes())?;
        self.room_for_proposal(ctx)?;
        before(&format!("{domain}/{path}"))?;
        let r = self.save(ctx, &domain, &path, text.as_bytes(), None, SaveOptions { minted: Some(id), ..Default::default() })?.response;
        Ok((format!("{domain}/{path}"), r))
    }

    /// The requests that wait for a decision, without the texts that they are about.
    pub fn requests(&self, ctx: &CallerContext) -> CpResult<Vec<RequestView>> {
        let Some(p) = &self.cfg.requests_path else { return Ok(vec![]) };
        let f = SliceFilter { include: vec![format!("{p}/**")], ..Default::default() };
        let docs = self.store.query_slice(ctx, &f, self.now()).map_err(store_error)?;
        docs.iter().map(|d| self.view(ctx, d, false)).collect()
    }

    pub fn request_view(&self, ctx: &CallerContext, what: &str) -> CpResult<RequestView> {
        let d = self.find(ctx, what)?;
        if !self.is_request(&d) {
            return Err(unprocessable("NotARequest", format!("`{}` is not a request.", d.path), "Only requests can be approved.", "ord approve"));
        }
        self.view(ctx, &d, true)
    }

    fn view(&self, ctx: &CallerContext, d: &Document, full: bool) -> CpResult<RequestView> {
        let raw = self.text_for(ctx, d, &d.blob_sha256)?.0;
        let text = String::from_utf8_lossy(&raw);
        let mut command = peek(&raw, "command").map(|v| v.scalars()).unwrap_or_default();
        // The file can have been written by hand, so it gets the same checks again.
        let (plan, mut problem) = match self.exact_command(ctx, &command) {
            Ok((c, plan)) if c == command => (plan, None),
            Ok(_) => (None, Some(*refused("It does not say exactly what would be accepted.").error)),
            Err(e) => (None, Some(*e.error)),
        };
        let (risk, risk_why) = self.risk(if problem.is_none() { &command } else { &[] }, plan.as_ref());
        // The first version says who asked, and the last one who wrote what is there now.
        let all = self.store.versions(ctx, &d.uri).map_err(store_error)?;
        let by = match (all.first(), all.iter().find(|v| v.version_id == d.current_version_id)) {
            (Some(a), Some(b)) if a.author_id != b.author_id => format!("{}, and changed by {}", a.author_id, b.author_id),
            (Some(a), _) => a.author_id.clone(),
            _ => d.owner_id.clone(),
        };
        let action = self.cfg.actions.get(command.get(1).map_or("", String::as_str)).filter(|_| problem.is_none() && command[0] == "action");
        let mut v = RequestView {
            uri: d.uri.clone(),
            version_id: None,
            path: views::full_path(d),
            by,
            env: action.map(|a| a.env.clone()).unwrap_or_default(),
            program: action.map(|a| format!("{} sha256:{}", a.run.file, a.run.sha256)),
            risk: risk.to_string(),
            risk_why,
            reason: reveal(text[body_start(&text)..].trim()),
            about: vec![],
            after: vec![],
            text: None,
            replaces: None,
            command: vec![],
            local_only: false,
            problem: None,
        };
        // Also when the document behind it is gone, because then nobody knows.
        v.local_only = d.model_policy != ModelPolicy::ApprovedCloud
            || match &plan {
                Some(p) => self.guards(ctx, p)?,
                None => action.is_none(),
            };
        // Whoever asks knows what they asked for, and hears nothing more about it here.
        if let Some(p) = plan.as_ref().filter(|_| full && ctx.kind == PrincipalKind::Human) {
            let into = if let Wish::Accept(a) = &p.wish { a.into.as_ref() } else { None };
            for d in std::iter::once(&p.doc).chain(into) {
                let who = self.readers(ctx, d).map_err(store_error)?;
                let who = d.deleted_at.map_or_else(|| format!("read by {who}"), |t| format!("deleted on {t}, and read by {who} until then"));
                v.about.push(format!("{} ({who})", reveal(&views::full_path(d))));
            }
            problem = self.fill_in(ctx, p, &mut command, &mut v).err().map(|e| *e.error);
        }
        // In a list, one request must not look like two.
        v.command = command.iter().map(|a| reveal(a).replace('\n', "<U+000A>").replace('\t', "<U+0009>")).collect();
        v.problem = problem;
        if full {
            v.version_id = Some(v.seal());
        }
        Ok(v)
    }

    /// Fills in the texts, and what the command leaves open. An error says why the command
    /// would fail.
    fn fill_in(&self, ctx: &CallerContext, plan: &Plan, command: &mut Vec<String>, v: &mut RequestView) -> CpResult<()> {
        let (doc, p) = match &plan.wish {
            Wish::Accept(p) => (&plan.doc, p),
            _ => return self.show_change(ctx, plan, command, v),
        };
        match &p.into {
            // Replaces exactly the text that is shown here.
            Some(d) => command.last_mut().into_iter().for_each(|v| *v = format!("{v}.{}", d.current_version_id)),
            // The default folder can change, and others may follow what is in it.
            None if !command.iter().any(|a| a == "--path") => command.extend(["--path".into(), p.path.clone()]),
            None => {}
        }
        let (new, old) = self.outcome(ctx, doc, p)?;
        (v.text, v.replaces) = (Some(shown(&new)), old.as_deref().map(shown));
        self.rehearse(ctx, doc, p, &new)
    }

    /// Closes a request as approved and returns its command, for the person's program to run.
    /// `version` is what the person read. Only a person can approve, and only once.
    pub fn approve(&self, ctx: &CallerContext, what: &str, version: &str, note: Option<&str>) -> CpResult<RequestView> {
        if ctx.kind != PrincipalKind::Human || !ctx.act_chain.is_empty() {
            return Err(denied(&Denial::HumanRequired));
        }
        let _l = self.lock().map_err(store_error)?;
        let v = self.request_view(ctx, what)?;
        if v.version_id.as_deref() != Some(version) {
            return Err(ControlPlaneError::conflict(ErrorPayload::new(
                "VersionConflict",
                "Nothing was approved, because the request is not what was shown.",
                "It, a document or who can read one has changed since.",
                format!("Read it again: ord approve {}", v.uri),
            )));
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
        self.close(ctx, &d, Decision::Accepted, note)?;
        Ok(v)
    }
}
