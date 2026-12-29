//! The routes. Every request finds its caller first, and then uses the same engine as a
//! synced folder does.

use crate::http::{Body, Handler, Request, Response};
use crate::limits::Rate;
use crate::login::Metadata;
use crate::metrics::Metrics;
use crate::people::{Live, People, Provider};
use crate::token::{Claims, Ring, TokenError};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_engine::{Grantee, ShareReport, TeamEngine, block_on, graph, new_id};
use ordinatio_parser::glob_match;
use ordinatio_policy::{Action, authorize};
use ordinatio_protocol::*;
use ordinatio_store::work::{Binding, Claim, Export, NewRun, RunResult};
use ordinatio_store::*;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Makes a short-lived address for a stored object.
pub type Presign = Box<dyn Fn(&str) -> String + Send + Sync>;

pub struct App {
    pub engine: Arc<TeamEngine>,
    pub people: People,
    pub ring: RwLock<Ring>,
    /// The address that people and programs use, without a slash at the end.
    pub public_url: String,
    /// Folder with one file for each secret of a sign-in service.
    pub secrets: std::path::PathBuf,
    pub metadata: Metadata,
    pub metrics: Metrics,
    /// Per caller, and per network address for requests without one.
    pub rate: Rate,
    pub open_rate: Rate,
    /// Whether `X-Forwarded-For` was written by our own proxy.
    pub behind_proxy: bool,
    pub presign: Option<Presign>,
    pub max_streams: i64,
    /// Newest event number, kept up to date by one thread for all streams.
    pub newest: AtomicI64,
    pub stop: Arc<AtomicBool>,
}

/// Someone who has shown a valid token.
pub struct Caller {
    pub ctx: CallerContext,
    pub claims: Claims,
    pub chain: Vec<Live>,
}

pub fn fail(status: u32, code: &str, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> ControlPlaneError {
    ControlPlaneError { status, error: ErrorPayload::new(code, what, why, fix).boxed() }
}
pub fn unauthorized(code: &str, why: impl Into<String>) -> ControlPlaneError {
    fail(401, code, "You are not signed in.", why, "ord login")
}
const IN_LOG: &str = "The administrator finds the reason in the server's log.";

/// Details of the storage are for the log, not for the network.
fn storage_failed(why: &str) -> ControlPlaneError {
    eprintln!("storage: {why}");
    fail(500, "StorageError", "The storage could not complete the operation.", IN_LOG, "Try again later")
}
pub fn storage(e: StoreError) -> ControlPlaneError {
    match e {
        StoreError::Denied(why) => fail(403, "Forbidden", "This is not allowed.", format!("{why}."), "Ask an administrator"),
        e => storage_failed(&e.to_string()),
    }
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A small page for people: sign-in results and shared documents.
pub fn page(status: u16, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><meta name=robots content=noindex>\
         <title>{0}</title><style>body{{font:16px/1.6 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#1f2328;background:#fff}}\
         pre{{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}}input,button{{font:inherit;padding:.4rem .7rem}}\
         @media(prefers-color-scheme:dark){{body{{color:#e6e6e6;background:#16181c}}a{{color:#8ab4f8}}}}</style><h1>{0}</h1>{body}</html>",
        escape(title)
    );
    Response::new(status, "text/html; charset=utf-8", html)
        .with("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'")
        .with("Referrer-Policy", "no-referrer")
}

fn s(v: &str) -> Json {
    Json::Str(v.to_owned())
}
fn obj(f: Vec<(&str, Json)>) -> Json {
    Json::Obj(f.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn json(r: &Request) -> CpResult<Json> {
    std::str::from_utf8(&r.body)
        .ok()
        .and_then(|t| Json::parse(if t.is_empty() { "{}" } else { t }).ok())
        .filter(|j| matches!(j, Json::Obj(_)))
        .ok_or_else(|| fail(400, "BadRequest", "The request was not understood.", "Its body is not a JSON object.", "Update `ord`"))
}

fn decode<T: JsonCodec>(j: &Json) -> CpResult<T> {
    T::from_json(j).map_err(|e| fail(400, "BadRequest", "The request was not understood.", format!("{e}."), "Update `ord`"))
}

/// Reads fields of requests that have no type of their own.
struct Fields<'a>(&'a Json);
impl Fields<'_> {
    fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).and_then(Json::as_str).filter(|v| !v.is_empty())
    }
    fn need(&self, k: &str) -> CpResult<&str> {
        self.opt(k).ok_or_else(|| fail(400, "BadRequest", "The request was not understood.", format!("`{k}` is missing."), "Update `ord`"))
    }
    fn flag(&self, k: &str) -> bool {
        matches!(self.0.get(k), Some(Json::Bool(true)))
    }
    fn list(&self, k: &str) -> Vec<String> {
        self.0.get(k).and_then(|v| Vec::from_json(v).ok()).unwrap_or_default()
    }
}

impl Claims {
    /// Limits these rights to those of another token.
    pub fn narrow(&mut self, by: &Claims) {
        self.capabilities.retain(|c| by.capabilities.contains(c));
        self.groups.retain(|g| by.groups.contains(g));
        self.domains = self.domains.intersect(&by.domains);
        self.projects = self.projects.intersect(&by.projects);
        self.floor = self.floor.max(by.floor);
        self.dreaming |= by.dreaming;
        self.expires = self.expires.min(by.expires);
        self.slice = self.slice.take().or_else(|| by.slice.clone());
        self.run = self.run.take().or_else(|| by.run.clone());
    }
}

impl App {
    pub fn now(&self) -> Timestamp {
        self.engine.now()
    }

    pub fn providers(&self) -> CpResult<Vec<Provider>> {
        self.people.providers().map_err(storage)
    }

    pub fn issue(&self, c: &Claims) -> CpResult<String> {
        let ring = self.ring.read().unwrap_or_else(PoisonError::into_inner);
        ring.issue(c, &self.public_url, self.now()).map_err(|e| {
            eprintln!("signing: {e}");
            fail(500, "SigningFailed", "The token could not be created.", "The server's key does not work.", "Tell the administrator")
        })
    }

    /// Everything that `chain` may do now, as the content of a token.
    pub fn claims(&self, chain: &[String], ttl_ms: i64, session: Option<String>) -> CpResult<Claims> {
        let now = self.now();
        let live = self.people.chain(chain, now).map_err(storage)?.ok_or_else(|| unauthorized("SignInRefused", "This account is not active."))?;
        let ctx = self
            .people
            .delegate(&live, now)
            .map_err(|e| fail(403, "DelegationRefused", "This delegation is not allowed.", format!("{e:?}."), "Use a shorter chain of different principals"))?;
        Ok(Claims {
            chain: chain.to_vec(),
            epochs: live.iter().map(|l| l.epoch).collect(),
            capabilities: ctx.capabilities.iter().map(ToString::to_string).collect(),
            domains: ctx.domains,
            projects: ctx.projects,
            floor: ctx.model_policy_floor,
            roles: ctx.roles.into_iter().collect(),
            groups: ctx.groups.into_iter().collect(),
            tools: tools_of(&live),
            dreaming: false,
            slice: None,
            session,
            run: None,
            issued: now.0 / 1000,
            expires: (now.0 + ttl_ms) / 1000,
            id: new_id(now).to_string(),
        })
    }

    /// Finds out who is calling. The token limits what the caller may do, and the
    /// database says what is left of that now.
    pub fn caller(&self, r: &Request) -> CpResult<Caller> {
        let token =
            r.header("authorization").and_then(|a| a.strip_prefix("Bearer ")).ok_or_else(|| unauthorized("SignInNeeded", "The request has no token."))?;
        self.caller_of(token)
    }

    pub fn caller_of(&self, token: &str) -> CpResult<Caller> {
        let now = self.now();
        let checked = self.ring.read().unwrap_or_else(PoisonError::into_inner).check(token, &self.public_url, now);
        let claims = checked.map_err(|e| {
            let why = if let TokenError::Invalid(w) = e { w } else { "its key is unknown" };
            unauthorized("TokenRefused", format!("The token was not accepted: {why}."))
        })?;
        let ended = || unauthorized("SessionEnded", "Your rights have changed, or you were signed out.");
        let chain = self.people.chain(&claims.chain, now).map_err(storage)?.ok_or_else(ended)?;
        if chain.iter().map(|l| l.epoch).ne(claims.epochs.iter().copied()) {
            return Err(ended());
        }
        if let Some(sid) = &claims.session
            && !self.people.is_open(sid, now).map_err(storage)?
        {
            return Err(ended());
        }
        let mut ctx = self.people.delegate(&chain, now).map_err(|_| ended())?;
        ctx.capabilities.retain(|c| claims.capabilities.iter().any(|x| x == c.as_str()));
        ctx.groups.retain(|g| claims.groups.contains(g));
        ctx.roles.retain(|g| claims.roles.contains(g));
        ctx.domains = ctx.domains.intersect(&claims.domains);
        ctx.projects = ctx.projects.intersect(&claims.projects);
        ctx.model_policy_floor = ctx.model_policy_floor.max(claims.floor);
        ctx.is_dreaming = claims.dreaming;
        ctx.expires_at = Some(Timestamp(claims.expires * 1000));
        if ctx.expires_at.is_some_and(|e| e <= now) {
            return Err(unauthorized("TokenRefused", "The token has expired."));
        }
        Ok(Caller { ctx, claims, chain })
    }

    fn slice_allowed(&self, c: &Caller, id: &str) -> CpResult<()> {
        match &c.claims.slice {
            Some(own) if own != id => Err(fail(
                403,
                "Forbidden",
                format!("The slice `{id}` is not open to this token."),
                format!("It is limited to `{own}`."),
                "Use a token for this slice",
            )),
            _ => Ok(()),
        }
    }

    fn address(&self, r: &Request) -> String {
        // The last entry was added by our proxy; anything before it can be made up.
        let given = r.header("x-forwarded-for").filter(|_| self.behind_proxy).and_then(|f| f.rsplit(',').next());
        given.map_or_else(|| r.peer.to_string(), |a| a.trim().to_owned())
    }

    fn text_of(&self, c: &Caller, d: &Document, version: Option<&str>) -> CpResult<Vec<u8>> {
        match version {
            Some(v) => self.engine.old_text_for(&c.ctx, d, v),
            None => Ok(self.engine.text_for(&c.ctx, d, &d.blob_sha256)?.0),
        }
    }

    fn shared(&self, c: &Caller, r: &ShareReport, action: &str, what: &str) -> CpResult<()> {
        let details = obj(vec![("documents", r.changed.iter().map(|i| i.uri.to_string()).collect::<Vec<_>>().to_json())]).to_string();
        self.audit(c, action, Some(what), None, &details)
    }

    fn audit(&self, c: &Caller, action: &str, target: Option<&str>, domain: Option<&str>, details: &str) -> CpResult<()> {
        let e = AuditEntry { actor: &c.ctx.principal_id, act_as: c.ctx.act_chain.last().map(String::as_str), action, target, domain, details, at: self.now() };
        self.engine.store.record_audit(&c.ctx, &e).map_err(storage)
    }

    fn need(c: &Caller, cap: Capability) -> CpResult<()> {
        if c.ctx.capabilities.contains(&cap) {
            return Ok(());
        }
        Err(fail(403, "Forbidden", "You cannot do this.", format!("It needs the `{cap}` capability."), "Ask an administrator"))
    }

    fn may_export(c: &Caller, system: &str) -> CpResult<()> {
        Self::need(c, Capability::ConnectorExport)?;
        let barred = c.chain.iter().any(|l| !l.systems.is_empty() && !l.systems.iter().any(|x| x == system));
        if barred {
            return Err(fail(
                403,
                "Forbidden",
                format!("You cannot send documents to `{system}`."),
                "Your right to export covers other systems only.",
                "Ask an administrator",
            ));
        }
        Ok(())
    }

    /// Saves a document, and counts it if it is a proposal of a scheduled run.
    fn commit(&self, c: &Caller, q: CommitRequest) -> CpResult<CommitResponse> {
        let path = nfc::nfc_lower(&q.path);
        if self.engine.cfg.is_proposal_path(&path) {
            self.count_proposal(c, &format!("{}/{path}", q.domain))?;
        }
        block_on(self.engine.commit(&c.ctx, q))
    }

    /// A scheduled run may make only so many proposals.
    fn count_proposal(&self, c: &Caller, what: &str) -> CpResult<()> {
        if let Some(run) = &c.claims.run {
            let gone = || fail(403, "RunEnded", "The run has ended.", "Its lease is over, or its result was reported.", "Claim the next run");
            let (role, _) = self.engine.store.open_run(run).map_err(storage)?.ok_or_else(gone)?;
            let max = self.engine.cfg.roles.get(&role).map_or(0, |r| r.max_proposals);
            if !self.engine.store.count_proposal(run, what, max).map_err(storage)? {
                return Err(fail(
                    422,
                    "ProposalLimit",
                    "The proposal was not saved.",
                    format!("This run may make {max} proposals, and has made them."),
                    "Keep the most important ones",
                ));
            }
        }
        Ok(())
    }

    /// Events for a slice. A token with walls hears that something changed elsewhere,
    /// which keeps its folder up to date, but not what.
    fn events(&self, c: &Caller, walls: &Option<SliceFilter>, slice: &str, since: i64) -> CpResult<Vec<SequencedEvent>> {
        let mut out = block_on(self.engine.events_since(&c.ctx, EventsSinceRequest { slice_id: slice.to_owned(), since_seq: since }))?;
        if let Some(f) = walls {
            for x in out.iter_mut().map(|x| &mut x.event) {
                let outside = match x.uri.as_ref().map(|u| self.engine.find(&c.ctx, &u.to_string())) {
                    Some(Ok(d)) => !f.matches(&d),
                    _ => x.path.as_ref().is_some_and(|p| !f.takes_path(p)),
                };
                if outside {
                    (x.uri, x.version_id, x.path, x.project) = (None, None, None, None);
                    x.owner_id = String::new();
                }
            }
        }
        Ok(out)
    }

    /// The filter of a token that is limited to a slice, unless only the domain decides,
    /// which the token's rights already cover.
    fn walls(&self, c: &Caller) -> CpResult<Option<SliceFilter>> {
        let f = c.claims.slice.as_deref().map(|id| self.engine.slice_filter(id)).transpose()?;
        Ok(f.filter(|f| !f.is_whole()))
    }

    /// Keeps a token inside its slice. What is not listed here is refused, so a new route
    /// is closed until someone has thought about it.
    fn inside(&self, c: &Caller, f: &SliceFilter, method: &str, path: &str, j: &Json) -> CpResult<()> {
        let (e, ctx) = (&self.engine, &c.ctx);
        let given = |k: &str| j.get(k).and_then(Json::as_str);
        let hidden = |x: &str| {
            fail(
                404,
                "NotFound",
                format!("`{x}` was not found."),
                format!("This token is limited to the slice `{}`.", c.claims.slice.as_deref().unwrap_or("")),
                "Use an address from this slice, or a token without --slice",
            )
        };
        let own = |x: &str| -> CpResult<()> { if f.matches(&e.find(ctx, x)?) { Ok(()) } else { Err(hidden(x)) } };
        let place = |domain: &str, path: &str| if e.slice_takes(f, domain, path) { Ok(()) } else { Err(hidden(&format!("{domain}/{path}"))) };
        match (method, path) {
            // These say nothing about documents, or look at the slice themselves.
            ("GET", "/v1/me" | "/v1/events" | "/v1/graph" | "/v1/runs")
            | (
                "POST",
                "/v1/search"
                | "/v1/blobs/batch"
                | "/v1/tokens"
                | "/v1/auth/logout"
                | "/v1/runs/claim"
                | "/v1/runs/finish"
                | "/v1/documents/new"
                | "/v1/documents/check"
                | "/v1/exports/finish",
            ) => Ok(()),
            ("POST", "/v1/documents/commit") => {
                let q: CommitRequest = decode(j)?;
                let key = nfc::nfc_lower(&q.path);
                // The document being changed can have another path, or have been moved.
                let named = ordinatio_parser::peek_uri(&q.content_base64.0).map(|u| u.to_string());
                for x in named.into_iter().chain([format!("{}/{key}", q.domain)]) {
                    if let Ok(d) = e.find(ctx, &x)
                        && !f.matches(&d)
                        && !e.cfg.is_proposal_path(&d.path)
                    {
                        return Err(hidden(&x));
                    }
                }
                place(&q.domain, &key)
            }
            // The person who decides sees all of it. Here, only what it is about matters.
            ("POST", "/v1/requests") => match Fields(j).list("command").as_slice() {
                command if command.len() < 2 => Err(hidden("The document")),
                // It can be about a document that was deleted.
                command => {
                    ordinatio_engine::documents_of(command).into_iter().try_for_each(|x| if f.matches(&e.sought(ctx, x)?) { Ok(()) } else { Err(hidden(x)) })
                }
            },
            ("POST", "/v1/documents/promote") => {
                let q: PromoteRequest = decode(j)?;
                let u = q.uri.to_string();
                own(&u)?;
                match &q.to_path {
                    Some(p) => place(q.to_domain.as_deref().unwrap_or(q.uri.domain()), p),
                    None if q.to_domain.as_ref().is_some_and(|d| !f.domains.contains(d)) => Err(hidden(&u)),
                    None => Ok(()),
                }
            }
            ("GET" | "POST", _) if path.starts_with("/v1/documents") || path == "/v1/bindings" || path == "/v1/exports/begin" => {
                let all: Vec<&str> = ["what", "uri", "into"].into_iter().filter_map(given).collect();
                if all.is_empty() {
                    return Err(hidden("The document"));
                }
                all.into_iter().try_for_each(own)
            }
            _ => Err(fail(
                403,
                "Forbidden",
                "This token cannot do that.",
                format!("It is limited to the slice `{}`, and this looks at more.", c.claims.slice.as_deref().unwrap_or("")),
                "Use a token without --slice",
            )),
        }
    }

    /// Routes that need a caller. `None` means that there is no such route.
    fn call(&self, c: &Caller, method: &str, path: &str, r: &Request) -> CpResult<Option<Json>> {
        let e = &self.engine;
        let ctx = &c.ctx;
        let parts: Vec<&str> = path.split('/').collect();
        if let ("POST", ["", "v1", "slices", id, "manifest"]) = (method, &parts[..]) {
            self.slice_allowed(c, id)?;
            let mut q: SliceManifestRequest = decode(&json(r)?)?;
            q.slice_id = (*id).to_owned();
            return Ok(Some(block_on(e.get_slice_manifest(ctx, q))?.to_json()));
        }
        let j = if method == "POST" { json(r)? } else { Json::Obj(r.query.iter().map(|(k, v)| (k.clone(), s(v))).collect()) };
        let walls = self.walls(c)?;
        if let Some(w) = &walls {
            self.inside(c, w, method, path, &j)?;
        }
        let f = Fields(&j);
        let what = || f.need("what");
        Ok(Some(match (method, path) {
            // The seven operations of section 6.2; events have a stream of their own.
            ("POST", "/v1/blobs/batch") => {
                let mut q: GetBlobsRequest = decode(&j)?;
                if walls.is_some() {
                    e.keep_slice_blobs(ctx, c.claims.slice.as_deref().unwrap_or(""), &mut q.sha256s)?;
                }
                let mut b = block_on(e.get_blobs(ctx, q))?;
                if let Some(sign) = &self.presign {
                    for x in &mut b.blobs {
                        // Rendered texts exist only here, so they always travel in the answer.
                        let large = x.content_base64.as_ref().is_some_and(|c| c.0.len() > 4 << 20);
                        if large && e.blobs.has(&x.sha256).map_err(storage)? {
                            x.content_base64 = None;
                            x.url = Some(sign(&x.sha256));
                        }
                    }
                }
                b.to_json()
            }
            ("POST", "/v1/documents/commit") => self.commit(c, decode(&j)?)?.to_json(),
            ("POST", "/v1/documents/delete") => block_on(e.delete(ctx, decode(&j)?))?.to_json(),
            ("POST", "/v1/documents/promote") => block_on(e.promote(ctx, decode(&j)?))?.to_json(),
            ("POST", "/v1/search") => {
                let q: SearchRequest = decode(&j)?;
                if let Some(x) = &q.active_slice {
                    self.slice_allowed(c, x)?;
                }
                e.search_documents(ctx, &q, walls.as_ref())?.to_json()
            }
            ("GET", "/v1/events") => {
                let since = f.opt("since").and_then(|x| x.parse().ok()).unwrap_or(0);
                let slice = f.need("slice")?.to_owned();
                self.slice_allowed(c, &slice)?;
                self.events(c, &walls, &slice, since)?.to_json()
            }

            ("GET", "/v1/me") => obj(vec![
                ("principal", s(&ctx.principal_id)),
                ("act_chain", ctx.act_chain.to_json()),
                ("capabilities", c.claims.capabilities.to_json()),
                ("instance", s(&e.cfg.instance_id)),
                ("domains", e.cfg.domains.keys().filter(|d| ctx.domains.contains(d)).cloned().collect::<Vec<_>>().to_json()),
                ("slices", e.cfg.slices.keys().filter(|x| c.claims.slice.as_ref().is_none_or(|y| y == *x)).cloned().collect::<Vec<_>>().to_json()),
                ("expires", Json::Int(c.claims.expires)),
            ]),
            ("POST", "/v1/tokens") => self.mint(&c.claims, &j)?,
            ("POST", "/v1/auth/logout") => {
                if let Some(x) = &c.claims.session {
                    self.people.end(x, self.now()).map_err(storage)?;
                }
                obj(vec![("signed_out", Json::Bool(true))])
            }

            // One document
            ("GET", "/v1/documents") => {
                let version = f.opt("version");
                // A version of a deleted document can be read before it is brought back.
                let d = if version.is_some() { e.find_any(ctx, what()?)? } else { e.find(ctx, what()?)? };
                let t = self.text_of(c, &d, version)?;
                obj(vec![("document", d.to_json()), ("content_base64", base64::Bytes(t).to_json())])
            }
            ("GET", "/v1/documents/versions") => {
                let d = e.find(ctx, what()?)?;
                e.store.versions(ctx, &d.uri).map_err(storage)?.to_json()
            }
            ("GET", "/v1/documents/history") => e.history(ctx, what()?)?.to_json(),
            ("POST", "/v1/documents/restore") => e.restore(ctx, what()?, f.opt("version"))?.to_json(),
            ("POST", "/v1/documents/pin") => e.pin(ctx, what()?, !f.flag("off"))?.to_json(),
            ("POST", "/v1/documents/hold") => obj(vec![("uri", e.hold(ctx, what()?, !f.flag("off"))?.to_json())]),
            ("POST", "/v1/documents/reject") => {
                e.reject(ctx, what()?, f.need("reason")?)?;
                obj(vec![("rejected", s(what()?))])
            }
            ("POST", "/v1/documents/accept") => e.accept_into(ctx, what()?, f.need("into")?, f.opt("version"), f.flag("attest_trust"))?.to_json(),
            ("GET", "/v1/requests") => match f.opt("what") {
                Some(x) => e.request_view(ctx, x)?.to_json(),
                None => e.requests(ctx)?.to_json(),
            },
            ("POST", "/v1/requests") => {
                let command = f.list("command");
                let (path, r) = e.request(ctx, &command, f.need("why")?, f.opt("domain"), |path| self.count_proposal(c, path))?;
                obj(vec![("path", s(&path)), ("request", e.request_view(ctx, &r.uri.to_string())?.to_json())])
            }
            ("POST", "/v1/requests/approve") => e.approve(ctx, what()?, f.need("version")?, f.opt("note"))?.to_json(),
            ("POST", "/v1/documents/new") => {
                let n = e.from_template(f.need("type")?, f.need("title")?, f.need("domain")?, f.opt("project"))?;
                obj(vec![("path", s(&n.path)), ("text", s(&n.text))])
            }
            ("POST", "/v1/documents/check") => {
                let b: base64::Bytes = decode(j.get("content_base64").unwrap_or(&Json::Null))?;
                let r = e.check(ctx, f.need("domain")?, f.need("path")?, &b.0, f.opt("tier").and_then(Tier::parse));
                obj(vec![("errors", r.errors.to_json()), ("warnings", r.warnings.to_json())])
            }
            ("POST", "/v1/documents/purge") => obj(vec![("purged", e.purge(ctx, what()?, f.opt("version"))?.to_json())]),
            ("POST", "/v1/documents/export-seed") => {
                let (p, t) = e.export_seed(ctx, what()?)?;
                obj(vec![("path", s(&p)), ("text", s(&t))])
            }
            ("POST", "/v1/documents/upstream") => {
                // Only the document's own people may say who can see its original.
                let d = e.find(ctx, what()?)?;
                Self::need(c, Capability::ConnectorRead)?;
                ordinatio_policy::may_share(ctx, &d.owner_id).map_err(|x| ControlPlaneError::forbidden(x.payload()))?;
                let acl = j.get("acl").filter(|a| matches!(a, Json::Obj(_)));
                e.store.set_upstream_acl(&d.uri, acl).map_err(storage)?;
                obj(vec![("uri", d.uri.to_json())])
            }
            ("POST", "/v1/links/normalize") => {
                let (t, left) = e.normalize_links(ctx, f.need("text")?)?;
                obj(vec![("text", s(&t)), ("left", left.to_json())])
            }

            ("POST", "/v1/share") => {
                let mut with: Vec<Grantee> = f.list("with").iter().map(|w| e.grantee(w)).collect::<CpResult<_>>()?;
                let mut link = None;
                if let Some(g) = with.iter_mut().find(|g| g.with == ShareWith::Link) {
                    let t = crate::login::secret()?;
                    g.id = sha256_hex(t.as_bytes());
                    link = Some(t);
                }
                let apply = f.flag("apply");
                let r = e.share_version(ctx, what()?, &with, f.flag("write"), f.flag("recursive"), apply, f.opt("version"))?;
                if apply && !r.changed.is_empty() {
                    self.shared(c, &r, "share", what()?)?;
                }
                let url = link.filter(|_| apply && !r.changed.is_empty()).map(|t| format!("{}/s/{t}", self.public_url));
                obj(vec![("report", r.to_json()), ("link", url.to_json())])
            }
            ("POST", "/v1/unshare") => {
                let with: Vec<Grantee> = f.list("with").iter().map(|w| e.grantee(w)).collect::<CpResult<_>>()?;
                let apply = f.flag("apply");
                let r = e.unshare_version(ctx, what()?, &with, f.flag("recursive"), apply, f.opt("version"))?;
                if apply && !r.changed.is_empty() {
                    self.shared(c, &r, "unshare", what()?)?;
                }
                obj(vec![("report", r.to_json())])
            }
            ("GET", "/v1/shares") => e.shared_documents(ctx)?.to_json(),

            ("GET", "/v1/digest") => e.digest(ctx, f.opt("all") == Some("true"))?.to_json(),
            ("GET", "/v1/graph") => {
                Self::need(c, Capability::GraphRead)?;
                let form = f.opt("format").unwrap_or("jsonl");
                let form = graph::GraphFormat::parse(form).ok_or_else(|| {
                    fail(400, "BadRequest", format!("`{form}` is not a graph format."), "The request was not understood.", "ord graph export --format jsonl")
                })?;
                let slice = f.opt("slice").or(c.claims.slice.as_deref());
                let sources = match slice {
                    Some(x) => {
                        self.slice_allowed(c, x)?;
                        Some(e.slice_documents(ctx, x, None)?.0.iter().map(|d| d.uri.to_string()).collect())
                    }
                    None => None,
                };
                let q = e.store.query_quads(ctx, &QuadFilter { sources, ..Default::default() }, self.now()).map_err(storage)?;
                obj(vec![("count", Json::Int(q.len() as i64)), ("content", s(&graph::export(&q, form, &e.cfg.prefix_map.prefixes)))])
            }
            ("POST", "/v1/packs/apply") => {
                Self::need(c, Capability::AdminSlices)?;
                e.apply_packs(ctx, f.flag("dry_run"))?.to_json()
            }

            // Other instances (T3-08). The caller packs and signs the file.
            ("POST", "/v1/transfer/export") => {
                let docs = f.list("documents");
                let sel = match f.opt("project") {
                    Some(name) => ordinatio_engine::Selection::Project { name, domain: f.opt("domain") },
                    None => ordinatio_engine::Selection::Documents(&docs),
                };
                e.export_bundle(ctx, &sel, f.flag("strip_private"))?.to_json()
            }
            ("POST", "/v1/transfer/import") => {
                let b: ordinatio_engine::Bundle = decode(j.get("bundle").unwrap_or(&Json::Null))?;
                e.import_bundle(ctx, &b, f.need("domain")?)?.to_json()
            }

            // Scheduled agents (T3-05)
            ("POST", "/v1/runs/claim") => self.claim(c, &f)?,
            ("POST", "/v1/runs/finish") => {
                let run = c.claims.run.as_deref().ok_or_else(|| {
                    fail(403, "NotARun", "Nothing was recorded.", "Only the token of a run can report its result.", "ord run finish, with the run's token")
                })?;
                let q: RunResult = decode(&j)?;
                obj(vec![("recorded", Json::Bool(e.store.finish_run(run, &q, self.now()).map_err(storage)?))])
            }
            ("GET", "/v1/runs") => {
                Self::need(c, Capability::AdminAudit)?;
                Json::Arr(e.store.runs(f.opt("limit").and_then(|x| x.parse().ok()).unwrap_or(50).min(1000)).map_err(storage)?)
            }

            // Exports to other systems (T3-04)
            ("POST", "/v1/exports/begin") => {
                let system = f.need("system")?;
                Self::may_export(c, system)?;
                let d = e.find(ctx, what()?)?;
                let g = e.store.grants(ctx, &d.uri).map_err(storage)?;
                authorize(ctx, &d, &g, Action::Export, self.now()).map_err(|x| ControlPlaneError::forbidden(x.payload()))?;
                let (key, x) = e.store.begin_export(&d.uri, &d.current_version_id, system, f.need("target_action")?, self.now()).map_err(storage)?;
                let (state, answer) = match x {
                    Export::New => ("new", Json::Null),
                    Export::Done(a) => ("done", Json::parse(&a).unwrap_or(Json::Null)),
                    Export::Running => ("running", Json::Null),
                };
                if state == "new" {
                    let details = obj(vec![("system", s(system)), ("version", s(&d.current_version_id))]).to_string();
                    self.audit(c, "connector_export", Some(&d.uri.to_string()), Some(&d.domain), &details)?;
                }
                let text = if state == "new" { base64::Bytes(self.text_of(c, &d, None)?).to_json() } else { Json::Null };
                let known = e.store.bindings(&d.uri).map_err(storage)?.into_iter().find(|b| b.system == system).map(|b| b.external_id);
                obj(vec![
                    ("idempotency_key", s(&key)),
                    ("state", s(state)),
                    ("response", answer),
                    ("version_id", s(&d.current_version_id)),
                    ("external_id", known.to_json()),
                    ("content_base64", text),
                ])
            }
            ("POST", "/v1/exports/finish") => {
                Self::may_export(c, f.need("system")?)?;
                let answer = j.get("response").cloned().unwrap_or(Json::Obj(vec![]));
                let ok = e.store.finish_export(f.need("idempotency_key")?, f.need("version_id")?, f.need("external_id")?, f.opt("etag"), &answer, self.now());
                obj(vec![("recorded", Json::Bool(ok.map_err(storage)?))])
            }
            ("GET", "/v1/bindings") => {
                Self::need(c, Capability::ConnectorRead)?;
                e.store.bindings(&e.find(ctx, what()?)?.uri).map_err(storage)?.to_json()
            }
            ("POST", "/v1/bindings") => {
                let b: Binding = decode(&j)?;
                Self::may_export(c, &b.system)?;
                let d = e.find(ctx, &b.uri.to_string())?;
                if !["pull", "push", "bidirectional"].contains(&b.direction.as_str())
                    || !["active", "stale", "deleted_upstream", "conflict"].contains(&b.upstream_state.as_str())
                {
                    return Err(fail(
                        400,
                        "BadRequest",
                        "The request was not understood.",
                        "`direction` or `upstream_state` has an unknown value.",
                        "Check both values",
                    ));
                }
                e.store.put_binding(&Binding { uri: d.uri, ..b }, self.now()).map_err(storage)?;
                obj(vec![("recorded", Json::Bool(true))])
            }
            _ => return Ok(None),
        }))
    }

    /// Hands a scheduled run to whoever asks first, with a token for its agent.
    fn claim(&self, c: &Caller, f: &Fields<'_>) -> CpResult<Json> {
        let now = self.now();
        let name = f.need("role")?;
        let role = self.engine.cfg.roles.get(name).ok_or_else(|| {
            fail(404, "UnknownRole", format!("There is no role called `{name}`."), "Roles are defined in the `roles/` folder.", "Check the name")
        })?;
        if c.claims.slice.as_ref().is_some_and(|x| *x != role.slice) {
            return Err(fail(
                403,
                "Forbidden",
                format!("`{name}` was not started."),
                format!("It works in the slice `{}`, and your token is limited to another one.", role.slice),
                "Use a token without --slice",
            ));
        }
        // Each window brings a new allowance of proposals, so an agent may not invent one.
        if f.opt("window").is_some() && c.ctx.kind != PrincipalKind::Human {
            return Err(fail(
                403,
                "PersonNeeded",
                format!("`{name}` was not started."),
                "Only a person can start a run outside its schedule.",
                format!("Leave out --window, or ask a person to run: ord run claim {name} --window <name>"),
            ));
        }
        let window = match (&role.schedule, f.opt("window")) {
            (_, Some(w)) => format!("by-hand:{w}"),
            (Some(s), None) => s
                .latest(now)
                .ok_or_else(|| fail(422, "NeverScheduled", format!("`{name}` has no time to run."), "Its schedule matches no day.", "Correct `schedule`"))?
                .to_string(),
            (None, None) => {
                return Err(fail(422, "NoSchedule", format!("`{name}` has no schedule."), "It runs only when someone asks for it.", "Add --window <name>"));
            }
        };
        // The agent works for whoever starts it, unless it signed in itself.
        let chain: Vec<String> = if c.ctx.principal_id == role.principal {
            c.claims.chain.clone()
        } else {
            [role.principal.clone()].into_iter().chain(c.claims.chain.iter().cloned()).collect()
        };
        let mut cl = self.claims(&chain, 60 * 60_000, c.claims.session.clone())?;
        cl.narrow(&c.claims);
        let has = |x: Capability| cl.capabilities.iter().any(|y| y == x.as_str());
        let dreams = has(Capability::DreamReadCoextent) && !has(Capability::DocRead);
        cl.dreaming |= dreams;
        cl.slice = Some(role.slice.clone());
        cl.domains = cl.domains.intersect(&Scope::only(self.engine.slice_filter(&role.slice)?.domains));
        let id = new_id(now).to_string();
        cl.run = Some(id.clone());
        let until = Timestamp(cl.expires * 1000);
        let new = NewRun {
            id: &id,
            role: name,
            window: &window,
            agent: &role.principal,
            act_as: chain[1..].last().map(String::as_str),
            until,
            max_failures: role.max_failures,
            now,
        };
        match self.engine.store.claim_run(&new).map_err(storage)? {
            Claim::Yours => {}
            Claim::Taken => return Ok(obj(vec![("claimed", Json::Bool(false)), ("window", s(&window)), ("reason", s("taken"))])),
            Claim::Stopped => {
                return Err(fail(
                    422,
                    "RoleStopped",
                    format!("`{name}` was not started."),
                    format!("Its last {} runs failed. It is stopped for a day after the last one.", role.max_failures),
                    "ord run list",
                ));
            }
        }
        Ok(obj(vec![
            ("claimed", Json::Bool(true)),
            ("run_id", s(&id)),
            ("window", s(&window)),
            ("slice", s(&role.slice)),
            ("agent", s(&role.principal)),
            ("dreaming", Json::Bool(cl.dreaming)),
            ("max_proposals", Json::Int(role.max_proposals as i64)),
            ("max_tokens", role.max_tokens.map(|n| n as i64).to_json()),
            ("access_token", s(&self.issue(&cl)?)),
            ("expires_in", Json::Int(cl.expires - cl.issued)),
        ]))
    }

    /// `POST /v1/authz/tool`: a gateway asks whether a call is allowed right now.
    fn tool(&self, r: &Request) -> CpResult<Json> {
        let j = json(r)?;
        let f = Fields(&j);
        let tool = f.need("tool")?;
        let token = f.opt("token").or_else(|| r.header("authorization").and_then(|a| a.strip_prefix("Bearer "))).unwrap_or("");
        let no = |why: &str| Ok(obj(vec![("allowed", Json::Bool(false)), ("reason", s(why))]));
        match self.caller_of(token) {
            Err(e) if e.status == 401 => no(&e.error.why),
            Err(e) => Err(e),
            // Both the token and the present configuration must allow it.
            Ok(c) if ![&c.claims.tools, &tools_of(&c.chain)].iter().all(|l| l.iter().any(|p| glob_match(p, tool))) => {
                no("The tool is not on this principal's list.")
            }
            Ok(c) => Ok(obj(vec![("allowed", Json::Bool(true)), ("principal", s(&c.ctx.principal_id)), ("act_chain", c.ctx.act_chain.to_json())])),
        }
    }

    /// `/s/<secret>[/<document>]`: opens a shared document without signing in.
    fn open_link(&self, path: &str, r: &Request) -> CpResult<Response> {
        let none = || fail(404, "LinkClosed", "This link does not work.", "It was revoked, or never existed.", "Ask the person who sent it");
        let (secret, which) = path.split_once('/').map_or((path, None), |(a, b)| (a, Some(b)));
        if !self.engine.cfg.public_links {
            return Err(none());
        }
        let docs = self.engine.store.linked(&sha256_hex(secret.as_bytes())).map_err(storage)?;
        let id = |d: &Document| d.uri.ulid().to_string();
        let d = match which {
            Some(x) => docs.iter().find(|d| id(d) == x),
            None => docs.first(),
        };
        let d = d.ok_or_else(none)?;
        // A stranger without roles or groups: conditional sections stay hidden.
        let nobody = CallerContext {
            principal_id: "link".into(),
            kind: PrincipalKind::Human,
            act_chain: vec![],
            roles: Default::default(),
            groups: Default::default(),
            capabilities: Default::default(),
            domains: Scope::only([d.domain.clone()]),
            projects: Scope::All,
            model_policy_floor: ModelPolicy::None,
            is_dreaming: false,
            expires_at: None,
        };
        let entry = AuditEntry {
            actor: "link",
            act_as: None,
            action: "link_opened",
            target: Some(&d.uri.to_string()),
            domain: Some(&d.domain),
            details: "{}",
            at: self.now(),
        };
        self.engine.store.audit_link(&entry).map_err(storage)?;
        let (bytes, _) = self.engine.text_for(&nobody, d, &d.blob_sha256)?;
        let name = d.display_path.as_deref().unwrap_or(&d.path);
        let file = name.rsplit('/').next().unwrap_or(name);
        let quiet = |r: Response| r.with("Referrer-Policy", "no-referrer").with("X-Robots-Tag", "noindex");
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            let plain: String = file.chars().map(|c| if c.is_ascii_alphanumeric() || ".-_ ".contains(c) { c } else { '_' }).collect();
            return Ok(quiet(Response::new(200, "application/octet-stream", bytes).with("Content-Disposition", format!("attachment; filename=\"{plain}\""))));
        };
        // The frontmatter names people, so it stays here.
        let body = &text[ordinatio_engine::body_start(&text)..];
        if r.param("raw").is_some() {
            return Ok(quiet(Response::new(200, "text/plain; charset=utf-8", body)));
        }
        let mut html = escape(body);
        for x in &docs {
            // Links to documents that are shared as well can be followed.
            html =
                html.replace(&x.uri.to_string(), &format!("<a href=\"/s/{secret}/{0}\">{1}</a>", id(x), escape(x.display_path.as_deref().unwrap_or(&x.path))));
        }
        let mut more = String::new();
        if docs.len() > 1 {
            more.push_str("<hr><p>Shared together:</p><ul>");
            for x in &docs {
                more.push_str(&format!("<li><a href=\"/s/{secret}/{}\">{}</a></li>", id(x), escape(x.display_path.as_deref().unwrap_or(&x.path))));
            }
            more.push_str("</ul>");
        }
        Ok(page(200, file, &format!("<pre>{html}</pre>{more}")).with("X-Robots-Tag", "noindex"))
    }

    /// `GET /v1/slices/<id>/events`: a stream that ends when the caller loses its rights.
    fn stream(self: &Arc<Self>, r: &Request, id: &str) -> CpResult<Response> {
        let c = self.caller(r)?;
        self.slice_allowed(&c, id)?;
        // A client that reconnects says what it saw last.
        let since = r.header("last-event-id").or_else(|| r.param("since")).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
        let walls = self.walls(&c)?;
        self.events(&c, &walls, id, since)?;
        if self.metrics.streams.fetch_add(1, Ordering::Relaxed) >= self.max_streams {
            self.metrics.streams.fetch_sub(1, Ordering::Relaxed);
            return Err(fail(503, "TooManyStreams", "The server is busy.", "Too many clients are listening.", "Try again in a moment"));
        }
        struct Open(Arc<App>);
        impl Drop for Open {
            fn drop(&mut self) {
                self.0.metrics.streams.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let open = Open(self.clone());
        let slice = id.to_owned();
        let run = move |w: &mut dyn Write| -> std::io::Result<()> {
            let a = &open.0;
            let mut since = since;
            let mut looked = -1;
            let mut said = Instant::now();
            let mut checked = Instant::now();
            w.write_all(b": connected\n\n")?;
            while !a.stop.load(Ordering::Relaxed) {
                if checked.elapsed() >= Duration::from_secs(1) {
                    checked = Instant::now();
                    let same = a.people.epochs(&c.claims.chain).is_ok_and(|e| e == c.claims.epochs);
                    let open = c.claims.session.as_ref().is_none_or(|x| a.people.is_open(x, a.now()).unwrap_or(false));
                    if !same || !open || a.now().0 >= c.claims.expires * 1000 {
                        return w.write_all(b"event: session_ended\ndata: {}\n\n");
                    }
                }
                let newest = a.newest.load(Ordering::Relaxed);
                if newest != looked {
                    looked = newest;
                    let Ok(events) = a.events(&c, &walls, &slice, since) else {
                        return w.write_all(b"event: session_ended\ndata: {}\n\n");
                    };
                    for x in events {
                        since = x.seq;
                        write!(w, "id: {}\nevent: {}\ndata: {}\n\n", x.seq, x.event.event_type, x.to_json())?;
                        said = Instant::now();
                    }
                }
                if said.elapsed() > Duration::from_secs(15) {
                    w.write_all(b": still here\n\n")?;
                    said = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(())
        };
        Ok(Response {
            status: 200,
            headers: vec![("Content-Type".into(), "text/event-stream".into()), ("X-Accel-Buffering".into(), "no".into())],
            body: Body::Stream(Box::new(run)),
        })
    }

    fn route(self: &Arc<Self>, r: &Request) -> CpResult<Response> {
        let ok = |j: Json| Response::new(200, "application/json", j.to_string());
        let path = r.path.as_str();
        let method = if r.method == "HEAD" { "GET" } else { r.method.as_str() };
        if let Some(rest) = path.strip_prefix("/s/")
            && method == "GET"
        {
            return self.open_link(rest, r);
        }
        if let Some(p) = path.strip_prefix("/v1/auth/backchannel/")
            && method == "POST"
        {
            return self.backchannel(p, r);
        }
        match (method, path) {
            ("GET", "/healthz") => return Ok(Response::new(200, "text/plain", "ok\n")),
            ("GET", "/readyz") => {
                let ready = self.engine.store.latest_seq().is_ok();
                return Ok(Response::new(if ready { 200 } else { 503 }, "text/plain", if ready { "ready\n" } else { "the database is away\n" }));
            }
            ("GET", "/.well-known/jwks.json") => {
                let j = self.ring.read().unwrap_or_else(PoisonError::into_inner).jwks();
                return Ok(ok(j).with("Cache-Control", "public, max-age=300"));
            }
            ("GET", "/v1/auth/providers") => {
                let one = |p: Provider| obj(vec![("id", s(&p.id)), ("kind", s(&p.kind))]);
                return Ok(ok(Json::Arr(self.providers()?.into_iter().map(one).collect())));
            }
            ("GET", "/v1/auth/login") => return self.login(r),
            ("GET", "/v1/auth/callback") => return self.callback(r),
            ("GET" | "POST", "/device") => return self.device_page(r),
            ("POST", "/v1/auth/confirm") => return self.confirm(r),
            ("POST", "/v1/auth/token") => return Ok(ok(self.token(&json(r)?)?)),
            ("POST", "/v1/auth/device") => return Ok(ok(self.device_start(&json(r)?)?)),
            ("POST", "/v1/authz/tool") => return Ok(ok(self.tool(r)?)),
            _ => {}
        }
        if let ("GET", ["", "v1", "slices", id, "events"]) = (method, &path.split('/').collect::<Vec<_>>()[..]) {
            return self.stream(r, id);
        }
        let c = self.caller(r)?;
        self.rate.take(&c.ctx.principal_id).map_err(busy)?;
        match self.call(&c, method, path, r)? {
            Some(j) => Ok(ok(j)),
            None => Err(fail(404, "NotFound", format!("There is no `{method} {path}`."), "This server does not offer it.", "Update `ord`, or the server")),
        }
    }
}

/// The agent's tools, less what a delegating principal with a list of its own lacks.
fn tools_of(chain: &[Live]) -> Vec<String> {
    let Some((first, rest)) = chain.split_first() else { return vec![] };
    let covered = |t: &String| rest.iter().all(|l| l.tools.is_empty() || l.tools.iter().any(|p| p == t || glob_match(p, t)));
    first.tools.iter().filter(|t| covered(t)).cloned().collect()
}

fn busy(wait: u64) -> ControlPlaneError {
    let mut e = fail(429, "TooManyRequests", "Too many requests.", format!("Try again in {wait} seconds."), "Wait a moment");
    e.error.details = Some(obj(vec![("retry_after", Json::Int(wait as i64))]));
    e
}

/// A fixed name for the counters, so that they do not grow with every address.
fn label(method: &str, path: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "/v1/blobs/batch",
        "/v1/documents/commit",
        "/v1/documents/delete",
        "/v1/documents/promote",
        "/v1/search",
        "/v1/authz/tool",
        "/v1/share",
        "/v1/unshare",
        "/v1/tokens",
        "/healthz",
        "/readyz",
    ];
    match path {
        _ if path.starts_with("/v1/slices/") => {
            if method == "GET" {
                "slice_events"
            } else {
                "slice_manifest"
            }
        }
        _ if path.starts_with("/s/") => "shared_link",
        _ if path.starts_with("/v1/auth/") || path == "/device" => "sign_in",
        _ => KNOWN.iter().find(|k| **k == path).copied().unwrap_or("other"),
    }
}

/// The server as a request handler.
pub struct Front(pub Arc<App>);

impl Handler for Front {
    fn handle(&self, r: Request) -> Response {
        let a = &self.0;
        let start = Instant::now();
        let name = label(&r.method, &r.path);
        let open = name == "sign_in" || name == "shared_link" || r.header("authorization").is_none();
        let wants_page = r.header("accept").is_some_and(|x| x.contains("text/html"));
        let limited = if open && !name.ends_with('z') { a.open_rate.take(&a.address(&r)).map_err(busy) } else { Ok(()) };
        // One broken request must not take the server down.
        let done = limited.and_then(|()| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.route(&r))).unwrap_or_else(|_| {
                Err(fail(500, "InternalError", "The request could not be completed.", "The server made a mistake.", "Tell the administrator"))
            })
        });
        let resp = done.unwrap_or_else(|mut e| {
            // The engine also works on people's own computers, where the reason is useful.
            if e.error.code == "StorageError" && e.error.why != IN_LOG {
                e = storage_failed(&e.error.why);
            }
            let status = e.status as u16;
            let mut x = if wants_page && open {
                page(status, &e.error.what, &format!("<p>{}</p><p>{}</p>", escape(&e.error.why), escape(&e.error.fix_command)))
            } else {
                Response::new(status, "application/json", obj(vec![("error", e.error.to_json())]).to_string())
            };
            if status == 401 {
                x = x.with("WWW-Authenticate", "Bearer");
            }
            if let Some(Json::Int(n)) = e.error.details.as_ref().and_then(|d| d.get("retry_after")).filter(|_| status == 429) {
                x = x.with("Retry-After", n.to_string());
            }
            x
        });
        a.metrics.request(name, resp.status, start.elapsed());
        resp
    }
}
