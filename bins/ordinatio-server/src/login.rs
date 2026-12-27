//! Signing in (section 7.1): the browser flow with PKCE, the device flow for computers
//! without a browser, workload tokens, refreshing and signing out.
//!
//! This server is a client of the sign-in service, and `ord` is a client of this server.
//! `ord` never sees what the service issued.

use crate::api::{App, fail, page, unauthorized};
use crate::http::{Request, Response};
use crate::people::{NewSession, Provider, Refreshed};
use crate::token::{Claims, KeySet, TokenError, is_for, parse_jwks, verify};
use ordinatio_core::base64::{decode_url, encode_url};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_crypto::{random, same};
use ordinatio_net::{Request as Call, encode, is_safe_url};
use ordinatio_protocol::{ControlPlaneError, CpResult};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const MINUTE: i64 = 60_000;
/// A sign-in at the service must be finished within this time.
const LOGIN_MS: i64 = 10 * MINUTE;
const CODE_MS: i64 = 2 * MINUTE;
const SESSION_DAYS: u32 = 30;
pub const ACCESS_MS: i64 = 60 * MINUTE;
/// How long the lists of a sign-in service are kept.
const METADATA_MS: i64 = 60 * MINUTE;

pub fn secret() -> CpResult<String> {
    random::<32>().map(|b| encode_url(&b)).map_err(|e| {
        ControlPlaneError::internal(ErrorPayload::new("NoRandomness", "The server cannot create secrets.", e.to_string(), "Tell the administrator"))
    })
}

fn obj(f: Vec<(&str, Json)>) -> Json {
    Json::Obj(f.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}
fn s(v: &str) -> Json {
    Json::Str(v.to_owned())
}
fn text<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

/// `S256` of RFC 7636.
fn challenge(verifier: &str) -> String {
    let h = sha256_hex(verifier.as_bytes());
    let bytes: Vec<u8> = (0..32).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
    encode_url(&bytes)
}

#[derive(Default)]
pub struct Metadata {
    /// Discovery documents and key lists by address, with the time they were read.
    seen: Mutex<HashMap<String, (i64, Arc<Json>)>>,
}

impl Metadata {
    fn read(&self, url: &str, now: Timestamp, fresh: bool) -> Result<Arc<Json>, String> {
        let lock = || self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, j)) = lock().get(url)
            // Unknown keys must not let anyone make this server hammer the service.
            && now.0 - at < if fresh { MINUTE } else { METADATA_MS }
        {
            return Ok(j.clone());
        }
        let r = Call::new("GET", url)
            .header("Accept", "application/json")
            .timeout(Some(Duration::from_secs(10)))
            .limit(1 << 20)
            .send()
            .map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("{url} answered with status {}", r.status));
        }
        let j = Arc::new(Json::parse(&String::from_utf8_lossy(&r.body)).map_err(|_| format!("{url} did not answer with JSON"))?);
        lock().insert(url.to_owned(), (now.0, j.clone()));
        Ok(j)
    }
}

fn trouble(p: &Provider, why: impl std::fmt::Display) -> ControlPlaneError {
    ControlPlaneError {
        status: 502,
        error: ErrorPayload::new(
            "SignInServiceFailed",
            format!("The sign-in service `{}` could not be used.", p.id),
            format!("{why}."),
            "Try again later, or tell the administrator",
        )
        .boxed(),
    }
}

fn refuse(why: impl Into<String>) -> ControlPlaneError {
    unauthorized("SignInRefused", why)
}

/// Who signed in, as the service sees it.
struct Known {
    sub: String,
    idp_session: Option<String>,
}

/// Refuses a form that another site sent. Browsers say where a request comes from; a
/// program that does not say so has no one's sign-in to misuse.
fn own_page(r: &Request) -> CpResult<()> {
    match r.header("sec-fetch-site") {
        None | Some("same-origin" | "none") => Ok(()),
        Some(_) => Err(fail(403, "OtherSite", "The form was not accepted.", "It was sent by another web site.", "Open the address that `ord login` shows")),
    }
}

fn device_of(user_code: &str) -> String {
    user_code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

impl App {
    /// A secret by its name: a file in the `secrets` folder, or an environment variable.
    fn secret(&self, name: &str) -> Option<String> {
        let plain = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let file = std::fs::read_to_string(self.secrets.join(name)).ok().filter(|_| plain);
        file.map(|t| t.trim_end().to_owned()).or_else(|| std::env::var(name).ok()).filter(|t| !t.is_empty())
    }

    fn provider(&self, id: &str) -> CpResult<Provider> {
        self.providers()?.into_iter().find(|p| p.id == id).ok_or_else(|| {
            let names = self.providers().map(|v| v.into_iter().map(|p| p.id).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            fail(
                404,
                "UnknownProvider",
                format!("There is no sign-in service `{id}`."),
                "Services are defined in `identities/`.",
                format!("Use one of: {names}"),
            )
        })
    }

    fn endpoint(&self, p: &Provider, own: &str, discovered: &str) -> CpResult<String> {
        if let Some(u) = p.one(own) {
            return Ok(u.to_owned());
        }
        let d = self.discovery(p)?;
        match text(&d, discovered) {
            u if is_safe_url(u) => Ok(u.to_owned()),
            _ => Err(trouble(p, format!("its description has no usable `{discovered}`"))),
        }
    }

    fn discovery(&self, p: &Provider) -> CpResult<Arc<Json>> {
        let url = format!("{}/.well-known/openid-configuration", p.issuer.trim_end_matches('/'));
        let d = self.metadata.read(&url, self.now(), false).map_err(|e| trouble(p, e))?;
        // Otherwise one service could pass off another one's keys as its own.
        if text(&d, "issuer") != p.issuer {
            return Err(trouble(p, "its description names another issuer"));
        }
        Ok(d)
    }

    /// Checks a token that a service issued.
    fn external(&self, p: &Provider, token: &str) -> CpResult<Json> {
        let url = self.endpoint(p, "jwks_url", "jwks_uri")?;
        let keys = |fresh| -> CpResult<KeySet> { Ok(parse_jwks(&*self.metadata.read(&url, self.now(), fresh).map_err(|e| trouble(p, e))?)) };
        let c = match verify(token, &keys(false)?, self.now()) {
            Err(TokenError::UnknownKey) => verify(token, &keys(true)?, self.now()),
            r => r,
        };
        let c = c.map_err(|e| {
            refuse(format!("The token of `{}` was not accepted: {}.", p.id, if let TokenError::Invalid(w) = e { w } else { "its key is unknown" }))
        })?;
        if text(&c, "iss") != p.issuer {
            return Err(refuse(format!("The token was not issued by `{}`.", p.id)));
        }
        Ok(c)
    }

    /// The fixed name of a person at a service.
    fn subject(p: &Provider, c: &Json) -> CpResult<String> {
        let sub = match p.one("subject") {
            // Entra's `sub` differs between applications; tenant and object do not.
            Some("tid:oid") if !text(c, "tid").is_empty() && !text(c, "oid").is_empty() => format!("{}:{}", text(c, "tid"), text(c, "oid")),
            Some("tid:oid") => String::new(),
            _ => text(c, "sub").to_owned(),
        };
        if sub.is_empty() { Err(refuse(format!("`{}` did not say who signed in.", p.id))) } else { Ok(sub) }
    }

    /// Sends the browser to the sign-in service. `then` says how to go on afterwards.
    fn to_provider(&self, p: &Provider, then: Json) -> CpResult<Response> {
        if p.kind == "workload_jwt" {
            return Err(fail(422, "NotForPeople", format!("`{}` is for programs.", p.id), "It has no sign-in page.", "ord login --provider <another service>"));
        }
        let (state, cookie, nonce, verifier) = (secret()?, secret()?, secret()?, secret()?);
        let url = self.endpoint(p, "authorize_url", "authorization_endpoint")?;
        let data =
            obj(vec![("provider", s(&p.id)), ("nonce", s(&nonce)), ("verifier", s(&verifier)), ("cookie", s(&sha256_hex(cookie.as_bytes()))), ("then", then)]);
        self.people.remember(&state, "redirect", &data, Timestamp(self.now().0 + LOGIN_MS), self.now()).map_err(crate::api::storage)?;
        let default = if p.kind == "oidc" { "openid" } else { "" };
        let mut scopes = p.all("scopes").join(" ");
        if scopes.is_empty() {
            scopes = default.into();
        }
        let q = [
            ("response_type", "code"),
            ("client_id", p.one("client_id").unwrap_or("")),
            ("redirect_uri", &format!("{}/v1/auth/callback", self.public_url)),
            ("scope", &scopes),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge(&verifier)),
            ("code_challenge_method", "S256"),
        ]
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .join("&");
        let secure = if self.public_url.starts_with("https:") { "; Secure" } else { "" };
        Ok(Response::new(302, "text/plain", "")
            .with("Location", format!("{url}{}{q}", if url.contains('?') { "&" } else { "?" }))
            // The answer must come back to the browser that asked.
            .with("Set-Cookie", format!("ord_login={cookie}; Path=/v1/auth; Max-Age=600; HttpOnly; SameSite=Lax{secure}")))
    }

    /// `GET /v1/auth/login`: the start of the browser flow of `ord login`.
    pub fn login(&self, r: &Request) -> CpResult<Response> {
        let p = self.provider(r.param("provider").unwrap_or(""))?;
        let get = |k: &str| r.param(k).unwrap_or("").to_owned();
        let (to, state, ch) = (get("redirect_uri"), get("state"), get("code_challenge"));
        // Only a program on the person's own computer may receive the code.
        let local = to.strip_prefix("http://127.0.0.1:").and_then(|x| x.split_once('/')).is_some_and(|(port, _)| port.parse::<u16>().is_ok_and(|p| p > 0));
        if !local || to.contains(['?', '#']) || state.len() < 16 || decode_url(&ch).is_none_or(|b| b.len() != 32) || get("code_challenge_method") != "S256" {
            return Err(fail(400, "BadRequest", "The sign-in was not started.", "The request is incomplete.", "ord login"));
        }
        self.to_provider(&p, obj(vec![("redirect_uri", s(&to)), ("state", s(&state)), ("challenge", s(&ch))]))
    }

    /// `GET /v1/auth/callback`: the browser comes back from the service.
    pub fn callback(&self, r: &Request) -> CpResult<Response> {
        let now = self.now();
        let data = match r.param("state") {
            Some(x) => self.people.take(x, "redirect", now).map_err(crate::api::storage)?,
            None => None,
        };
        let d = data.ok_or_else(|| refuse("This sign-in has expired or was used already."))?;
        let cookie = r.cookie("ord_login").unwrap_or("");
        if !same(sha256_hex(cookie.as_bytes()).as_bytes(), text(&d, "cookie").as_bytes()) {
            return Err(refuse("This sign-in was started in another browser."));
        }
        let p = self.provider(text(&d, "provider"))?;
        let Some(code) = r.param("code") else {
            return Err(refuse(format!("`{}` refused: {}.", p.id, r.param("error").unwrap_or("it gave no code"))));
        };
        let known = self.exchange(&p, code, &d)?;
        let who = self.people.by_subject(&p.id, &known.sub).map_err(crate::api::storage)?;
        let person = match who {
            Some(w) => self.people.live(&w, now).map_err(crate::api::storage)?.filter(|l| l.ctx.kind == PrincipalKind::Human),
            None => None,
        };
        // Unknown accounts fail closed. The number lets an administrator link them.
        let Some(person) = person else {
            return Err(refuse(format!(
                "Your account at `{}` is not linked to anyone here. An administrator can link it with: ord admin link-identity {} {} <principal>",
                p.id, p.id, known.sub
            )));
        };
        let who = person.ctx.principal_id;
        let mut done = vec![("principal", s(&who)), ("provider", s(&p.id)), ("sub", s(&known.sub))];
        done.extend(known.idp_session.as_deref().map(|x| ("idp_session", s(x))));
        let then = d.get("then").cloned().unwrap_or(Json::Null);
        if let Some(device) = then.get("device").and_then(Json::as_str) {
            // The service may have answered without asking anything, so whoever sent the
            // browser here could be signing in their own device. Only a click decides.
            let form = secret()?;
            let user_code = text(&then, "user_code");
            let ask = obj(vec![("device", s(device)), ("cookie", s(text(&d, "cookie"))), ("done", obj(done))]);
            self.people.remember(&form, "confirm", &ask, Timestamp(now.0 + LOGIN_MS), now).map_err(crate::api::storage)?;
            return Ok(page(
                200,
                "Sign in another device?",
                &format!(
                    "<p>A device that shows the code <b>{}-{}</b> will be signed in as <b>{}</b>, with all your rights.</p>\
                     <p>Continue only if you started this yourself and see this code on your own device. If a page or a message led you here, close this page.</p>\
                     <form method=post action=/v1/auth/confirm><input type=hidden name=confirm value=\"{form}\"><p><button>Sign in the device</button></p></form>",
                    crate::api::escape(user_code.get(..4).unwrap_or("")),
                    crate::api::escape(user_code.get(4..).unwrap_or("")),
                    crate::api::escape(&who)
                ),
            ));
        }
        done.extend([("challenge", s(text(&then, "challenge"))), ("redirect_uri", s(text(&then, "redirect_uri")))]);
        let code = secret()?;
        self.people.remember(&code, "code", &obj(done), Timestamp(now.0 + CODE_MS), now).map_err(crate::api::storage)?;
        Ok(Response::new(302, "text/plain", "").with("Location", format!("{}?code={code}&state={}", text(&then, "redirect_uri"), encode(text(&then, "state")))))
    }

    /// `POST /v1/auth/confirm`: the person agrees to sign in the device.
    pub fn confirm(&self, r: &Request) -> CpResult<Response> {
        own_page(r)?;
        let form = r.form().into_iter().find(|f| f.0 == "confirm").map(|f| f.1).unwrap_or_default();
        let d = self.people.take(&form, "confirm", self.now()).map_err(crate::api::storage)?;
        let d = d.ok_or_else(|| refuse("This sign-in has expired or was used already."))?;
        if !same(sha256_hex(r.cookie("ord_login").unwrap_or("").as_bytes()).as_bytes(), text(&d, "cookie").as_bytes()) {
            return Err(refuse("This sign-in was started in another browser."));
        }
        let Some(Json::Obj(mut done)) = d.get("done").cloned() else { return Err(refuse("This sign-in is damaged.")) };
        let who = done.iter().find(|x| x.0 == "principal").and_then(|x| x.1.as_str()).unwrap_or("").to_owned();
        done.push(("approved".into(), Json::Bool(true)));
        if !self.people.replace_hashed(text(&d, "device"), &Json::Obj(done)).map_err(crate::api::storage)? {
            return Err(refuse("The device's request has expired."));
        }
        Ok(page(200, "Signed in", &format!("<p>The other device is now signed in as <b>{}</b>. You can close this page.</p>", crate::api::escape(&who))))
    }

    /// Exchanges the service's code, and checks what comes back.
    fn exchange(&self, p: &Provider, code: &str, d: &Json) -> CpResult<Known> {
        let url = self.endpoint(p, "token_url", "token_endpoint")?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", format!("{}/v1/auth/callback", self.public_url)),
            ("client_id", p.one("client_id").unwrap_or("").to_owned()),
            ("code_verifier", text(d, "verifier").to_owned()),
        ];
        if let Some(name) = p.one("client_secret_env") {
            let v = self.secret(name).ok_or_else(|| trouble(p, format!("the server's secret {name} is missing")))?;
            form.push(("client_secret", v));
        }
        let body = form.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
        let r = Call::new("POST", url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(body.as_bytes())
            .timeout(Some(Duration::from_secs(15)))
            .limit(1 << 20)
            .send()
            .map_err(|e| trouble(p, e))?;
        let j = Json::parse(&String::from_utf8_lossy(&r.body)).unwrap_or(Json::Null);
        if r.status != 200 || j.get("error").is_some() {
            return Err(refuse(format!("`{}` did not accept the sign-in ({}).", p.id, j.get("error").and_then(Json::as_str).unwrap_or("no reason given"))));
        }
        if p.kind == "oauth2" {
            // GitHub has no identity token. The number of the account never changes.
            let url = p.one("user_url").unwrap_or("");
            let r = Call::new("GET", url)
                .header("Authorization", &format!("Bearer {}", text(&j, "access_token")))
                .header("Accept", "application/json")
                .header("User-Agent", "ordinatio")
                .timeout(Some(Duration::from_secs(15)))
                .limit(1 << 20)
                .send()
                .map_err(|e| trouble(p, e))?;
            return match Json::parse(&String::from_utf8_lossy(&r.body)).ok().filter(|_| r.status == 200).as_ref().and_then(|u| u.get("id")) {
                Some(Json::Int(n)) => Ok(Known { sub: n.to_string(), idp_session: None }),
                _ => Err(refuse(format!("`{}` did not say who signed in.", p.id))),
            };
        }
        let c = self.external(p, text(&j, "id_token"))?;
        let me = p.one("client_id").unwrap_or("");
        let other = c.get("azp").is_some_and(|a| a.as_str() != Some(me));
        if !is_for(&c, me) || other || !same(text(&c, "nonce").as_bytes(), text(d, "nonce").as_bytes()) {
            return Err(refuse(format!("The answer of `{}` belongs to another sign-in.", p.id)));
        }
        let hosted = p.all("allowed_hosted_domains");
        if !hosted.is_empty() && !hosted.iter().any(|h| h == text(&c, "hd")) {
            return Err(refuse("Accounts of this organization are not allowed."));
        }
        let sid = Some(text(&c, "sid").to_owned()).filter(|x| !x.is_empty());
        Ok(Known { sub: Self::subject(p, &c)?, idp_session: sid })
    }

    fn start_session(&self, d: &Json) -> CpResult<Json> {
        let now = self.now();
        let (refresh, id) = (secret()?, ordinatio_engine::new_id(now).to_string());
        let who = text(d, "principal");
        let idp = d.get("idp_session").and_then(Json::as_str);
        let new = NewSession {
            id: &id,
            principal: who,
            provider: text(d, "provider"),
            sub: text(d, "sub"),
            idp_session: idp,
            refresh: &refresh,
            expires: now.plus_days(SESSION_DAYS),
        };
        self.people.begin(&new, now).map_err(crate::api::storage)?;
        self.tokens(&[who.to_owned()], Some(id), Some(refresh), ACCESS_MS)
    }

    /// An access token for a chain with all the rights it has now.
    fn tokens(&self, chain: &[String], session: Option<String>, refresh: Option<String>, ttl: i64) -> CpResult<Json> {
        let c = self.claims(chain, ttl, session)?;
        let mut o = vec![
            ("access_token", s(&self.issue(&c)?)),
            ("token_type", s("Bearer")),
            ("expires_in", Json::Int(c.expires - c.issued)),
            ("principal", s(&chain[0])),
        ];
        o.extend(refresh.as_deref().map(|r| ("refresh_token", s(r))));
        Ok(obj(o))
    }

    /// `POST /v1/auth/token`: everything that ends in a token for `ord`.
    pub fn token(&self, q: &Json) -> CpResult<Json> {
        let now = self.now();
        let st = crate::api::storage;
        match text(q, "grant_type") {
            "authorization_code" => {
                let d = self.people.take(text(q, "code"), "code", now).map_err(st)?;
                // The code went through a browser. The verifier proves that `ord` asked for it.
                let d = d.filter(|d| same(challenge(text(q, "code_verifier")).as_bytes(), text(d, "challenge").as_bytes()));
                self.start_session(&d.ok_or_else(|| refuse("The code is wrong, was used already, or has expired."))?)
            }
            "refresh_token" => {
                let new = secret()?;
                match self.people.refresh(text(q, "refresh_token"), &new, now).map_err(st)? {
                    Refreshed::Ok(x) => self.tokens(&[x.principal], Some(x.id), Some(new), ACCESS_MS),
                    Refreshed::No => Err(refuse("You were signed out.")),
                }
            }
            "device_code" => {
                let code = text(q, "device_code");
                let Some(d) = self.people.look(code, "device", now).map_err(st)? else {
                    return Err(refuse("The code has expired."));
                };
                if !matches!(d.get("approved"), Some(Json::Bool(true))) {
                    return Err(fail(
                        428,
                        "AuthorizationPending",
                        "Nobody has confirmed the code yet.",
                        "It is still valid.",
                        "Open the address on any device and enter the code",
                    ));
                }
                let d = self.people.take(code, "device", now).map_err(st)?;
                self.start_session(&d.ok_or_else(|| refuse("The code was used already."))?)
            }
            "workload" => {
                let p = self.provider(text(q, "provider"))?;
                if p.kind != "workload_jwt" {
                    return Err(refuse(format!("`{}` is not for programs.", p.id)));
                }
                let c = self.external(&p, text(q, "token"))?;
                if !p.all("audiences").iter().any(|a| is_for(&c, a)) {
                    return Err(refuse("The token was issued for another service."));
                }
                let sub = Self::subject(&p, &c)?;
                let who = self.people.by_subject(&p.id, &sub).map_err(st)?;
                let who = who.ok_or_else(|| refuse(format!("The workload `{sub}` of `{}` is not linked to anyone here.", p.id)))?;
                let live = self.people.live(&who, now).map_err(st)?;
                if live.is_none_or(|l| l.ctx.kind == PrincipalKind::Human) {
                    return Err(refuse("A program cannot sign in as a person."));
                }
                // Not longer than the workload itself was allowed to run.
                let left = if let Some(Json::Int(e)) = c.get("exp") { (e * 1000 - now.0).max(MINUTE) } else { MINUTE };
                self.tokens(&[who], None, None, left.min(ACCESS_MS))
            }
            x => Err(fail(400, "BadRequest", format!("`{x}` is not a known way to sign in."), "The request is incomplete.", "ord login")),
        }
    }

    /// `POST /v1/auth/device`: a code for a computer without a browser.
    pub fn device_start(&self, q: &Json) -> CpResult<Json> {
        let p = self.provider(text(q, "provider"))?;
        let now = self.now();
        let device = secret()?;
        // Without vowels and look-alikes: easy to type, and never a word.
        const LETTERS: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
        let user: String = loop {
            // Bytes that would make some letters more likely are dropped.
            let b = random::<32>().map_err(|e| trouble(&p, e))?;
            let u: String = b.iter().filter(|b| **b < 240).take(8).map(|b| LETTERS[usize::from(*b) % 20] as char).collect();
            if u.len() == 8 {
                break u;
            }
        };
        let until = Timestamp(now.0 + LOGIN_MS);
        let st = crate::api::storage;
        self.people.remember(&device, "device", &obj(vec![("provider", s(&p.id))]), until, now).map_err(st)?;
        self.people.remember(&user, "user_code", &obj(vec![("provider", s(&p.id)), ("device", s(&sha256_hex(device.as_bytes())))]), until, now).map_err(st)?;
        Ok(obj(vec![
            ("device_code", s(&device)),
            ("user_code", s(&format!("{}-{}", &user[..4], &user[4..]))),
            ("verification_uri", s(&format!("{}/device", self.public_url))),
            ("expires_in", Json::Int(LOGIN_MS / 1000)),
            ("interval", Json::Int(3)),
        ]))
    }

    /// `/device`: where a person enters that code.
    pub fn device_page(&self, r: &Request) -> CpResult<Response> {
        let form = r.form();
        let typed = form.iter().find(|f| f.0 == "code").map(|f| device_of(&f.1));
        let ask = |note: &str| {
            page(
                200,
                "Sign in another device",
                &format!(
                    "{note}<form method=post action=/device><p><label>Code shown by <code>ord login</code><br><input name=code autocomplete=off autocapitalize=characters></label></p>\
                     <p>Only continue if you started this yourself. Whoever sent you a code would be signed in as you.</p><p><button>Continue</button></p></form>"
                ),
            )
        };
        let Some(code) = typed.filter(|_| r.method == "POST") else { return Ok(ask("")) };
        own_page(r)?;
        match self.people.take(&code, "user_code", self.now()).map_err(crate::api::storage)? {
            Some(d) => self.to_provider(&self.provider(text(&d, "provider"))?, obj(vec![("device", s(text(&d, "device"))), ("user_code", s(&code))])),
            None => Ok(ask("<p><b>This code is wrong or has expired.</b></p>")),
        }
    }

    /// `POST /v1/auth/backchannel/<provider>`: the service ends a session (OpenID Connect
    /// Back-Channel Logout).
    pub fn backchannel(&self, provider: &str, r: &Request) -> CpResult<Response> {
        let p = self.provider(provider)?;
        let token = r.form().into_iter().find(|f| f.0 == "logout_token").map(|f| f.1).unwrap_or_default();
        let c = self.external(&p, &token)?;
        let event = c.get("events").is_some_and(|e| e.get("http://schemas.openid.net/event/backchannel-logout").is_some());
        if !event || c.get("nonce").is_some() || !is_for(&c, p.one("client_id").unwrap_or("")) {
            return Err(refuse("This is not a sign-out message."));
        }
        let get = |k: &str| Some(text(&c, k).to_owned()).filter(|x| !x.is_empty());
        let sub = if p.one("subject") == Some("tid:oid") { Self::subject(&p, &c).ok() } else { get("sub") };
        self.people.end_external(&p.id, sub.as_deref(), get("sid").as_deref(), self.now()).map_err(crate::api::storage)?;
        Ok(Response::new(200, "text/plain", ""))
    }

    /// `POST /v1/tokens`: hands a part of the caller's own rights to an agent (FR-08).
    pub fn mint(&self, from: &Claims, q: &Json) -> CpResult<Json> {
        let agent = text(q, "agent");
        let known = self.people.live(agent, self.now()).map_err(crate::api::storage)?;
        if known.is_none_or(|l| l.ctx.kind != PrincipalKind::Agent) {
            return Err(fail(
                422,
                "NotAnAgent",
                format!("`{agent}` is not an agent here."),
                "Rights can be handed to agents only.",
                "Use the name of an agent under `identities/`",
            ));
        }
        let ttl = if let Some(Json::Int(n)) = q.get("ttl_seconds") { (*n).clamp(60, 86_400) * 1000 } else { ACCESS_MS };
        let chain: Vec<String> = [agent.to_owned()].into_iter().chain(from.chain.iter().cloned()).collect();
        let mut c = self.claims(&chain, ttl, from.session.clone())?;
        // Nothing may be wider or live longer than the token that it comes from.
        c.narrow(from);
        c.dreaming |= matches!(q.get("dreaming"), Some(Json::Bool(true)));
        for (key, scope) in [("domain", &mut c.domains), ("project", &mut c.projects)] {
            if let Some(x) = q.get(key).and_then(Json::as_str) {
                *scope = scope.intersect(&Scope::only([x]));
            }
        }
        if let Some(x) = q.get("slice").and_then(Json::as_str) {
            if from.slice.as_deref().is_some_and(|y| y != x) {
                return Err(fail(403, "Forbidden", "The token was not created.", "Your own token is limited to another slice.", "Leave out --slice"));
            }
            let sl = self.engine.cfg.slices.get(x).ok_or_else(|| {
                fail(404, "UnknownSlice", format!("There is no slice called `{x}`."), "Slices are defined in the `slices/` folder.", "Check --slice")
            })?;
            c.domains = c.domains.intersect(&Scope::only(sl.domains.iter().cloned()));
            if !sl.projects.is_empty() {
                c.projects = c.projects.intersect(&Scope::only(sl.projects.iter().cloned()));
            }
            c.slice = Some(x.to_owned());
        }
        let token = self.issue(&c)?;
        Ok(obj(vec![
            ("access_token", s(&token)),
            ("token_type", s("Bearer")),
            ("expires_in", Json::Int(c.expires - c.issued)),
            ("principal", s(agent)),
            ("act_chain", chain[1..].to_vec().to_json()),
        ]))
    }
}
