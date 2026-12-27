//! Signed tokens: the ones this server issues (section 7.4) and the ones that sign-in
//! services send.

use ordinatio_core::base64::{decode_url, encode_url};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_crypto::{Algorithm, Key};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Allowed difference between two computers' clocks.
const LEEWAY: i64 = 60;

fn s(v: &str) -> Json {
    Json::Str(v.to_owned())
}

/// Public keys with their names.
pub type KeySet = Vec<(String, Key)>;

/// Reads a JWKS. Keys of other kinds are skipped.
pub fn parse_jwks(j: &Json) -> KeySet {
    let Some(Json::Arr(keys)) = j.get("keys") else { return vec![] };
    let one = |k: &Json| -> Option<(String, Key)> {
        let t = |n: &str| k.get(n).and_then(Json::as_str);
        let b = |n: &str| decode_url(t(n)?);
        if t("use").is_some_and(|u| u != "sig") {
            return None;
        }
        let key = match (t("kty")?, t("crv")) {
            ("RSA", _) => Key::from_rsa(&b("n")?, &b("e")?),
            ("EC", Some("P-256")) => Key::from_p256(&b("x")?, &b("y")?),
            ("OKP", Some("Ed25519")) => Key::from_ed25519(&b("x")?),
            _ => return None,
        };
        Some((t("kid").unwrap_or("").to_owned(), key.ok()?))
    };
    keys.iter().filter_map(one).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Not signed by a known key. Fetching the keys again may help.
    UnknownKey,
    Invalid(&'static str),
}

/// Checks the signature and the times, and returns the content. The caller checks who
/// issued the token and for whom.
pub fn verify(token: &str, keys: &KeySet, now: Timestamp) -> Result<Json, TokenError> {
    use TokenError::*;
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, sig] = parts[..] else { return Err(Invalid("it is not a signed token")) };
    let json = |p: &str| decode_url(p).and_then(|b| String::from_utf8(b).ok()).and_then(|t| Json::parse(&t).ok());
    let h = json(head).ok_or(Invalid("its header is damaged"))?;
    let sig = decode_url(sig).ok_or(Invalid("its signature is damaged"))?;
    // The key decides on the algorithm, never the token.
    let alg = match h.get("alg").and_then(Json::as_str) {
        Some("RS256") => Algorithm::Rs256,
        Some("ES256") => Algorithm::Es256,
        Some("EdDSA") => Algorithm::Ed25519,
        _ => return Err(Invalid("its algorithm is not accepted")),
    };
    if h.get("crit").is_some() {
        return Err(Invalid("it demands an unknown extension"));
    }
    let kid = h.get("kid").and_then(Json::as_str);
    let mut fit = keys.iter().filter(|(k, key)| kid.is_none_or(|x| x == k) && key.algorithm == alg).peekable();
    if fit.peek().is_none() {
        return Err(UnknownKey);
    }
    let signed = &token.as_bytes()[..head.len() + 1 + body.len()];
    if !fit.any(|(_, k)| k.verify(signed, &sig)) {
        return Err(Invalid("its signature is wrong"));
    }
    let c = json(body).ok_or(Invalid("its content is damaged"))?;
    let secs = now.0 / 1000;
    let time = |n: &str| match c.get(n) {
        None => Ok(None),
        Some(Json::Int(i)) => Ok(Some(*i)),
        Some(Json::Float(f)) => Ok(Some(*f as i64)),
        Some(_) => Err(Invalid("one of its times is not a number")),
    };
    let exp = time("exp")?.ok_or(Invalid("it has no end"))?;
    if secs >= exp.saturating_add(LEEWAY) {
        return Err(Invalid("it has expired"));
    }
    if time("nbf")?.is_some_and(|t| secs < t.saturating_sub(LEEWAY)) || time("iat")?.is_some_and(|t| secs < t.saturating_sub(LEEWAY)) {
        return Err(Invalid("it is not valid yet"));
    }
    Ok(c)
}

/// Whether `aud` names `me`.
pub fn is_for(c: &Json, me: &str) -> bool {
    match c.get("aud") {
        Some(Json::Str(a)) => a == me,
        Some(Json::Arr(v)) => v.iter().any(|a| a.as_str() == Some(me)),
        _ => false,
    }
}

/// What a session token says. The rights in it are an upper limit: each request also
/// looks up what the principals may do now.
#[derive(Clone, Debug, PartialEq)]
pub struct Claims {
    /// From the acting principal to the root.
    pub chain: Vec<String>,
    /// `token_epoch` of each principal in the chain.
    pub epochs: Vec<i64>,
    pub capabilities: Vec<String>,
    pub domains: Scope,
    pub projects: Scope,
    pub floor: ModelPolicy,
    pub roles: Vec<String>,
    pub groups: Vec<String>,
    pub tools: Vec<String>,
    pub dreaming: bool,
    /// Limits the token to one slice. `App::inside` holds it to that for every request.
    pub slice: Option<String>,
    /// The sign-in that it came from; ending that ends the token.
    pub session: Option<String>,
    /// The scheduled run that it was made for.
    pub run: Option<String>,
    pub issued: i64,
    pub expires: i64,
    pub id: String,
}

pub const AUDIENCE: &str = "ordinatio-store";
pub const GATEWAY: &str = "ordinatio-mcp-gateway";

fn scope_json(x: &Scope) -> Json {
    match x {
        Scope::All => vec!["*".to_owned()].to_json(),
        Scope::Only(v) => v.iter().cloned().collect::<Vec<_>>().to_json(),
    }
}
pub fn scope_from(v: Vec<String>) -> Scope {
    if v.iter().any(|x| x == "*") { Scope::All } else { Scope::only(v) }
}

impl Claims {
    fn to_json(&self, issuer: &str) -> Json {
        // RFC 8693: the delegating principals are nested in `act`.
        let act = self.chain[1..].iter().rev().fold(None, |inner: Option<Json>, p| {
            let mut o = vec![("sub".to_owned(), s(p))];
            o.extend(inner.map(|i| ("act".to_owned(), i)));
            Some(Json::Obj(o))
        });
        let mut o: Vec<(&str, Json)> = vec![("iss", s(issuer)), ("sub", s(&self.chain[0]))];
        o.extend(act.map(|a| ("act", a)));
        o.push(("aud", vec![AUDIENCE.to_owned(), GATEWAY.to_owned()].to_json()));
        o.push(("roles", self.roles.to_json()));
        o.push(("groups", self.groups.to_json()));
        let one = |x: &Scope| if let Scope::Only(v) = x { v.iter().next().filter(|_| v.len() == 1).map(|d| s(d)) } else { None };
        o.extend(one(&self.domains).map(|d| ("domain", d)));
        o.extend(one(&self.projects).map(|d| ("project", d)));
        o.push(("domains", scope_json(&self.domains)));
        o.push(("projects", scope_json(&self.projects)));
        o.push(("token_epoch", Json::Int(self.epochs[0])));
        o.push(("epochs", self.epochs.to_json()));
        o.push(("model_policy_floor", self.floor.to_json()));
        o.push(("capabilities", self.capabilities.to_json()));
        o.push(("tools", self.tools.to_json()));
        if self.dreaming {
            o.push(("dreaming", Json::Bool(true)));
        }
        o.extend(self.slice.as_ref().map(|x| ("slice", s(x))));
        o.extend(self.session.as_ref().map(|x| ("sid", s(x))));
        o.extend(self.run.as_ref().map(|x| ("run", s(x))));
        o.extend([("iat", Json::Int(self.issued)), ("exp", Json::Int(self.expires)), ("jti", s(&self.id))]);
        Json::Obj(o.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    fn from_json(c: &Json) -> Option<Self> {
        let text = |n: &str| c.get(n).and_then(Json::as_str).map(str::to_owned);
        let list = |n: &str| c.get(n).and_then(|v| Vec::<String>::from_json(v).ok());
        let mut chain = vec![text("sub")?];
        let mut at = c.get("act");
        while let Some(a) = at {
            if chain.len() > 16 {
                return None;
            }
            chain.push(a.get("sub").and_then(Json::as_str)?.to_owned());
            at = a.get("act");
        }
        let epochs = c.get("epochs").and_then(|v| Vec::<i64>::from_json(v).ok()).filter(|e| e.len() == chain.len())?;
        let int = |n: &str| if let Some(Json::Int(i)) = c.get(n) { Some(*i) } else { None };
        Some(Claims {
            chain,
            epochs,
            capabilities: list("capabilities")?,
            domains: scope_from(list("domains")?),
            projects: scope_from(list("projects")?),
            floor: ModelPolicy::parse(&text("model_policy_floor")?)?,
            roles: list("roles")?,
            groups: list("groups")?,
            tools: list("tools")?,
            dreaming: matches!(c.get("dreaming"), Some(Json::Bool(true))),
            slice: text("slice"),
            session: text("sid"),
            run: text("run"),
            issued: int("iat")?,
            expires: int("exp")?,
            id: text("jti")?,
        })
    }
}

/// The server's own keys, one PEM file each, named after the time they were made.
pub struct Ring {
    dir: PathBuf,
    /// Oldest first: name, time in milliseconds, key.
    keys: Vec<(String, i64, Key)>,
}

/// How long a new key is only published before it signs, so that everyone who keeps the
/// key list for a while knows it by then.
const PUBLISH_FIRST_MS: i64 = 10 * 60_000;

impl Ring {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "pem"))
            .collect();
        files.sort();
        let mut keys = Vec::new();
        for f in files {
            let bad = |e: String| format!("{}: {e}", f.display());
            let key = Key::from_private_pem(&fs::read_to_string(&f).map_err(|e| bad(e.to_string()))?).map_err(|e| bad(e.to_string()))?;
            if key.algorithm != Algorithm::Es256 {
                return Err(bad("it is not a P-256 key".into()));
            }
            let made = f.file_stem().and_then(|n| n.to_str()?.parse().ok()).ok_or_else(|| bad("its name is not a time".into()))?;
            keys.push((sha256_hex(&key.public_der().map_err(|e| bad(e.to_string()))?)[..16].to_owned(), made, key));
        }
        if keys.is_empty() {
            return Err(format!("{} holds no key. Create one with: ordinatio-server keys new", dir.display()));
        }
        Ok(Ring { dir: dir.to_owned(), keys })
    }

    /// Writes a new key that only this user can read.
    pub fn add_key(dir: &Path, now: Timestamp) -> Result<PathBuf, String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let f = dir.join(format!("{:013}.pem", now.0));
        let pem = Key::generate_es256().and_then(|k| k.to_private_pem()).map_err(|e| e.to_string())?;
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(&f).and_then(|mut x| x.write_all(pem.as_bytes())).map_err(|e| format!("{}: {e}", f.display()))?;
        Ok(f)
    }

    /// Removes keys that signed nothing for longer than any token lives.
    pub fn prune(&self, now: Timestamp, keep_ms: i64) -> Result<usize, String> {
        let mut n = 0;
        for w in self.keys.windows(2) {
            if now.0 - (w[1].1 + PUBLISH_FIRST_MS) > keep_ms {
                fs::remove_file(self.dir.join(format!("{:013}.pem", w[0].1))).map_err(|e| e.to_string())?;
                n += 1;
            }
        }
        Ok(n)
    }

    fn signer(&self, now: Timestamp) -> &(String, i64, Key) {
        self.keys.iter().rev().find(|k| now.0 - k.1 >= PUBLISH_FIRST_MS).unwrap_or(&self.keys[0])
    }

    pub fn jwks(&self) -> Json {
        let one = |(kid, _, k): &(String, i64, Key)| {
            let (x, y) = k.p256_point().unwrap_or_default();
            let f = [
                ("kty", s("EC")),
                ("crv", s("P-256")),
                ("use", s("sig")),
                ("alg", s("ES256")),
                ("kid", s(kid)),
                ("x", s(&encode_url(&x))),
                ("y", s(&encode_url(&y))),
            ];
            Json::Obj(f.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        };
        Json::Obj(vec![("keys".into(), Json::Arr(self.keys.iter().map(one).collect()))])
    }

    pub fn issue(&self, c: &Claims, issuer: &str, now: Timestamp) -> Result<String, String> {
        let (kid, _, key) = self.signer(now);
        let head = Json::Obj(vec![("alg".into(), s("ES256")), ("typ".into(), s("JWT")), ("kid".into(), s(kid))]);
        let text = format!("{}.{}", encode_url(head.to_string().as_bytes()), encode_url(c.to_json(issuer).to_string().as_bytes()));
        let sig = key.sign(text.as_bytes()).map_err(|e| e.to_string())?;
        Ok(format!("{text}.{}", encode_url(&sig)))
    }

    pub fn check(&self, token: &str, issuer: &str, now: Timestamp) -> Result<Claims, TokenError> {
        let keys: KeySet = parse_jwks(&self.jwks());
        let c = verify(token, &keys, now)?;
        if c.get("iss").and_then(Json::as_str) != Some(issuer) || !is_for(&c, AUDIENCE) {
            return Err(TokenError::Invalid("it was issued by or for someone else"));
        }
        Claims::from_json(&c).ok_or(TokenError::Invalid("it is not a session token"))
    }
}
