//! Amazon S3 and compatible services such as MinIO, with Signature Version 4.

use crate::Place;
use ordinatio_core::Timestamp;
use ordinatio_core::sha256::sha256_hex;
use ordinatio_crypto::hmac_sha256;
use ordinatio_net::{Request, Response, encode, split_url};
use ordinatio_store::{StoreError, StoreResult};
use std::fmt::Write;
use std::time::Duration;

#[derive(Clone)]
pub struct S3Config {
    /// For example `https://s3.eu-central-1.amazonaws.com`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Folder inside the bucket: empty, or ending in `/`.
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    /// Trusted for this storage instead of the system's certificates, for a service of your own.
    pub ca_file: Option<String>,
}

pub struct S3 {
    c: S3Config,
    clock: fn() -> Timestamp,
}

fn system() -> Timestamp {
    Timestamp(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as i64)
}

fn path(s: &str) -> String {
    s.split('/').map(encode).collect::<Vec<_>>().join("/")
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl S3 {
    pub fn new(c: S3Config) -> Result<Self, String> {
        if !ordinatio_net::is_safe_url(&c.endpoint) || split_url(&c.endpoint).is_none_or(|u| !matches!(u.2, "" | "/")) {
            return Err(format!("`{}` is not a usable endpoint. It must start with https:// and have no path", c.endpoint));
        }
        if !c.prefix.is_empty() && !c.prefix.ends_with('/') {
            return Err("the prefix must end with `/`".into());
        }
        Ok(Self { c, clock: system })
    }

    #[doc(hidden)]
    pub fn at(c: S3Config, clock: fn() -> Timestamp) -> Self {
        Self { c, clock }
    }

    /// The signature for one request. `query` is sorted and encoded.
    fn sign(&self, method: &str, uri: &str, query: &str, headers: &[(&str, &str)], body_sha: &str, date: &str) -> (String, String, String) {
        let day = &date[..8];
        let scope = format!("{day}/{}/s3/aws4_request", self.c.region);
        let names = headers.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
        let lines: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let canonical = format!("{method}\n{uri}\n{query}\n{lines}\n{names}\n{body_sha}");
        let text = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
        let key = [day, &self.c.region, "s3", "aws4_request"]
            .iter()
            .fold(format!("AWS4{}", self.c.secret_key).into_bytes(), |k, part| hmac_sha256(&k, part.as_bytes()).to_vec());
        (scope, names, hex(&hmac_sha256(&key, text.as_bytes())))
    }

    fn uri(&self, key: &str) -> String {
        let (bucket, prefix) = (&self.c.bucket, &self.c.prefix);
        format!("/{}", path(&if key.is_empty() { bucket.clone() } else { format!("{bucket}/{prefix}{key}") }))
    }

    fn date(&self) -> String {
        // 2026-12-24T10:00:00.000Z becomes 20261224T100000Z
        let t = (self.clock)().to_string().replace(['-', ':'], "");
        format!("{}Z", &t[..15])
    }

    fn send(&self, method: &str, key: &str, query: &[(&str, &str)], body: Option<&[u8]>) -> StoreResult<Response> {
        let host = split_url(&self.c.endpoint).map_or("", |u| u.1);
        let base = self.c.endpoint.trim_end_matches('/');
        let uri = self.uri(key);
        let mut q: Vec<String> = query.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect();
        q.sort();
        let q = q.join("&");
        let sha = sha256_hex(body.unwrap_or_default());
        let mut wait = Duration::from_millis(200);
        for attempt in 0.. {
            let date = self.date();
            let mut headers = vec![("host", host), ("x-amz-content-sha256", &sha), ("x-amz-date", &date)];
            if let Some(t) = &self.c.session_token {
                headers.push(("x-amz-security-token", t));
            }
            let (scope, names, sig) = self.sign(method, &uri, &q, &headers, &sha, &date);
            let auth = format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={sig}", self.c.access_key);
            let url = format!("{base}{uri}{}{q}", if q.is_empty() { "" } else { "?" });
            let mut r = Request::new(method, url).header("Authorization", &auth).timeout(Some(Duration::from_secs(120)));
            for (k, v) in headers.iter().skip(1) {
                r = r.header(k, v);
            }
            if let Some(b) = body {
                r = r.header("Content-Type", "application/octet-stream").body(b);
            }
            if let Some(f) = &self.c.ca_file {
                r = r.ca_file(f);
            }
            // Every operation here gives the same result when repeated.
            let again = attempt < 3;
            match r.send() {
                Ok(x) if matches!(x.status, 429 | 500..=599) && again => {}
                Ok(x) => return Ok(x),
                Err(_) if again => {}
                Err(e) => return Err(StoreError::Io(format!("object storage: {e}"))),
            }
            std::thread::sleep(wait);
            wait *= 3;
        }
        unreachable!("the last attempt returns")
    }

    fn fail<T>(&self, what: &str, r: &Response) -> StoreResult<T> {
        let text = String::from_utf8_lossy(&r.body);
        let code = tag(&text, "Code").next().unwrap_or_default();
        Err(StoreError::Io(format!("object storage refused to {what}: status {} {code}", r.status)))
    }

    /// An address that lets anyone fetch one object for a short time.
    pub fn presigned(&self, name: &str, seconds: u32) -> String {
        let host = split_url(&self.c.endpoint).map_or("", |u| u.1);
        let uri = self.uri(name);
        let date = self.date();
        let cred = format!("{}/{}/{}/s3/aws4_request", self.c.access_key, &date[..8], self.c.region);
        let mut q = vec![
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
            ("X-Amz-Credential", cred),
            ("X-Amz-Date", date.clone()),
            ("X-Amz-Expires", seconds.to_string()),
        ];
        q.extend(self.c.session_token.clone().map(|t| ("X-Amz-Security-Token", t)));
        q.push(("X-Amz-SignedHeaders", "host".into()));
        let q = q.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
        let (_, _, sig) = self.sign("GET", &uri, &q, &[("host", host)], "UNSIGNED-PAYLOAD", &date);
        format!("{}{uri}?{q}&X-Amz-Signature={sig}", self.c.endpoint.trim_end_matches('/'))
    }
}

/// Contents of every `<name>` element. Enough for S3's flat answers.
fn tag<'a>(xml: &'a str, name: &str) -> impl Iterator<Item = String> + use<'a> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut rest = xml;
    std::iter::from_fn(move || {
        let at = rest.find(&open)? + open.len();
        let end = at + rest[at..].find(&close)?;
        let v = &rest[at..end];
        rest = &rest[end..];
        Some(v.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&#39;", "'").replace("&amp;", "&"))
    })
}

impl Place for S3 {
    fn put(&self, name: &str, bytes: &[u8]) -> StoreResult<()> {
        let r = self.send("PUT", name, &[], Some(bytes))?;
        if r.status == 200 { Ok(()) } else { self.fail("store an object", &r) }
    }
    fn get(&self, name: &str) -> StoreResult<Option<Vec<u8>>> {
        let r = self.send("GET", name, &[], None)?;
        match r.status {
            200 => Ok(Some(r.body)),
            404 => Ok(None),
            _ => self.fail("read an object", &r),
        }
    }
    fn has(&self, name: &str) -> StoreResult<bool> {
        let r = self.send("HEAD", name, &[], None)?;
        match r.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => self.fail("look for an object", &r),
        }
    }
    fn delete(&self, name: &str) -> StoreResult<()> {
        let r = self.send("DELETE", name, &[], None)?;
        if matches!(r.status, 200 | 204 | 404) { Ok(()) } else { self.fail("delete an object", &r) }
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        let full = format!("{}{prefix}", self.c.prefix);
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut q = vec![("list-type", "2"), ("prefix", full.as_str())];
            if let Some(t) = &next {
                q.push(("continuation-token", t));
            }
            let r = self.send("GET", "", &q, None)?;
            if r.status != 200 {
                return self.fail("list objects", &r);
            }
            let xml = String::from_utf8_lossy(&r.body).into_owned();
            out.extend(tag(&xml, "Key").filter_map(|k| k.strip_prefix(&self.c.prefix).map(str::to_owned)));
            if tag(&xml, "IsTruncated").next().as_deref() != Some("true") {
                return Ok(out);
            }
            next = tag(&xml, "NextContinuationToken").next();
            if next.is_none() {
                return Err(StoreError::Io("object storage: the list is incomplete".into()));
            }
        }
    }
}
