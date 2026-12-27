//! HTTP requests through the system's libcurl, which checks certificates. Plain `http`
//! is refused, except to this computer itself.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use std::fmt;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::Duration;

#[repr(C)]
struct Curl([u8; 0]);
#[repr(C)]
struct List([u8; 0]);
type Sink = extern "C" fn(*const u8, usize, usize, *mut c_void) -> usize;

// macOS comes with this library, so it is never built in there. On Windows it uses the
// system's own TLS and certificates.
#[cfg_attr(all(feature = "static", target_os = "linux"), link(name = "curl", kind = "static"), link(name = "ssl", kind = "static"))]
#[cfg_attr(all(feature = "static", target_os = "linux"), link(name = "crypto", kind = "static"))]
#[cfg_attr(all(feature = "static", windows), link(name = "libcurl", kind = "static"), link(name = "zlib", kind = "static"))]
#[cfg_attr(
    all(feature = "static", windows),
    link(name = "ws2_32"),
    link(name = "crypt32"),
    link(name = "bcrypt"),
    link(name = "advapi32"),
    link(name = "secur32"),
    link(name = "iphlpapi")
)]
#[cfg_attr(all(not(feature = "static"), target_os = "linux"), link(name = "libcurl.so.4", kind = "dylib", modifiers = "+verbatim"))]
#[cfg_attr(target_os = "macos", link(name = "curl"))]
#[cfg_attr(all(not(feature = "static"), windows), link(name = "libcurl"))]
unsafe extern "C" {
    fn curl_global_init(flags: c_long) -> c_int;
    fn curl_easy_init() -> *mut Curl;
    fn curl_easy_cleanup(c: *mut Curl);
    fn curl_easy_setopt(c: *mut Curl, o: c_int, ...) -> c_int;
    fn curl_easy_getinfo(c: *mut Curl, i: c_int, ...) -> c_int;
    fn curl_easy_perform(c: *mut Curl) -> c_int;
    fn curl_easy_strerror(e: c_int) -> *const c_char;
    fn curl_slist_append(l: *mut List, s: *const c_char) -> *mut List;
    fn curl_slist_free_all(l: *mut List);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetError {
    pub message: String,
    /// The request may not have reached the server, so it can be sent again.
    pub unsent: bool,
}
impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for NetError {}

fn refuse<T>(m: &str) -> Result<T, NetError> {
    Err(NetError { message: m.into(), unsent: true })
}

pub struct Request<'a> {
    method: &'a str,
    url: String,
    headers: Vec<String>,
    body: Option<&'a [u8]>,
    timeout: Option<Duration>,
    limit: usize,
    ca_file: Option<&'a str>,
}

#[derive(Clone, Debug, Default)]
pub struct Response {
    pub status: u32,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
}

/// Splits an address into scheme, host with port, and the rest.
pub fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..end];
    let odd = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '@' | '\\');
    (!host.is_empty() && !host.contains(odd) && !rest.contains(|c: char| c.is_whitespace() || c.is_control())).then_some((scheme, host, &rest[end..]))
}

/// Whether an address may be used at all: `https`, or this computer.
pub fn is_safe_url(url: &str) -> bool {
    match split_url(url) {
        Some(("https", _, _)) => true,
        Some(("http", host, _)) => {
            let name = if host.starts_with('[') { host.split_inclusive(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
            matches!(name, "localhost" | "127.0.0.1" | "[::1]")
        }
        _ => false,
    }
}

/// Encodes one part of a query or a path segment.
pub fn encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Where Linux systems keep the certificates they trust. A library that comes with the
/// system knows its own place; one that is built in has to look.
fn system_certificates() -> Option<String> {
    const PLACES: [&str; 5] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    if cfg!(not(all(feature = "static", target_os = "linux"))) {
        return None;
    }
    PLACES.iter().find(|p| std::path::Path::new(p).is_file()).map(|p| (*p).to_owned())
}

struct Easy(*mut Curl);
impl Drop for Easy {
    fn drop(&mut self) {
        // SAFETY: freed once.
        unsafe { curl_easy_cleanup(self.0) }
    }
}
struct Headers(*mut List);
impl Drop for Headers {
    fn drop(&mut self) {
        // SAFETY: freed once; null is accepted.
        unsafe { curl_slist_free_all(self.0) }
    }
}

struct Target<'a> {
    head: Vec<u8>,
    size: usize,
    limit: usize,
    each: &'a mut dyn FnMut(&[u8]) -> bool,
}

extern "C" fn on_header(p: *const u8, s: usize, n: usize, t: *mut c_void) -> usize {
    // SAFETY: curl passes the pointer given below and a buffer of `s * n` bytes.
    let (t, b) = unsafe { (&mut *t.cast::<Target<'_>>(), std::slice::from_raw_parts(p, s * n)) };
    if b.starts_with(b"HTTP/") {
        t.head.clear(); // an interim answer such as 100 came before
    }
    t.head.extend_from_slice(b);
    if t.head.len() > 256 << 10 { 0 } else { b.len() }
}
extern "C" fn on_body(p: *const u8, s: usize, n: usize, t: *mut c_void) -> usize {
    // SAFETY: as above.
    let (t, b) = unsafe { (&mut *t.cast::<Target<'_>>(), std::slice::from_raw_parts(p, s * n)) };
    t.size += b.len();
    if t.size <= t.limit && (t.each)(b) { b.len() } else { 0 }
}

impl<'a> Request<'a> {
    pub fn new(method: &'a str, url: impl Into<String>) -> Self {
        Request { method, url: url.into(), headers: vec![], body: None, timeout: Some(Duration::from_secs(60)), limit: 64 << 20, ca_file: None }
    }
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push(format!("{name}: {value}"));
        self
    }
    pub fn body(mut self, b: &'a [u8]) -> Self {
        self.body = Some(b);
        self
    }
    /// Limit for the whole exchange. `None` suits streams; a silent one ends after two minutes.
    pub fn timeout(mut self, t: Option<Duration>) -> Self {
        self.timeout = t;
        self
    }
    /// Trusts the certificates in this file instead of the usual ones, for this request only.
    pub fn ca_file(mut self, path: &'a str) -> Self {
        self.ca_file = Some(path);
        self
    }
    /// Largest accepted answer.
    pub fn limit(mut self, bytes: usize) -> Self {
        self.limit = bytes;
        self
    }

    pub fn send(self) -> Result<Response, NetError> {
        let mut body = Vec::new();
        let mut r = self.stream(&mut |b| {
            body.extend_from_slice(b);
            true
        })?;
        r.body = body;
        Ok(r)
    }

    /// Hands the answer's body over piece by piece until `each` returns false.
    pub fn stream(self, each: &mut dyn FnMut(&[u8]) -> bool) -> Result<Response, NetError> {
        const URL: c_int = 10002;
        const HTTPHEADER: c_int = 10023;
        const CUSTOMREQUEST: c_int = 10036;
        const POSTFIELDS: c_int = 10015;
        const POSTFIELDSIZE_LARGE: c_int = 30120;
        const WRITEFUNCTION: c_int = 20011;
        const WRITEDATA: c_int = 10001;
        const HEADERFUNCTION: c_int = 20079;
        const HEADERDATA: c_int = 10029;
        const TIMEOUT_MS: c_int = 155;
        const CONNECTTIMEOUT_MS: c_int = 156;
        const LOW_SPEED_LIMIT: c_int = 19;
        const LOW_SPEED_TIME: c_int = 20;
        const NOSIGNAL: c_int = 99;
        const NOBODY: c_int = 44;
        const PROTOCOLS: c_int = 181;
        const CAINFO: c_int = 10065;
        const PROXY: c_int = 10004;
        const RESPONSE_CODE: c_int = 0x20_0002;
        static READY: OnceLock<bool> = OnceLock::new();

        if !is_safe_url(&self.url) {
            return refuse(&format!("{} was not opened, because only https is allowed", self.url.split('?').next().unwrap_or("")));
        }
        if self.headers.iter().any(|h| h.contains(['\r', '\n'])) || !self.method.bytes().all(|b| b.is_ascii_uppercase()) {
            return refuse("the request contains a line break");
        }
        // SAFETY: called once, before any other use.
        if !*READY.get_or_init(|| unsafe { curl_global_init(3) } == 0) {
            return refuse("libcurl cannot be started");
        }
        let text = |s: &str| CString::new(s).map_err(|_| NetError { message: "the request contains a NUL byte".into(), unsent: true });
        let (url, method) = (text(&self.url)?, text(self.method)?);
        let mut t = Target { head: Vec::new(), size: 0, limit: self.limit, each };
        let ca = self
            .ca_file
            .map(str::to_owned)
            .or_else(|| std::env::var("ORD_CA_FILE").ok())
            .filter(|v| !v.is_empty())
            .or_else(system_certificates)
            .map(|v| text(&v))
            .transpose()?;
        let ms = |d: Duration| d.as_millis().min(1 << 30) as c_long;
        // SAFETY: every option gets the type that curl documents for it, and everything
        // passed by pointer lives until `perform` has returned.
        let (code, status) = unsafe {
            let c = Easy(curl_easy_init());
            if c.0.is_null() {
                return refuse("libcurl cannot be started");
            }
            let mut list = Headers(null_mut());
            // Without this, curl waits for a "100 Continue" before larger uploads.
            for h in self.headers.iter().map(String::as_str).chain(["Expect:"]) {
                let next = curl_slist_append(list.0, text(h)?.as_ptr());
                if next.is_null() {
                    return refuse("out of memory");
                }
                list.0 = next;
            }
            curl_easy_setopt(c.0, URL, url.as_ptr());
            curl_easy_setopt(c.0, CUSTOMREQUEST, method.as_ptr());
            curl_easy_setopt(c.0, HTTPHEADER, list.0);
            // http and https; which of them was decided above. Redirects are never followed.
            curl_easy_setopt(c.0, PROTOCOLS, 3 as c_long);
            curl_easy_setopt(c.0, NOSIGNAL, 1 as c_long);
            curl_easy_setopt(c.0, CONNECTTIMEOUT_MS, 10_000 as c_long);
            if let Some(b) = self.body {
                curl_easy_setopt(c.0, POSTFIELDSIZE_LARGE, b.len() as i64);
                curl_easy_setopt(c.0, POSTFIELDS, b.as_ptr());
            }
            if self.method == "HEAD" {
                curl_easy_setopt(c.0, NOBODY, 1 as c_long);
            }
            match self.timeout {
                Some(d) => {
                    curl_easy_setopt(c.0, TIMEOUT_MS, ms(d));
                }
                None => {
                    curl_easy_setopt(c.0, LOW_SPEED_LIMIT, 1 as c_long);
                    curl_easy_setopt(c.0, LOW_SPEED_TIME, 120 as c_long);
                }
            }
            if self.url.starts_with("http:") {
                curl_easy_setopt(c.0, PROXY, c"".as_ptr());
            }
            if let Some(f) = &ca {
                curl_easy_setopt(c.0, CAINFO, f.as_ptr());
            }
            let p: *mut c_void = (&raw mut t).cast();
            curl_easy_setopt(c.0, HEADERFUNCTION, on_header as Sink);
            curl_easy_setopt(c.0, HEADERDATA, p);
            curl_easy_setopt(c.0, WRITEFUNCTION, on_body as Sink);
            curl_easy_setopt(c.0, WRITEDATA, p);
            let code = curl_easy_perform(c.0);
            let mut status: c_long = 0;
            curl_easy_getinfo(c.0, RESPONSE_CODE, &raw mut status);
            (code, status as u32)
        };
        const WRITE_ERROR: c_int = 23;
        if code == WRITE_ERROR && t.size > t.limit {
            return Err(NetError { message: format!("the answer is larger than {} bytes", t.limit), unsent: false });
        }
        if code != 0 && code != WRITE_ERROR {
            // SAFETY: a static text.
            let why = unsafe { CStr::from_ptr(curl_easy_strerror(code)) }.to_string_lossy().into_owned();
            let host = split_url(&self.url).map_or("", |u| u.1);
            // 5 to 7: the name was not found or the connection was refused.
            return Err(NetError { message: format!("{host}: {why}"), unsent: matches!(code, 5..=7) });
        }
        let headers = String::from_utf8_lossy(&t.head)
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        Ok(Response { status, headers, body: Vec::new() })
    }
}
