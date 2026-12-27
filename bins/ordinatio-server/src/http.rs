//! HTTP/1.1 on plain threads. TLS belongs to the proxy in front of this server.
//!
//! The parser accepts only what well-behaved clients send. Anything unclear ends the
//! connection, because a proxy and a server that read a request differently can be
//! played off against each other.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 32 << 10;
const MAX_HEADERS: usize = 100;

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// Decoded, without the query.
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub peer: IpAddr,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|h| h.0 == name).map(|h| h.1.as_str())
    }
    /// Fields of a submitted form.
    pub fn form(&self) -> Vec<(String, String)> {
        let form = self.header("content-type").is_some_and(|t| t.starts_with("application/x-www-form-urlencoded"));
        if form { pairs(&String::from_utf8_lossy(&self.body)).unwrap_or_default() } else { vec![] }
    }
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.header("cookie")?.split(';').find_map(|c| c.trim().split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v))
    }
}

type Streamer = Box<dyn FnOnce(&mut dyn Write) -> io::Result<()> + Send>;

pub enum Body {
    Bytes(Vec<u8>),
    /// Writes until it is done, and then the connection ends.
    Stream(Streamer),
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Body,
}

impl Response {
    pub fn new(status: u16, kind: &str, body: impl Into<Vec<u8>>) -> Self {
        Response { status, headers: vec![("Content-Type".into(), kind.into())], body: Body::Bytes(body.into()) }
    }
    pub fn with(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_connections: usize,
    pub max_body: usize,
    /// Time for a request to arrive.
    pub read: Duration,
    /// Time for one write; slow readers are cut off (T4-08).
    pub write: Duration,
}

pub trait Handler: Send + Sync + 'static {
    fn handle(&self, r: Request) -> Response;
}

fn percent(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = b.get(i + 1..i + 3).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
                out.push(u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?);
                i += 2;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok().filter(|s| !s.contains('\0'))
}

pub fn pairs(q: &str) -> Option<Vec<(String, String)>> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((percent(k, true)?, percent(v, true)?))
        })
        .collect()
}

/// Reads with one deadline for the whole request, so that sending a byte now and then
/// does not keep a connection occupied.
struct Timed {
    s: TcpStream,
    until: Instant,
}
impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(b)
    }
}

enum Bad {
    /// Nothing can be answered: the other side is gone.
    Gone,
    Status(u16),
}
impl From<io::Error> for Bad {
    fn from(e: io::Error) -> Self {
        if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) { Bad::Status(408) } else { Bad::Gone }
    }
}

fn line(r: &mut BufReader<Timed>, budget: &mut usize) -> Result<String, Bad> {
    let mut v = Vec::new();
    r.by_ref().take(*budget as u64 + 1).read_until(b'\n', &mut v)?;
    if v.is_empty() {
        return Err(Bad::Gone);
    }
    if v.len() > *budget {
        return Err(Bad::Status(431));
    }
    *budget -= v.len();
    // A lone line feed is one of those things that readers disagree about.
    let v = v.strip_suffix(b"\r\n").ok_or(Bad::Status(400))?;
    if v.iter().any(|b| *b == b'\r' || *b == 0) {
        return Err(Bad::Status(400));
    }
    String::from_utf8(v.to_vec()).map_err(|_| Bad::Status(400))
}

/// Between chunks, anything too long is an error of form, not of size.
fn framing(l: Result<String, Bad>) -> Result<String, Bad> {
    l.map_err(|e| if let Bad::Status(431) = e { Bad::Status(400) } else { e })
}

fn read_request(r: &mut BufReader<Timed>, peer: IpAddr, l: &Limits) -> Result<Request, Bad> {
    let bad = Bad::Status(400);
    let mut budget = MAX_HEAD;
    let first = line(r, &mut budget)?;
    let [method, target, "HTTP/1.1"] = first.split(' ').collect::<Vec<_>>()[..] else { return Err(Bad::Status(400)) };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) || !target.starts_with('/') {
        return Err(bad);
    }
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let (Some(path), Some(query)) = (percent(path, false), pairs(q)) else { return Err(Bad::Status(400)) };
    let method = method.to_owned();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let h = line(r, &mut budget)?;
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').ok_or(Bad::Status(400))?;
        let token = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
        if k.is_empty() || !k.bytes().all(token) || headers.len() == MAX_HEADERS {
            return Err(Bad::Status(400));
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    let all = |n: &str| headers.iter().filter(|h| h.0 == n).map(|h| h.1.as_str()).collect::<Vec<_>>();
    if all("host").len() != 1 {
        return Err(bad);
    }
    let body = match (&all("transfer-encoding")[..], &all("content-length")[..]) {
        ([], []) => Vec::new(),
        ([], [n]) => {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad);
            }
            let n: usize = n.parse().map_err(|_| Bad::Status(413))?;
            if n > l.max_body {
                return Err(Bad::Status(413));
            }
            let mut b = Vec::with_capacity(n.min(1 << 20));
            if r.by_ref().take(n as u64).read_to_end(&mut b)? != n {
                return Err(Bad::Gone);
            }
            b
        }
        (["chunked"], []) => {
            let mut b = Vec::new();
            loop {
                let size = framing(line(r, &mut 64))?;
                if size.is_empty() || size.len() > 8 || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(Bad::Status(400));
                }
                let n = usize::from_str_radix(&size, 16).map_err(|_| Bad::Status(400))?;
                if b.len() + n > l.max_body {
                    return Err(Bad::Status(413));
                }
                if r.by_ref().take(n as u64).read_to_end(&mut b)? != n {
                    return Err(Bad::Gone);
                }
                if !framing(line(r, &mut 2))?.is_empty() {
                    return Err(Bad::Status(400));
                }
                if n == 0 {
                    break b;
                }
            }
        }
        _ => return Err(bad),
    };
    Ok(Request { method, path, query, headers, body, peer })
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        428 => "Precondition Required",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// Sends an answer. True if the connection can be used again.
fn write_response(s: &mut TcpStream, r: Response, keep: bool, head_only: bool) -> io::Result<bool> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
    for (k, v) in &r.headers {
        // No value may start a header of its own.
        let v: String = v.chars().filter(|c| !c.is_control()).collect();
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    if !r.headers.iter().any(|h| h.0 == "Cache-Control") {
        head.push_str("Cache-Control: no-store\r\n");
    }
    match r.body {
        Body::Bytes(b) => {
            head.push_str(&format!("Content-Length: {}\r\nConnection: {}\r\n\r\n", b.len(), if keep { "keep-alive" } else { "close" }));
            let mut out = head.into_bytes();
            if !head_only {
                out.extend_from_slice(&b);
            }
            s.write_all(&out)?;
            Ok(keep)
        }
        Body::Stream(f) => {
            s.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes())?;
            f(s)?;
            Ok(false)
        }
    }
}

struct Count(Arc<AtomicUsize>);
impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn connection(s: TcpStream, h: &dyn Handler, l: &Limits, stop: &AtomicBool) -> io::Result<()> {
    let peer = s.peer_addr()?.ip();
    s.set_nodelay(true)?;
    s.set_write_timeout(Some(l.write))?;
    let mut out = s.try_clone()?;
    let mut r = BufReader::new(Timed { s, until: Instant::now() });
    loop {
        r.get_mut().until = Instant::now() + l.read;
        let (resp, keep, head) = match read_request(&mut r, peer, l) {
            Ok(q) => {
                let keep = !q.header("connection").is_some_and(|c| c.eq_ignore_ascii_case("close")) && !stop.load(Ordering::Relaxed);
                let head = q.method == "HEAD";
                (h.handle(q), keep, head)
            }
            Err(Bad::Status(n)) => (Response::new(n, "text/plain", reason(n)), false, false),
            Err(Bad::Gone) => return Ok(()),
        };
        if !write_response(&mut out, resp, keep, head)? {
            return Ok(());
        }
    }
}

/// Serves until `stop` is set. Every connection has a thread of its own.
pub fn serve(l: &TcpListener, h: &Arc<dyn Handler>, limits: &Limits, stop: &Arc<AtomicBool>) -> io::Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    l.set_nonblocking(true)?;
    while !stop.load(Ordering::Relaxed) {
        let mut s = match l.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            // For example too many open files: wait for connections to end.
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        s.set_nonblocking(false)?;
        let count = Count(open.clone());
        if open.fetch_add(1, Ordering::Relaxed) >= limits.max_connections {
            let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = write_response(&mut s, Response::new(503, "text/plain", "busy").with("Retry-After", "2"), false, false);
            continue;
        }
        let (h, l, stop) = (h.clone(), limits.clone(), stop.clone());
        let started = std::thread::Builder::new().name("request".into()).spawn(move || {
            let _count = count;
            let _ = connection(s, h.as_ref(), &l, &stop);
        });
        drop(started);
    }
    // Let running requests finish.
    let until = Instant::now() + Duration::from_secs(10);
    while open.load(Ordering::Relaxed) > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}
