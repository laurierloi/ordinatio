//! Limits and odd input (T4-08), without a database where possible.
mod common;
use common::*;
use ordinatio_core::json::{Json, JsonCodec};

use ordinatio_protocol::*;
use ordinatio_server::http::*;
use ordinatio_server::run::{Settings, Storage};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct Echo;
impl Handler for Echo {
    fn handle(&self, r: Request) -> Response {
        match r.path.as_str() {
            "/flood" => Response {
                status: 200,
                headers: vec![],
                body: Body::Stream(Box::new(|w| {
                    let b = [b'x'; 65536];
                    loop {
                        w.write_all(&b)?;
                    }
                })),
            },
            _ => Response::new(200, "text/plain", format!("{} {} {:?} {}", r.method, r.path, r.query, r.body.len())).with("X-Test", "a\r\nInjected: b"),
        }
    }
}

fn start(l: Limits) -> (String, Arc<AtomicBool>) {
    let s = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = s.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let (h, st): (Arc<dyn Handler>, _) = (Arc::new(Echo), stop.clone());
    std::thread::spawn(move || serve(&s, &h, &l, &st));
    (at, stop)
}

fn raw(at: &str, b: &[u8]) -> String {
    let mut c = TcpStream::connect(at).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = c.write_all(b);
    let _ = c.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn requests_are_read_strictly() {
    let (at, stop) = start(Limits { max_body: 1000, ..http_limits() });
    let ok = raw(&at, b"POST /a%20b?x=1&y=%C3%BC+z HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabcGET /two HTTP/1.1\r\nhost: h\r\n\r\n");
    assert!(ok.contains("POST /a b [(\"x\", \"1\"), (\"y\", \"ü z\")] 3") && ok.contains("GET /two [] 0"), "{ok}");
    assert!(ok.contains("X-Test: aInjected: b\r\n"), "no header can be smuggled into an answer");
    let ok = raw(&at, b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nA\r\n0123456789\r\n0\r\n\r\n");
    assert!(ok.contains("POST / [] 13"), "{ok}");
    let head = raw(&at, b"HEAD /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
    assert!(head.contains("Content-Length:") && head.ends_with("\r\n\r\n"));
    let long = format!("GET / HTTP/1.1\r\nHost: h\r\nX: {}\r\n\r\n", "a".repeat(40_000));
    let many = format!("GET / HTTP/1.1\r\nHost: h\r\n{}\r\n", "X: a\r\n".repeat(200));
    for (want, text) in [
        ("400", "GET / HTTP/1.0\r\nHost: h\r\n\r\n"),
        ("400", "GET / HTTP/1.1\r\n\r\n"),
        ("400", "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
        ("400", "GET / HTTP/1.1\nHost: h\n\n"),
        ("400", "GET  / HTTP/1.1\r\nHost: h\r\n\r\n"),
        ("400", "GET http://x/ HTTP/1.1\r\nHost: h\r\n\r\n"),
        ("400", "GET /%zz HTTP/1.1\r\nHost: h\r\n\r\n"),
        ("400", "GET /%00 HTTP/1.1\r\nHost: h\r\n\r\n"),
        ("400", "GET / HTTP/1.1\r\nHost: h\r\nBad Name: x\r\n\r\n"),
        ("400", "GET / HTTP/1.1\r\nHost: h\r\nContent-Length : 3\r\n\r\nabc"),
        ("400", "GET / HTTP/1.1\r\nHost: h\r\n folded: x\r\n\r\n"),
        // Two ways to say how long the body is: a classic for request smuggling.
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd"),
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +3\r\n\r\nabc"),
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"),
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0x3\r\nabc\r\n0\r\n\r\n"),
        ("400", "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n"),
        ("413", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1001\r\n\r\n"),
        ("413", "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 99999999999999999999999\r\n\r\n"),
        ("413", "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3E9\r\n"),
        ("431", &long),
        ("400", &many),
    ] {
        let r = raw(&at, text.as_bytes());
        assert!(r.starts_with(&format!("HTTP/1.1 {want} ")), "{:?} gave {r}", &text[..text.len().min(90)]);
        assert_eq!(r.matches("HTTP/1.1").count(), 1, "the connection ends");
    }
    // Any bytes at all: never a crash, never more than one answer to garbage.
    let mut x = 88172645463325252u64;
    for _ in 0..400 {
        let mut b = b"POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Type: a\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
        for _ in 0..3 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let i = (x % b.len() as u64) as usize;
            b[i] = (x >> 32) as u8;
        }
        raw(&at, &b);
    }
    assert!(raw(&at, b"GET /alive HTTP/1.1\r\nHost: h\r\n\r\n").contains("/alive"));
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn slow_and_many_clients_are_limited() {
    let (at, stop) = start(Limits { max_connections: 3, max_body: 1000, read: Duration::from_millis(400), write: Duration::from_millis(400) });
    // One byte now and then does not keep a connection open.
    let begin = Instant::now();
    let mut c = TcpStream::connect(&at).unwrap();
    // Now, because macOS refuses it once the server has closed the connection.
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut answer = Vec::new();
    for b in b"GET / HTTP/1.1\r\nHost: hhhhhhhhhhhhhhhhhhhhhhhhhhhh" {
        if c.write_all(&[*b]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
        if begin.elapsed() > Duration::from_millis(700) {
            break;
        }
    }
    let _ = c.read_to_end(&mut answer);
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 408"));
    // Whoever does not read is cut off, and the place becomes free again.
    let mut deaf: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(&at).unwrap()).collect();
    for d in &mut deaf {
        d.write_all(b"GET /flood HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
    }
    std::thread::sleep(Duration::from_millis(100));
    assert!(raw(&at, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").starts_with("HTTP/1.1 503"));
    std::thread::sleep(Duration::from_millis(900));
    assert!(raw(&at, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").starts_with("HTTP/1.1 200"));
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn settings_refuse_unsafe_choices() {
    let base = "public_url = \"https://x.example\"\nconfig = \"c\"\ndata = \"d\"\n";
    let rest = "[database]\nruntime = \"a\"\nmaintenance = \"b\"\nauth = \"env:AUTH\"\n[storage]\nkind = \"folder\"\npath = \"o\"\n";
    let p = |t: &str| Settings::parse(t, Path::new("/srv"), &|n| (n == "AUTH").then(|| "from env".into()));
    let s = p(&format!("{base}{rest}")).unwrap();
    assert_eq!((s.auth.as_str(), s.config.to_str(), s.listen.as_str()), ("from env", Some("/srv/c"), "127.0.0.1:8420"));
    let bad = |t: &str, why: &str| {
        let e = p(t).unwrap_err();
        assert!(e.contains(why), "{e}");
    };
    bad(&format!("listen = \"0.0.0.0:80\"\n{base}{rest}"), "no TLS");
    assert!(p(&format!("listen = \"0.0.0.0:80\"\nbehind_tls_proxy = true\n{base}{rest}")).is_ok());
    bad(&format!("{base}{rest}").replace("https://x", "http://x"), "https");
    bad(&format!("{base}{rest}").replace("env:AUTH", "env:NOPE"), "NOPE");
    let s3 = "kind = \"s3\"\nendpoint = \"https://o\"\nregion = \"r\"\nbucket = \"b\"\naccess_key = \"k\"\nsecret_key = \"s\"\nca_file = \"o.crt\"";
    let s = p(&format!("{base}{rest}").replace("kind = \"folder\"\npath = \"o\"", s3)).unwrap();
    assert!(matches!(&s.storage, Storage::S3(c) if c.ca_file.as_deref() == Some("/srv/o.crt")));
    bad(&format!("typo = 1\n{base}{rest}"), "`typo` is not a known setting");
}

/// The rate limit, and the counters that show it.
#[test]
fn busy_callers_wait() {
    let port = free_port();
    let Some(mut w) = World::start(false, &format!("metrics_listen = \"127.0.0.1:{port}\"\n")) else { return };
    let get = |p: &str| ordinatio_net::Request::new("GET", format!("{}{p}", w.url)).send().unwrap();
    assert_eq!((get("/healthz").status, get("/readyz").status, get("/v1/me").status), (200, 200, 401));
    let mut last = get("/v1/me");
    for _ in 0..60 {
        last = get("/v1/me");
    }
    assert!(last.status == 429 && last.header("retry-after").is_some());
    assert_eq!(get("/healthz").status, 200, "health checks are never refused");
    let m = ordinatio_net::Request::new("GET", format!("http://127.0.0.1:{port}/metrics")).send().unwrap();
    let m = String::from_utf8(m.body).unwrap();
    assert!(m.contains("ordinatio_requests_total{route=\"other\",status=\"429\"}") && m.contains("ordinatio_event_streams 0"), "{m}");
    assert_eq!(get("/metrics").status, 429, "not on the public side");
    w.tokens.get_mut().unwrap().clear();
}

/// NFR-01 and T4-08: a slice of 1,000 files, over HTTP.
#[test]
fn a_thousand_files() {
    let Some(w) = World::start(false, "") else { return };
    let me = w.as_(&["user:me"]);
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..4 {
            let w = &w;
            s.spawn(move || {
                for i in 0..250 {
                    w.save(&["user:me"], &format!("work/n{t}/{i}.md"), &format!("---\nvisibility: shared\n---\n# Note {t} {i}\ntext\n"));
                }
            });
        }
    });
    println!("1000 saves in {:?}", start.elapsed());
    let q = SliceManifestRequest { slice_id: String::new(), budget: None, index_mode: None }.to_json();
    let mut best = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let m = SliceManifest::from_json(&me.post("/v1/slices/work/manifest", &q).unwrap()).unwrap();
        best = best.min(start.elapsed());
        assert_eq!(m.entries.len(), 1000);
    }
    println!("manifest of 1000 files: {best:?}");
    assert!(best < Duration::from_millis(250), "{best:?}");
    let _ = Json::Null;
}

/// The settings that come with the containers are ones that this server accepts.
#[test]
fn the_example_settings_are_valid() {
    let f = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/server.toml");
    let run = |n: usize| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_ordinatio-server"));
        for v in ["ORD_DB_RUNTIME", "ORD_DB_MAINTENANCE", "ORD_DB_AUTH", "S3_ENDPOINT", "S3_ACCESS_KEY", "S3_SECRET_KEY"].iter().take(n) {
            c.env(v, "http://127.0.0.1:1");
        }
        let o = c.args(["--settings", f, "keys", "prune"]).output().unwrap();
        String::from_utf8(o.stderr).unwrap()
    };
    // It gets as far as the signing keys, which do not exist here.
    assert!(run(6).contains("/data/keys"), "{}", run(6));
    assert!(run(5).contains("S3_SECRET_KEY"), "{}", run(5));
}
