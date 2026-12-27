use ordinatio_net::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// Answers one connection with fixed bytes and returns what it received.
fn once(answer: Vec<u8>, slow: bool) -> (String, std::thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/x?q=1", l.local_addr().unwrap());
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let mut got = Vec::new();
        let mut b = [0; 65536];
        while let Ok(n @ 1..) = s.read(&mut b) {
            got.extend_from_slice(&b[..n]);
        }
        for part in answer.chunks(if slow { 40 } else { usize::MAX }) {
            if s.write_all(part).is_err() {
                break;
            }
            if slow {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        got
    });
    (url, t)
}

#[test]
fn requests_and_answers() {
    let (url, t) = once(b"HTTP/1.1 201 Created\r\nX-One: a: b\r\nContent-Length: 5\r\n\r\nhello".to_vec(), false);
    let big = vec![b'z'; 3_000_000];
    let r = Request::new("PUT", url).header("Authorization", "Bearer t").body(&big).send().unwrap();
    assert_eq!((r.status, r.header("x-one"), &r.body[..]), (201, Some("a: b"), &b"hello"[..]));
    let got = t.join().unwrap();
    let head = String::from_utf8_lossy(&got[..300]).into_owned();
    assert!(head.starts_with("PUT /x?q=1 HTTP/1.1\r\n") && head.contains("Authorization: Bearer t\r\n") && head.contains("Content-Length: 3000000"), "{head}");
    assert!(got.ends_with(&big[..1000]));
}

#[test]
fn streams_can_be_stopped() {
    let body: String = (0..50).map(|i| format!("data: {i:030}\n")).collect();
    let (url, t) = once(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes(), true);
    let mut n = 0;
    let start = Instant::now();
    let r = Request::new("GET", url).timeout(None).stream(&mut |_| {
        n += 1;
        n < 3
    });
    assert!(r.unwrap().status == 200 && n == 3 && start.elapsed() < Duration::from_secs(3));
    t.join().unwrap();
}

#[test]
fn unsafe_requests_are_refused() {
    for u in ["http://example.com/", "http://127.0.0.1.evil.com/", "file:///etc/passwd", "ftp://x/", "http://localhost@evil.com/", "https://a b/", "x"] {
        assert!(!is_safe_url(u), "{u}");
        assert!(Request::new("GET", u).send().is_err());
    }
    for u in ["https://example.com/a", "http://localhost:80/a", "http://127.0.0.1", "http://[::1]:9/a"] {
        assert!(is_safe_url(u), "{u}");
    }
    assert!(Request::new("GET", "https://example.com").header("A", "b\r\nC: d").send().is_err());
    let e = Request::new("GET", "http://127.0.0.1:1/").send().unwrap_err();
    assert!(e.unsent && e.message.starts_with("127.0.0.1:1"), "{e:?}");
    let (url, _t) = once(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".iter().copied().chain([0; 100]).collect(), false);
    assert!(Request::new("GET", url).limit(50).send().unwrap_err().message.contains("larger"));
    assert_eq!(encode("a b/ü~"), "a%20b%2F%C3%BC~");
}
