use ordinatio_core::Timestamp;
use ordinatio_core::sha256::sha256_hex;
use ordinatio_net::Request;
use ordinatio_objects::*;
use ordinatio_store::*;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

struct Fake {
    child: Child,
    url: String,
}
impl Fake {
    fn start() -> Fake {
        Fake::with("http", &[])
    }
    fn with(scheme: &str, tls: &[&Path]) -> Fake {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_s3.py");
        let mut child = Command::new("python3").arg(script).arg("0").args(tls).stdout(Stdio::piped()).spawn().unwrap();
        let mut l = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut l).unwrap();
        Fake { child, url: format!("{scheme}://127.0.0.1:{}", l.trim()) }
    }
    fn config(&self, prefix: &str) -> S3Config {
        S3Config {
            endpoint: self.url.clone(),
            region: "eu-test-1".into(),
            bucket: "docs".into(),
            prefix: prefix.into(),
            access_key: "TESTKEY".into(),
            secret_key: "test/secret+key".into(),
            session_token: None,
            ca_file: None,
        }
    }
}
impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn contract(b: &dyn BlobStore) {
    assert!(b.list().unwrap().is_empty());
    let texts: [&[u8]; 5] = [b"", b"a", b"text \xc3\xbc", &[0; 100_000], b"five"];
    let shas: Vec<String> = texts.iter().map(|t| b.put(t).unwrap()).collect();
    for (t, s) in texts.iter().zip(&shas) {
        assert_eq!(*s, sha256_hex(t));
        assert_eq!(b.put(t).unwrap(), *s, "storing twice is fine");
        assert!(b.has(s).unwrap() && b.get(s).unwrap().as_deref() == Some(*t));
    }
    let mut sorted = shas.clone();
    sorted.sort();
    assert_eq!(b.list().unwrap(), sorted);
    b.delete(&shas[1]).unwrap();
    b.delete(&shas[1]).unwrap();
    assert!(!b.has(&shas[1]).unwrap() && b.get(&shas[1]).unwrap().is_none() && b.list().unwrap().len() == 4);
    assert!(b.get("../../etc/passwd").is_err() && b.delete("x").is_err());
}

#[derive(Clone, Default)]
struct Table(Arc<Mutex<BTreeMap<String, String>>>);
impl KeyTable for Table {
    fn get(&self, s: &str) -> StoreResult<Option<String>> {
        Ok(self.0.lock().unwrap().get(s).cloned())
    }
    fn add(&self, s: &str, w: &str) -> StoreResult<String> {
        Ok(self.0.lock().unwrap().entry(s.into()).or_insert_with(|| w.into()).clone())
    }
    fn remove(&self, s: &str) -> StoreResult<()> {
        self.0.lock().unwrap().remove(s);
        Ok(())
    }
}

#[test]
fn s3_storage() {
    let f = Fake::start();
    contract(&Objects::plain(S3::new(f.config("")).unwrap()));
    contract(&Objects::plain(S3::new(f.config("team a/")).unwrap()));
    let mut c = f.config("x/");
    c.session_token = Some("abc/+=".into());
    contract(&Objects::plain(S3::new(c).unwrap()));

    let s = S3::new(f.config("y/")).unwrap();
    s.put("sha256/one", b"content").unwrap();
    let url = s.presigned("sha256/one", 60);
    assert_eq!(Request::new("GET", &url).send().unwrap().body, b"content");
    assert_eq!(Request::new("GET", url.replace("Expires=60", "Expires=61")).send().unwrap().status, 403);
    // Busy moments are waited out, longer trouble is reported.
    Request::new("GET", format!("{}/fail?n=2", f.url)).send().unwrap();
    assert!(s.has("sha256/one").unwrap());
    let mut bad = f.config("");
    bad.secret_key = "wrong".into();
    let e = S3::new(bad).unwrap().get("a").unwrap_err().to_string();
    assert!(e.contains("403 SignatureDoesNotMatch") && !e.contains("wrong"), "{e}");
    let mut open = f.config("");
    open.endpoint = "http://storage.example.com".into();
    assert!(S3::new(open).is_err(), "no unencrypted connection to other computers");
}

/// Storage of one's own, with a certificate that no authority signed.
#[test]
fn a_private_certificate() {
    let dir = std::env::temp_dir().join(format!("ord-objects-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let make = |name: &str| {
        let (cert, key) = (dir.join(format!("{name}.crt")), dir.join(format!("{name}.key")));
        let o = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=storage", "-days", "2"])
            .args(["-addext", "subjectAltName=IP:127.0.0.1", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output();
        o.is_ok_and(|o| o.status.success()).then_some((cert, key))
    };
    let (Some((cert, key)), Some((other, _))) = (make("good"), make("other")) else {
        eprintln!("skipped: no openssl program");
        return;
    };
    let f = Fake::with("https", &[&cert, &key]);
    let with = |ca: Option<&Path>| {
        let mut c = f.config("");
        c.ca_file = ca.map(|p| p.to_str().unwrap().to_owned());
        Objects::plain(S3::new(c).unwrap())
    };
    contract(&with(Some(&cert)));
    for ca in [None, Some(other.as_path())] {
        let e = with(ca).list().unwrap_err().to_string();
        assert!(e.to_lowercase().contains("certificate"), "{e}");
    }
    // The trust ends with the storage: other requests of the same program do not get it.
    assert!(Request::new("GET", &f.url).send().is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Amazon's published example for `GET /test.txt` with a presigned address.
#[test]
fn matches_amazons_example() {
    let c = S3Config {
        endpoint: "https://examplebucket.s3.amazonaws.com".into(),
        region: "us-east-1".into(),
        bucket: "test.txt".into(),
        prefix: String::new(),
        access_key: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
        ca_file: None,
    };
    // The example puts the bucket in the host name, so its path is `/test.txt` alone.
    let u = S3::at(c, || Timestamp::parse("2013-05-24T00:00:00.000Z").unwrap()).presigned("", 86400);
    assert!(u.starts_with("https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F2013"));
    assert!(u.ends_with("&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"), "{u}");
}

#[test]
fn encrypted_storage() {
    let dir = std::env::temp_dir().join(format!("ord-objects-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let old = InstanceKeys::new_line("k1").unwrap();
    let both = InstanceKeys::new_line("k2").unwrap() + &old;
    let table = Table::default();
    let make = |keys: &str| Objects::sealed(Folder(dir.clone()), InstanceKeys::parse(keys).unwrap(), Box::new(table.clone()));
    contract(&make(&old));
    let o = make(&old);
    let sha = o.put(b"very secret").unwrap();
    let on_disk = std::fs::read(dir.join("sha256").join(&sha[..2]).join(&sha)).unwrap();
    assert!(!on_disk.windows(6).any(|w| w == b"secret"));
    // Without the object's key, what is on the disk is useless.
    let kept = table.0.lock().unwrap().remove(&sha).unwrap();
    assert!(o.get(&sha).unwrap().is_none() && !o.has(&sha).unwrap());
    table.0.lock().unwrap().insert(sha.clone(), kept.clone());
    // A new instance key reads old objects, and can take them over.
    let new = make(&both);
    assert_eq!(new.get(&sha).unwrap().unwrap(), b"very secret");
    let keys = InstanceKeys::parse(&both).unwrap();
    let moved = keys.rewrap(&sha, &kept).unwrap().unwrap();
    assert!(moved.starts_with("k2:") && keys.rewrap(&sha, &moved).unwrap().is_none());
    table.0.lock().unwrap().insert(sha.clone(), moved);
    assert_eq!(new.get(&sha).unwrap().unwrap(), b"very secret");
    assert!(o.get(&sha).is_err(), "the old key alone is not enough any more");
    // An object cannot stand in for another one.
    let other = new.put(b"other").unwrap();
    std::fs::write(dir.join("sha256").join(&sha[..2]).join(&sha), std::fs::read(dir.join("sha256").join(&other[..2]).join(&other)).unwrap()).unwrap();
    assert!(new.get(&sha).is_err());
    for bad in ["", "k1", "k1 abc", "k1 AAAA\n"] {
        assert!(InstanceKeys::parse(bad).is_err());
    }
    assert!(InstanceKeys::parse(&(old.clone() + &old)).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
