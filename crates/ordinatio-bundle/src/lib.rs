//! One file that holds many: a tar archive, compressed with Zstandard, with a list of its
//! contents and an optional Ed25519 signature over that list.
//!
//! The same contents give the same archive. Nothing in it says who made it or when.

use ordinatio_core::json::Json;
use ordinatio_core::{base64, sha256::sha256_hex};
use ordinatio_crypto::Key;
use std::ffi::{c_int, c_void};
use std::fmt;

mod zstd {
    use super::{Error, Res, c_int, c_void};

    #[repr(C)]
    struct Opaque([u8; 0]);
    #[repr(C)]
    struct InBuffer {
        src: *const c_void,
        size: usize,
        pos: usize,
    }
    #[repr(C)]
    struct OutBuffer {
        dst: *mut c_void,
        size: usize,
        pos: usize,
    }

    #[cfg_attr(feature = "static", link(name = "zstd", kind = "static"))]
    #[cfg_attr(all(not(feature = "static"), target_os = "linux"), link(name = "libzstd.so.1", kind = "dylib", modifiers = "+verbatim"))]
    #[cfg_attr(all(not(feature = "static"), not(target_os = "linux")), link(name = "zstd"))]
    unsafe extern "C" {
        fn ZSTD_compressBound(n: usize) -> usize;
        fn ZSTD_compress(dst: *mut c_void, cap: usize, src: *const c_void, n: usize, level: c_int) -> usize;
        fn ZSTD_isError(code: usize) -> u32;
        fn ZSTD_createDStream() -> *mut Opaque;
        fn ZSTD_freeDStream(s: *mut Opaque) -> usize;
        fn ZSTD_decompressStream(s: *mut Opaque, out: *mut OutBuffer, i: *mut InBuffer) -> usize;
    }

    pub fn pack(data: &[u8]) -> Res<Vec<u8>> {
        // SAFETY: the output buffer has the size that the library asks for.
        unsafe {
            let mut out = vec![0u8; ZSTD_compressBound(data.len())];
            let n = ZSTD_compress(out.as_mut_ptr().cast(), out.len(), data.as_ptr().cast(), data.len(), 19);
            if ZSTD_isError(n) != 0 {
                return Err(Error("it cannot be compressed".into()));
            }
            out.truncate(n);
            Ok(out)
        }
    }

    struct Stream(*mut Opaque);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: made by ZSTD_createDStream and freed once. Null is allowed.
            unsafe { ZSTD_freeDStream(self.0) };
        }
    }

    /// Stops as soon as the result would be longer than `max`.
    pub fn unpack(data: &[u8], max: usize) -> Res<Vec<u8>> {
        // SAFETY: both buffers live through the call, and `pos` never exceeds `size`.
        unsafe {
            let s = Stream(ZSTD_createDStream());
            if s.0.is_null() {
                return Err(Error("there is not enough memory".into()));
            }
            let mut input = InBuffer { src: data.as_ptr().cast(), size: data.len(), pos: 0 };
            let (mut out, mut part) = (Vec::new(), vec![0u8; 1 << 17]);
            loop {
                let mut o = OutBuffer { dst: part.as_mut_ptr().cast(), size: part.len(), pos: 0 };
                let before = input.pos;
                let left = ZSTD_decompressStream(s.0, &raw mut o, &raw mut input);
                if ZSTD_isError(left) != 0 {
                    return Err(Error("its compression is damaged".into()));
                }
                if out.len() + o.pos > max {
                    return Err(Error(format!("it is larger than {max} bytes")));
                }
                out.extend_from_slice(&part[..o.pos]);
                if left == 0 {
                    return if input.pos == input.size { Ok(out) } else { Err(Error("something follows its end".into())) };
                }
                if o.pos == 0 && input.pos == before {
                    return Err(Error("its end is missing".into()));
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
type Res<T> = Result<T, Error>;

const LIST: &str = "manifest.json";
const SIGNATURE: &str = "signature.json";
const FILES: &str = "documents/";
/// Keeps a signature for a bundle from passing as one for something else.
const PURPOSE: &[u8] = b"ordinatio transfer bundle v1\n";

fn header(name: &str, size: usize, kind: u8, out: &mut Vec<u8>) {
    let mut h = [0u8; 512];
    let mut put = |at: usize, b: &[u8]| h[at..at + b.len()].copy_from_slice(b);
    put(0, &name.as_bytes()[..name.len().min(100)]);
    put(100, b"0000644\0");
    put(108, b"0000000\0");
    put(116, b"0000000\0");
    put(124, format!("{size:011o}\0").as_bytes());
    put(136, b"00000000000\0");
    put(148, b"        ");
    put(156, &[kind]);
    put(257, b"ustar\x0000");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.extend_from_slice(&h);
}

fn fill(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(512), 0);
}

fn add(name: &str, data: &[u8], out: &mut Vec<u8>) {
    if name.len() > 100 || !name.is_ascii() {
        // The length of a record counts its own digits.
        let rest = format!(" path={name}\n");
        let mut n = rest.len() + 1;
        while n != rest.len() + n.to_string().len() {
            n = rest.len() + n.to_string().len();
        }
        let r = format!("{n}{rest}");
        header("pax", r.len(), b'x', out);
        out.extend_from_slice(r.as_bytes());
        fill(out);
    }
    let short: String = name.chars().filter(char::is_ascii).take(100).collect();
    header(&short, data.len(), b'0', out);
    out.extend_from_slice(data);
    fill(out);
}

fn read_tar(t: &[u8]) -> Res<Vec<(String, Vec<u8>)>> {
    let bad = |w: &str| Error(format!("its archive is damaged: {w}"));
    let mut out: Vec<(String, Vec<u8>)> = vec![];
    let (mut at, mut long) = (0, None);
    loop {
        let h = t.get(at..at + 512).ok_or_else(|| bad("the end is missing"))?;
        if h.iter().all(|b| *b == 0) {
            return if t[at..].iter().all(|b| *b == 0) { Ok(out) } else { Err(bad("something follows its end")) };
        }
        let number = |r: std::ops::Range<usize>| {
            let s = std::str::from_utf8(&h[r]).ok()?.trim_matches(['\0', ' ']);
            usize::from_str_radix(s, 8).ok()
        };
        let sum: usize = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { usize::from(*b) }).sum();
        let size = number(124..136).filter(|_| number(148..156) == Some(sum)).ok_or_else(|| bad("a header is wrong"))?;
        let data = at.checked_add(512).and_then(|s| t.get(s..s.checked_add(size)?)).ok_or_else(|| bad("a file is cut off"))?;
        at += 512 + size.next_multiple_of(512);
        let name = || {
            let n = h[..100].split(|b| *b == 0).next().unwrap_or(&[]);
            String::from_utf8(n.to_vec()).map_err(|_| bad("a name is not text"))
        };
        match h[156] {
            b'x' => {
                let r = std::str::from_utf8(data).map_err(|_| bad("a name is not text"))?;
                long = Some(r.strip_suffix('\n').and_then(|r| r.split_once(" path=")).map(|x| x.1.to_owned()).ok_or_else(|| bad("an unknown entry"))?);
            }
            b'0' => {
                let n = match long.take() {
                    Some(n) => n,
                    None => name()?,
                };
                if out.iter().any(|x| x.0 == n) {
                    return Err(bad("a file is there twice"));
                }
                out.push((n, data.to_vec()));
            }
            // Links, devices and folders have no place in a bundle.
            _ => return Err(bad("an unknown entry")),
        }
    }
}

fn name_of(key: &Key) -> Res<String> {
    let der = key.public_der().map_err(|e| Error(e.to_string()))?;
    Ok(format!("ed25519:{}", base64::encode(&der)))
}

/// The public half of a key, as people exchange it.
pub fn public_name(pem: &str) -> Res<String> {
    name_of(&Key::from_private_pem(pem).map_err(|_| Error("the key cannot be read".into()))?)
}

/// A new private key as PEM text.
pub fn new_key() -> Res<String> {
    Key::generate_ed25519().and_then(|k| k.to_private_pem()).map_err(|e| Error(e.to_string()))
}

/// `list` is JSON text. `files` keep their order.
pub fn write(list: &str, files: &[(String, Vec<u8>)], key_pem: Option<&str>) -> Res<Vec<u8>> {
    let mut t = Vec::new();
    add(LIST, list.as_bytes(), &mut t);
    if let Some(pem) = key_pem {
        let k = Key::from_private_pem(pem).map_err(|_| Error("the key cannot be read".into()))?;
        let sig = k.sign(&[PURPOSE, list.as_bytes()].concat()).map_err(|e| Error(e.to_string()))?;
        let j = Json::Obj(vec![("key".into(), Json::Str(name_of(&k)?)), ("signature".into(), Json::Str(base64::encode(&sig)))]);
        add(SIGNATURE, format!("{j}\n").as_bytes(), &mut t);
    }
    for (n, b) in files {
        add(&format!("{FILES}{n}"), b, &mut t);
    }
    t.resize(t.len() + 1024, 0);
    zstd::pack(&t)
}

#[derive(Debug)]
pub struct Opened {
    pub list: String,
    pub files: Vec<(String, Vec<u8>)>,
    /// The public key whose signature was checked and is right.
    pub signed_by: Option<String>,
}

/// Opens a bundle. A signature that is there must be right. Whoever calls this compares
/// the files with the list.
pub fn read(data: &[u8], max: usize) -> Res<Opened> {
    let mut all = read_tar(&zstd::unpack(data, max)?)?;
    if all.first().is_none_or(|f| f.0 != LIST) {
        return Err(Error("its list is missing".into()));
    }
    let list = String::from_utf8(all.remove(0).1).map_err(|_| Error("its list is not text".into()))?;
    let mut signed_by = None;
    if all.first().is_some_and(|f| f.0 == SIGNATURE) {
        let wrong = || Error("its signature is wrong".into());
        let j = Json::parse(&String::from_utf8_lossy(&all.remove(0).1)).map_err(|_| wrong())?;
        let get = |k: &str| j.get(k).and_then(Json::as_str).unwrap_or("");
        let der = get("key").strip_prefix("ed25519:").and_then(base64::decode).ok_or_else(wrong)?;
        let k = Key::from_public_der(&der).map_err(|_| wrong())?;
        // The name says which kind of key it is, so the key must be of that kind.
        let sig = base64::decode(get("signature")).ok_or_else(wrong)?;
        if k.algorithm != ordinatio_crypto::Algorithm::Ed25519 || !k.verify(&[PURPOSE, list.as_bytes()].concat(), &sig) {
            return Err(wrong());
        }
        signed_by = Some(name_of(&k)?);
    }
    let files = all.into_iter().map(|(n, b)| match n.strip_prefix(FILES) {
        Some(p) => Ok((p.to_owned(), b)),
        None => Err(Error(format!("`{n}` does not belong in it"))),
    });
    Ok(Opened { list, files: files.collect::<Res<_>>()?, signed_by })
}

/// A short form of a public key that people can compare.
pub fn fingerprint(public: &str) -> String {
    sha256_hex(public.as_bytes()).as_bytes()[..16].chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-")
}
