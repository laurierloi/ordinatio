//! A small safe wrapper around OpenSSL 3. Signatures, random numbers and encryption all
//! come from the system's libcrypto; this crate only passes them through.

use std::ffi::{c_char, c_int, c_long, c_uchar, c_void};
use std::fmt;
use std::ptr::{null, null_mut};

#[repr(C)]
struct Opaque([u8; 0]);

#[cfg_attr(all(feature = "static", not(windows)), link(name = "crypto", kind = "static"))]
#[cfg_attr(all(feature = "static", windows), link(name = "libcrypto", kind = "static"))]
#[cfg_attr(all(feature = "static", windows), link(name = "ws2_32"), link(name = "crypt32"), link(name = "advapi32"), link(name = "user32"))]
#[cfg_attr(all(not(feature = "static"), target_os = "linux"), link(name = "libcrypto.so.3", kind = "dylib", modifiers = "+verbatim"))]
#[cfg_attr(all(not(feature = "static"), not(target_os = "linux"), not(windows)), link(name = "crypto"))]
#[cfg_attr(all(not(feature = "static"), windows), link(name = "libcrypto"))]
unsafe extern "C" {
    fn RAND_bytes(buf: *mut c_uchar, n: c_int) -> c_int;
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
    fn CRYPTO_free(p: *mut c_void, file: *const c_char, line: c_int);
    fn ERR_clear_error();
    fn EVP_sha256() -> *const Opaque;
    fn HMAC(md: *const Opaque, key: *const c_void, n: c_int, d: *const c_uchar, len: usize, out: *mut c_uchar, out_len: *mut u32) -> *mut c_uchar;
    fn EVP_PKEY_Q_keygen(lib: *mut Opaque, q: *const c_char, kind: *const c_char, ...) -> *mut Opaque;
    fn EVP_PKEY_free(k: *mut Opaque);
    fn EVP_PKEY_get_base_id(k: *const Opaque) -> c_int;
    fn EVP_PKEY_get_bits(k: *const Opaque) -> c_int;
    fn i2d_PUBKEY(k: *const Opaque, out: *mut *mut c_uchar) -> c_int;
    fn d2i_PUBKEY(k: *mut *mut Opaque, p: *mut *const c_uchar, n: c_long) -> *mut Opaque;
    fn BIO_new(m: *const Opaque) -> *mut Opaque;
    fn BIO_s_mem() -> *const Opaque;
    fn BIO_new_mem_buf(p: *const c_void, n: c_int) -> *mut Opaque;
    fn BIO_ctrl(b: *mut Opaque, cmd: c_int, l: c_long, p: *mut c_void) -> c_long;
    fn BIO_free(b: *mut Opaque) -> c_int;
    fn PEM_read_bio_PrivateKey(b: *mut Opaque, k: *mut *mut Opaque, cb: *const c_void, u: *mut c_void) -> *mut Opaque;
    fn PEM_write_bio_PrivateKey(
        b: *mut Opaque,
        k: *const Opaque,
        enc: *const Opaque,
        pass: *const c_uchar,
        n: c_int,
        cb: *const c_void,
        u: *mut c_void,
    ) -> c_int;
    fn EVP_MD_CTX_new() -> *mut Opaque;
    fn EVP_MD_CTX_free(c: *mut Opaque);
    fn EVP_DigestSignInit(c: *mut Opaque, p: *mut *mut Opaque, md: *const Opaque, e: *mut Opaque, k: *mut Opaque) -> c_int;
    fn EVP_DigestSign(c: *mut Opaque, sig: *mut c_uchar, n: *mut usize, d: *const c_uchar, len: usize) -> c_int;
    fn EVP_DigestVerifyInit(c: *mut Opaque, p: *mut *mut Opaque, md: *const Opaque, e: *mut Opaque, k: *mut Opaque) -> c_int;
    fn EVP_DigestVerify(c: *mut Opaque, sig: *const c_uchar, n: usize, d: *const c_uchar, len: usize) -> c_int;
    fn EVP_aes_256_gcm() -> *const Opaque;
    fn EVP_CIPHER_CTX_new() -> *mut Opaque;
    fn EVP_CIPHER_CTX_free(c: *mut Opaque);
    fn EVP_CIPHER_CTX_ctrl(c: *mut Opaque, cmd: c_int, n: c_int, p: *mut c_void) -> c_int;
    fn EVP_CipherInit_ex(c: *mut Opaque, t: *const Opaque, e: *mut Opaque, key: *const c_uchar, iv: *const c_uchar, enc: c_int) -> c_int;
    fn EVP_CipherUpdate(c: *mut Opaque, out: *mut c_uchar, n: *mut c_int, d: *const c_uchar, len: c_int) -> c_int;
    fn EVP_CipherFinal_ex(c: *mut Opaque, out: *mut c_uchar, n: *mut c_int) -> c_int;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoError(&'static str);
impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for CryptoError {}
type Res<T> = Result<T, CryptoError>;

fn fail<T>(what: &'static str) -> Res<T> {
    // SAFETY: only clears this thread's error list.
    unsafe { ERR_clear_error() };
    Err(CryptoError(what))
}

/// Random bytes from the operating system's generator, for keys and tokens.
pub fn random<const N: usize>() -> Res<[u8; N]> {
    let mut b = [0; N];
    // SAFETY: the buffer has N bytes.
    if N > 1 << 20 || unsafe { RAND_bytes(b.as_mut_ptr(), N as c_int) } != 1 { fail("no random numbers are available") } else { Ok(b) }
}

/// Compares secrets without revealing where they differ.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    // SAFETY: both have the compared length.
    a.len() == b.len() && unsafe { CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) } == 0
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut n = 0;
    // SAFETY: SHA-256 writes 32 bytes; lengths belong to the slices.
    let r = unsafe { HMAC(EVP_sha256(), key.as_ptr().cast(), key.len() as c_int, data.as_ptr(), data.len(), out.as_mut_ptr(), &raw mut n) };
    assert!(!r.is_null() && n == 32, "libcrypto could not compute an HMAC");
    out
}

struct Bio(*mut Opaque);
impl Drop for Bio {
    fn drop(&mut self) {
        // SAFETY: freed once; null is accepted.
        unsafe { BIO_free(self.0) };
    }
}
struct Digest(*mut Opaque);
impl Drop for Digest {
    fn drop(&mut self) {
        // SAFETY: freed once; null is accepted.
        unsafe { EVP_MD_CTX_free(self.0) };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// RSA PKCS#1 v1.5 with SHA-256.
    Rs256,
    /// ECDSA on P-256 with SHA-256; signatures are `r || s`.
    Es256,
    Ed25519,
}

/// A public or private key.
pub struct Key {
    k: *mut Opaque,
    pub algorithm: Algorithm,
}
// SAFETY: OpenSSL keys are reference-counted and are not changed after creation.
unsafe impl Send for Key {}
// SAFETY: as above; signing and verifying use a context of their own.
unsafe impl Sync for Key {}
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: freed once.
        unsafe { EVP_PKEY_free(self.k) }
    }
}
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({:?})", self.algorithm)
    }
}

impl Key {
    /// Takes ownership of `k` and checks that it is a kind that may be used here.
    fn adopt(k: *mut Opaque) -> Res<Self> {
        if k.is_null() {
            return fail("this is not a usable key");
        }
        // SAFETY: `k` is a valid key.
        let (id, bits) = unsafe { (EVP_PKEY_get_base_id(k), EVP_PKEY_get_bits(k)) };
        let algorithm = match (id, bits) {
            (6, 2048..=8192) => Algorithm::Rs256,
            (408, 256) => Algorithm::Es256,
            (1087, _) => Algorithm::Ed25519,
            _ => {
                // SAFETY: not used any more.
                unsafe { EVP_PKEY_free(k) };
                return fail("only RSA from 2048 bits, P-256 and Ed25519 keys are accepted");
            }
        };
        Ok(Key { k, algorithm })
    }

    pub fn generate_es256() -> Res<Self> {
        // SAFETY: for "EC" the one further argument is the curve's name.
        Self::adopt(unsafe { EVP_PKEY_Q_keygen(null_mut(), null(), c"EC".as_ptr(), c"P-256".as_ptr()) })
    }
    pub fn generate_ed25519() -> Res<Self> {
        // SAFETY: "ED25519" takes no further argument.
        Self::adopt(unsafe { EVP_PKEY_Q_keygen(null_mut(), null(), c"ED25519".as_ptr()) })
    }

    pub fn from_private_pem(pem: &str) -> Res<Self> {
        // SAFETY: the buffer outlives the BIO. The callback is refused by giving an
        // empty password, so that an encrypted key fails instead of prompting.
        unsafe {
            let b = Bio(BIO_new_mem_buf(pem.as_ptr().cast(), pem.len() as c_int));
            Self::adopt(PEM_read_bio_PrivateKey(b.0, null_mut(), null(), c"".as_ptr().cast_mut().cast()))
        }
    }

    pub fn to_private_pem(&self) -> Res<String> {
        const INFO: c_int = 3;
        // SAFETY: the memory BIO owns the data that is copied here.
        unsafe {
            let b = Bio(BIO_new(BIO_s_mem()));
            if b.0.is_null() || PEM_write_bio_PrivateKey(b.0, self.k, null(), null(), 0, null(), null_mut()) != 1 {
                return fail("this key has no private part");
            }
            let mut p: *mut u8 = null_mut();
            let n = BIO_ctrl(b.0, INFO, 0, (&raw mut p).cast());
            Ok(String::from_utf8_lossy(std::slice::from_raw_parts(p, n.max(0) as usize)).into_owned())
        }
    }

    /// The public key in its standard form (SubjectPublicKeyInfo).
    pub fn public_der(&self) -> Res<Vec<u8>> {
        // SAFETY: with a null target, OpenSSL allocates the result, which is freed here.
        unsafe {
            let mut p: *mut c_uchar = null_mut();
            let n = i2d_PUBKEY(self.k, &raw mut p);
            if n <= 0 {
                return fail("the public key cannot be written");
            }
            let v = std::slice::from_raw_parts(p, n as usize).to_vec();
            CRYPTO_free(p.cast(), null(), 0);
            Ok(v)
        }
    }

    pub fn from_public_der(der: &[u8]) -> Res<Self> {
        let mut p = der.as_ptr();
        // SAFETY: the parser stays within the given length.
        let k = Self::adopt(unsafe { d2i_PUBKEY(null_mut(), &raw mut p, der.len() as c_long) })?;
        if p as usize != der.as_ptr() as usize + der.len() { fail("the key has extra bytes") } else { Ok(k) }
    }

    /// An RSA key from its two numbers, as in a JWK.
    pub fn from_rsa(n: &[u8], e: &[u8]) -> Res<Self> {
        let int = |b: &[u8]| {
            let b = &b[b.iter().take_while(|x| **x == 0).count()..];
            let mut v = if b.first().is_none_or(|x| x & 0x80 != 0) { vec![0] } else { vec![] };
            v.extend_from_slice(b);
            tlv(2, &v)
        };
        let numbers = tlv(0x30, &[int(n), int(e)].concat());
        // rsaEncryption, with NULL parameters
        let alg = tlv(0x30, &[&[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1][..], &[5, 0]].concat());
        Self::from_public_der(&tlv(0x30, &[alg, tlv(3, &[&[0][..], &numbers].concat())].concat()))
    }

    /// A P-256 key from its coordinates, as in a JWK. OpenSSL checks that it is on the curve.
    pub fn from_p256(x: &[u8], y: &[u8]) -> Res<Self> {
        if x.len() != 32 || y.len() != 32 {
            return fail("a P-256 coordinate has 32 bytes");
        }
        Self::from_public_der(&[P256_HEAD, &[4], x, y].concat())
    }

    pub fn from_ed25519(raw: &[u8]) -> Res<Self> {
        if raw.len() != 32 {
            return fail("an Ed25519 key has 32 bytes");
        }
        Self::from_public_der(&[&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0], raw].concat())
    }

    /// Coordinates of a P-256 key, for a JWK.
    pub fn p256_point(&self) -> Res<([u8; 32], [u8; 32])> {
        let d = self.public_der()?;
        match d.strip_prefix(P256_HEAD) {
            Some([4, xy @ ..]) if xy.len() == 64 => Ok((xy[..32].try_into().unwrap_or([0; 32]), xy[32..].try_into().unwrap_or([0; 32]))),
            _ => fail("this is not a P-256 key"),
        }
    }

    fn md(&self) -> *const Opaque {
        // SAFETY: returns a static object.
        if self.algorithm == Algorithm::Ed25519 { null() } else { unsafe { EVP_sha256() } }
    }

    pub fn sign(&self, data: &[u8]) -> Res<Vec<u8>> {
        // SAFETY: the first call reports the size that the second one may write.
        let sig = unsafe {
            let c = Digest(EVP_MD_CTX_new());
            let mut n = 0;
            if c.0.is_null()
                || EVP_DigestSignInit(c.0, null_mut(), self.md(), null_mut(), self.k) != 1
                || EVP_DigestSign(c.0, null_mut(), &raw mut n, data.as_ptr(), data.len()) != 1
            {
                return fail("signing failed");
            }
            let mut sig = vec![0; n];
            if EVP_DigestSign(c.0, sig.as_mut_ptr(), &raw mut n, data.as_ptr(), data.len()) != 1 {
                return fail("signing failed");
            }
            sig.truncate(n);
            sig
        };
        if self.algorithm == Algorithm::Es256 { raw_ecdsa(&sig).ok_or(CryptoError("signing failed")) } else { Ok(sig) }
    }

    pub fn verify(&self, data: &[u8], sig: &[u8]) -> bool {
        let der;
        let sig = if self.algorithm == Algorithm::Es256 {
            if sig.len() != 64 {
                return false;
            }
            let int = |b: &[u8]| {
                let b = &b[b.iter().take(31).take_while(|x| **x == 0).count()..];
                tlv(2, &if b[0] & 0x80 != 0 { [&[0], b].concat() } else { b.to_vec() })
            };
            der = tlv(0x30, &[int(&sig[..32]), int(&sig[32..])].concat());
            &der[..]
        } else {
            sig
        };
        // SAFETY: lengths belong to the slices.
        let ok = unsafe {
            let c = Digest(EVP_MD_CTX_new());
            !c.0.is_null()
                && EVP_DigestVerifyInit(c.0, null_mut(), self.md(), null_mut(), self.k) == 1
                && EVP_DigestVerify(c.0, sig.as_ptr(), sig.len(), data.as_ptr(), data.len()) == 1
        };
        if !ok {
            // SAFETY: only clears this thread's error list.
            unsafe { ERR_clear_error() };
        }
        ok
    }
}

/// Everything before the point in the standard form of a P-256 key.
const P256_HEAD: &[u8] = &[0x30, 0x59, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 3, 0x42, 0];

/// One DER element.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n @ 0..128 => v.push(n as u8),
        n => {
            let b: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|x| *x == 0).collect();
            v.push(0x80 | b.len() as u8);
            v.extend(b);
        }
    }
    v.extend_from_slice(body);
    v
}

/// `r || s` from OpenSSL's own DER output.
fn raw_ecdsa(der: &[u8]) -> Option<Vec<u8>> {
    let [0x30, _, rest @ ..] = der else { return None };
    let int = |b: &[u8]| -> Option<([u8; 32], usize)> {
        let [2, n, body @ ..] = b else { return None };
        let v = body.get(..usize::from(*n))?;
        let v = v.strip_prefix(&[0]).unwrap_or(v);
        let mut out = [0; 32];
        out.get_mut(32usize.checked_sub(v.len())?..)?.copy_from_slice(v);
        Some((out, 2 + usize::from(*n)))
    };
    let (r, n) = int(rest)?;
    let (s, _) = int(rest.get(n..)?)?;
    Some([r, s].concat())
}

const TAG: usize = 16;
const NONCE: usize = 12;

/// Encrypts with AES-256-GCM. `context` is protected against exchange, not hidden. The
/// result holds a random nonce, the text and a check value.
pub fn seal(key: &[u8; 32], context: &[u8], text: &[u8]) -> Res<Vec<u8>> {
    let nonce: [u8; NONCE] = random()?;
    let mut out = nonce.to_vec();
    out.extend(gcm(key, &nonce, context, text, None)?);
    Ok(out)
}

/// Decrypts what [`seal`] made. Fails if anything was changed.
pub fn open(key: &[u8; 32], context: &[u8], sealed: &[u8]) -> Res<Vec<u8>> {
    if sealed.len() < NONCE + TAG {
        return fail("the encrypted text is too short");
    }
    let (nonce, rest) = sealed.split_at(NONCE);
    let (body, tag) = rest.split_at(rest.len() - TAG);
    gcm(key, nonce, context, body, Some(tag))
}

fn gcm(key: &[u8; 32], nonce: &[u8], context: &[u8], input: &[u8], tag: Option<&[u8]>) -> Res<Vec<u8>> {
    const GET_TAG: c_int = 0x10;
    const SET_TAG: c_int = 0x11;
    struct C(*mut Opaque);
    impl Drop for C {
        fn drop(&mut self) {
            // SAFETY: freed once; null is accepted.
            unsafe { EVP_CIPHER_CTX_free(self.0) }
        }
    }
    if input.len() > c_int::MAX as usize - 32 || context.len() > 1 << 20 {
        return fail("the text is too long");
    }
    let mut out = vec![0; input.len() + TAG];
    let mut n = 0;
    let mut last = 0;
    // SAFETY: GCM writes exactly as many bytes as it reads, and the tag has 16.
    let ok = unsafe {
        let c = C(EVP_CIPHER_CTX_new());
        !c.0.is_null()
            && EVP_CipherInit_ex(c.0, EVP_aes_256_gcm(), null_mut(), key.as_ptr(), nonce.as_ptr(), c_int::from(tag.is_none())) == 1
            && EVP_CipherUpdate(c.0, null_mut(), &raw mut last, context.as_ptr(), context.len() as c_int) == 1
            && EVP_CipherUpdate(c.0, out.as_mut_ptr(), &raw mut n, input.as_ptr(), input.len() as c_int) == 1
            && tag.is_none_or(|t| EVP_CIPHER_CTX_ctrl(c.0, SET_TAG, TAG as c_int, t.as_ptr().cast_mut().cast()) == 1)
            && EVP_CipherFinal_ex(c.0, out.as_mut_ptr().add(input.len()), &raw mut last) == 1
            && (tag.is_some() || EVP_CIPHER_CTX_ctrl(c.0, GET_TAG, TAG as c_int, out.as_mut_ptr().add(input.len()).cast()) == 1)
    };
    if !ok || n as usize != input.len() {
        return fail("the encrypted text is damaged, or the key is wrong");
    }
    if tag.is_some() {
        out.truncate(input.len());
    }
    Ok(out)
}
