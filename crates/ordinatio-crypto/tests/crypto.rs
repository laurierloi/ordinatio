//! Checked against published test vectors and against the `openssl` program.
use ordinatio_crypto::*;
use std::fs;
use std::process::Command;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn published_vectors() {
    // RFC 4231, case 2
    assert_eq!(hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(), hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    // RFC 8032, test 2
    let k = Key::from_ed25519(&hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")).unwrap();
    let sig = hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    assert!(k.verify(&[0x72], &sig) && !k.verify(&[0x73], &sig));
    // RFC 7515, appendix A.3: an ES256 token
    let b64 = |s: &str| {
        let a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut out, mut acc, mut n) = (vec![], 0u32, 0);
        for c in s.bytes() {
            acc = acc << 6 | a.iter().position(|x| *x == c).unwrap() as u32;
            n += 6;
            if n >= 8 {
                n -= 8;
                out.push((acc >> n) as u8);
            }
        }
        out
    };
    let k = Key::from_p256(&b64("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"), &b64("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")).unwrap();
    let text = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    let sig = b64("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q");
    assert!(k.verify(text, &sig));
    assert!(Key::from_p256(&[1; 32], &[2; 32]).is_err(), "a point off the curve is refused");
}

#[test]
fn keys_sign_and_travel() {
    for k in [Key::generate_es256().unwrap(), Key::generate_ed25519().unwrap()] {
        let back = Key::from_private_pem(&k.to_private_pem().unwrap()).unwrap();
        let public = Key::from_public_der(&k.public_der().unwrap()).unwrap();
        for i in 0..300u32 {
            let m = i.to_be_bytes();
            let mut s = back.sign(&m).unwrap();
            assert_eq!(s.len(), 64);
            assert!(public.verify(&m, &s) && !public.verify(b"other", &s));
            s[(i % 64) as usize] ^= 1;
            assert!(!public.verify(&m, &s));
        }
        assert!(!public.verify(b"x", &[]) && !public.verify(b"x", &[0; 64]) && !public.verify(b"x", &[0; 65]));
        assert!(public.to_private_pem().is_err() || public.sign(b"x").is_err(), "a public key cannot sign");
    }
    let k = Key::generate_es256().unwrap();
    let (x, y) = k.p256_point().unwrap();
    assert!(Key::from_p256(&x, &y).unwrap().verify(b"m", &k.sign(b"m").unwrap()));
    assert!(Key::from_private_pem("nonsense").is_err());
}

/// The other side is OpenSSL's own program, so both the numbers and the formats agree.
#[test]
fn agrees_with_the_openssl_program() {
    let d = std::env::temp_dir().join(format!("ord-crypto-{}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    let run = |a: &[&str]| {
        let o = Command::new("openssl").args(a).current_dir(&d).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o.stdout
    };
    fs::write(d.join("m"), "message").unwrap();
    run(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "rsa.pem"]);
    run(&["dgst", "-sha256", "-sign", "rsa.pem", "-out", "sig", "m"]);
    let out = String::from_utf8(run(&["rsa", "-in", "rsa.pem", "-noout", "-modulus"])).unwrap();
    let n = hex(out.trim().strip_prefix("Modulus=").unwrap());
    let sig = fs::read(d.join("sig")).unwrap();
    let k = Key::from_rsa(&n, &[1, 0, 1]).unwrap();
    assert!(k.algorithm == Algorithm::Rs256 && k.verify(b"message", &sig) && !k.verify(b"massage", &sig));
    run(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "weak.pem"]);
    assert!(Key::from_private_pem(&fs::read_to_string(d.join("weak.pem")).unwrap()).is_err(), "short keys are refused");
    run(&["genpkey", "-algorithm", "RSA", "-aes256", "-pass", "pass:x", "-out", "locked.pem"]);
    assert!(Key::from_private_pem(&fs::read_to_string(d.join("locked.pem")).unwrap()).is_err());
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn encryption_notices_changes() {
    let key: [u8; 32] = random().unwrap();
    for n in [0, 1, 15, 16, 17, 5000] {
        let text = vec![7; n];
        let s = seal(&key, b"name", &text).unwrap();
        assert_ne!(s, seal(&key, b"name", &text).unwrap(), "each use has its own nonce");
        assert_eq!(open(&key, b"name", &s).unwrap(), text);
        assert!(open(&key, b"other", &s).is_err() && open(&random().unwrap(), b"name", &s).is_err());
        for i in 0..s.len().min(60) {
            let mut x = s.clone();
            x[i] ^= 1;
            assert!(open(&key, b"name", &x).is_err());
        }
        assert!(open(&key, b"name", &s[..s.len() - 1]).is_err());
    }
    assert!(open(&key, b"", &[]).is_err());
    // NIST GCM test case 16 (256-bit key, with context)
    let k: [u8; 32] = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308").try_into().unwrap();
    let sealed = hex(
        "cafebabefacedbaddecaf888522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b",
    );
    let text = open(&k, &hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"), &sealed).unwrap();
    assert!(text.starts_with(&hex("d9313225f88406e5a55909c5aff5269a")) && text.len() == 60);
    assert!(same(b"abc", b"abc") && !same(b"abc", b"abd") && !same(b"abc", b"ab"));
}
