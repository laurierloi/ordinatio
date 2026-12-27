use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::nfc::nfc;
use ordinatio_core::sha256::{Sha256, sha256_hex};
use ordinatio_core::uri::{AliasError, resolve_alias};
use ordinatio_core::*;

/// Small deterministic generator, so failures reproduce.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn sha256_known_vectors_and_chunking() {
    assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(sha256_hex(&vec![b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    for cut in 0..data.len() {
        let mut h = Sha256::new();
        h.update(&data[..cut]);
        h.update(&data[cut..]);
        assert_eq!(h.finish_hex(), sha256_hex(&data));
    }
}

#[test]
fn nfc_matches_reference_vectors() {
    // Each line: input code points ; expected code points (from Python unicodedata).
    let dec = |s: &str| -> String { s.split(' ').map(|h| char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap()).collect() };
    let mut n = 0;
    for line in include_str!("nfc_vectors.txt").lines() {
        let (a, b) = line.split_once(';').unwrap();
        assert_eq!(nfc(&dec(a)), dec(b), "{a}");
        n += 1;
    }
    assert!(n > 1000);
}

#[test]
fn uri_round_trip_and_rejects() {
    let s = "scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1";
    let u = Uri::parse(s).unwrap();
    assert_eq!(u.to_string(), s);
    assert_eq!(u.relocated("personal", "skill").unwrap().ulid(), u.ulid());
    for bad in [
        "scr://Acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1",
        "scr://acme/task/01jgy8x9k2m4n5p6q7r8s9t0v1",
        "scr://acme/task/81JGY8X9K2M4N5P6Q7R8S9T0V1",
        "scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0VU",
        "scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1/x",
        "scr:///task/01JGY8X9K2M4N5P6Q7R8S9T0V1",
        "scr://acme/task/ééééééééééééé",
        "scr://acme/task",
    ] {
        assert!(Uri::parse(bad).is_none(), "{bad}");
    }
    let a = Ulid::from_parts(1, u128::MAX);
    assert!(a < Ulid::from_parts(2, 0));
    assert_eq!(Ulid::parse(&a.to_string()), Some(a));
}

#[test]
fn alias_resolution_flattens_and_detects_cycles() {
    let u = |n| Uri::new("d", "t", Ulid::from_parts(n, 0)).unwrap();
    let chain = |max: u64| move |x: &Uri| (0..max).find(|&i| *x == u(i)).map(|i| u(i + 1));
    assert_eq!(resolve_alias(&u(0), chain(4)), Ok(u(4)));
    assert_eq!(resolve_alias(&u(0), chain(5)), Err(AliasError::TooManyHops));
    let cyc = |x: &Uri| Some(if *x == u(0) { u(1) } else { u(0) });
    assert_eq!(resolve_alias(&u(0), cyc), Err(AliasError::Cycle));
}

#[test]
fn paths_from_the_spec() {
    let v = |p: &str| PathValidator::validate("acme", p);
    for ok in ["rules/architecture-invariants.md", "project/alpha/tasks/fix-auth.md", "console/com10.md"] {
        assert_eq!(v(ok).unwrap().path, ok);
    }
    use PathErrorKind::*;
    for (p, k) in [
        ("", Empty),
        ("/rules/foo.md", LeadingSlash),
        ("acme/rules/foo.md", DomainPrefix),
        ("files/acme/rules/foo.md", DomainPrefix),
        ("project\\alpha\\x.md", Backslash),
        ("a/../b.md", Traversal),
        ("a//b.md", EmptySegment),
        ("a/", TrailingSlash),
        ("_index.md", ReservedPrefix),
        ("CON", ReservedName),
        ("a/nul.tar.gz", ReservedName),
        ("COM1.md", ReservedName),
        ("LPT9", ReservedName),
        ("a/b?.md", ForbiddenChar('?')),
        ("a/b\u{7}.md", ForbiddenChar('\u{7}')),
        ("a/b. ", TrailingDotOrSpace),
        ("a./b", TrailingDotOrSpace),
    ] {
        let e = v(p).unwrap_err();
        assert_eq!(e.kind, k, "{p}");
        let pay = e.payload(p);
        assert!(!pay.what.is_empty() && !pay.why.is_empty() && !pay.fix_command.is_empty());
    }
    assert_eq!(v(&"é".repeat(101)).unwrap_err().kind, SegmentTooLong);
    assert_eq!(v(&["a"; 101].join("/")).unwrap_err().kind, PathTooLong);
    assert!(v(&["a"; 90].join("/")).unwrap().long_path_warning);
    let d = v("project/alpha/Architecture Notes.md").unwrap();
    assert_eq!(d.path, "project/alpha/architecture notes.md");
    assert_eq!(d.display_path.as_deref(), Some("project/alpha/Architecture Notes.md"));
    // NFC and NFD spellings of one name collide, so the second commit is a 409.
    assert_eq!(v("caf\u{e9}.md").unwrap().path, v("CAFE\u{301}.md").unwrap().path);
}

#[test]
fn path_property_no_panics_stable_and_suggestions_valid() {
    let atoms = [
        "a",
        "B",
        "/",
        "\\",
        ".",
        "..",
        " ",
        "_",
        "con",
        "NUL",
        "com1",
        "lpt¹",
        ":",
        "*",
        "é",
        "e\u{301}",
        "İ",
        "Σ",
        "\u{0}",
        "acme/",
        "files/",
        ".md",
        "漢",
        "\u{1F600}",
        "ǅ",
        "-",
        "\u{202e}",
        "K",
    ];
    let mut r = Rng(0x9E3779B97F4A7C15);
    let mut suggested = 0;
    for _ in 0..60_000 {
        let mut s = String::new();
        for _ in 0..r.below(14) {
            let a = atoms[r.below(atoms.len())];
            s.push_str(&a.repeat(if r.below(20) == 0 { 90 } else { 1 }));
        }
        match PathValidator::validate("acme", &s) {
            Ok(v) => {
                let again = PathValidator::validate("acme", &v.path).unwrap();
                assert_eq!(again.path, v.path, "{s:?}");
                assert_eq!(again.display_path, None);
            }
            Err(e) => {
                if let Some(fix) = e.suggestion {
                    suggested += 1;
                    assert_eq!(PathValidator::validate("acme", &fix).unwrap().path, fix, "{s:?}");
                }
            }
        }
    }
    assert!(suggested > 10_000);
}

#[test]
fn timestamps() {
    for s in ["2026-12-24T15:30:00Z", "1970-01-01T00:00:00Z", "2000-02-29T23:59:59.007Z", "1969-12-31T23:59:59Z"] {
        assert_eq!(Timestamp::parse(s).unwrap().to_string(), s);
    }
    for s in ["2026-02-29T00:00:00Z", "2026-12-24T15:30:00+00:00", "2026-12-24T24:00:00Z", "2026-12-24", "2026-12-24T15:30:00.Z"] {
        assert!(Timestamp::parse(s).is_none(), "{s}");
    }
    assert_eq!(Timestamp::parse("2026-12-24T00:00:00Z").unwrap().0, 1_798_070_400_000);
    assert_eq!(time::parse_days("14d"), Some(14));
    assert_eq!(time::parse_days("+4d"), None);
    assert_eq!(time::parse_days("0d"), None);
}

#[test]
fn json_round_trip_and_rejects() {
    let s = r#"{"a":[1,-2.5,null,true],"b":"q\"\\\n\u0001é😀","c":{}}"#;
    assert_eq!(Json::parse(s).unwrap().to_string(), s);
    assert_eq!(Json::parse(r#""\ud83d\ude00""#).unwrap(), Json::Str("😀".into()));
    for bad in ["", "{", "[1,]", "01", "1.", r#"{"a":1,"a":2}"#, r#""\ud800""#, "\"\n\"", "1 2", "nul", "1e999"] {
        assert!(Json::parse(bad).is_err(), "{bad}");
    }
    assert!(Json::parse(&"[".repeat(100_000)).is_err());
    for n in 0..40u8 {
        let d: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
        assert_eq!(base64::decode(&base64::encode(&d)), Some(d));
    }
    assert_eq!(base64::encode(b"foob"), "Zm9vYg==");
    assert_eq!(base64::decode("Zm9vYh=="), None);
}

#[test]
fn quad_ids_are_injective_over_field_splits_and_trama_matches_spec() {
    let src = Uri::parse("scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1").unwrap();
    let q = |s: &str, p: &str| RdfQuad {
        domain: "acme".into(),
        subject: s.into(),
        predicate: p.into(),
        object_value: "ready".into(),
        object_kind: ObjectKind::Literal,
        datatype: "xsd:string".into(),
        source_uri: src.clone(),
    };
    assert_ne!(q("ab", "c").quad_id(), q("a", "bc").quad_id());
    assert_eq!(
        q("scr://x", "bb:status").to_trama_line(),
        format!(r#"{{"g":"scr://acme","s":"scr://x","p":"bb:status","o":"ready","kind":"literal","dt":"xsd:string","src":"{src}"}}"#)
    );
}

#[test]
fn hard_purge_wipes_identifying_fields() {
    let t0 = Timestamp(0);
    let t = DocumentTombstone {
        uri: Uri::parse("scr://a/b/01JGY8X9K2M4N5P6Q7R8S9T0V1").unwrap(),
        domain: "a".into(),
        doc_type: "b".into(),
        title: Some("secret".into()),
        author_id: Some("user:x".into()),
        act_as_id: Some("user:x".into()),
        last_version_id: Some("v".into()),
        last_blob_sha256: Some("a".repeat(64)),
        summary_hint: Some("é".repeat(500)),
        reason: TombstoneReason::TtlExpired,
        created_at: t0,
        expired_at: t0,
    };
    assert_eq!(t.clone().sanitized().summary_hint.unwrap().chars().count(), 240);
    let p = DocumentTombstone { reason: TombstoneReason::HardPurged, ..t }.sanitized();
    let j = p.to_json().to_string();
    assert!(!j.contains("secret") && !j.contains("user:x") && !j.contains("aaaa"));
    assert_eq!(DocumentTombstone::from_json(&Json::parse(&j).unwrap()).unwrap(), p);
}

#[test]
fn trust_combines_conservatively_and_there_are_21_capabilities() {
    use SourceTrust::*;
    assert_eq!(SourceTrust::combine([HumanAuthored, HumanAuthored]), HumanAuthored);
    assert_eq!(SourceTrust::combine([HumanAuthored, AgentDerived]), Mixed);
    assert_eq!(SourceTrust::combine([HumanAuthored, UntrustedExternal]), UntrustedExternal);
    assert_eq!(SourceTrust::combine([]), UntrustedExternal);
    assert_eq!(Capability::ALL.len(), 21);
}
