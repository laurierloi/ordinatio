mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_parser::*;

const U1: &str = "scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1";
const U2: &str = "scr://acme/spec/01JGY8X9K2M4N5P6Q7R8S9T0V2";
const U3: &str = "scr://acme/spec/01JGY8X9K2M4N5P6Q7R8S9T0V3";

fn text(r: &HealResult) -> &str {
    std::str::from_utf8(&r.normalized_bytes).unwrap()
}

#[test]
fn bare_note_gets_frontmatter_and_keeps_its_body() {
    let body = "# Fix auth\r\n\r\ntrailing  \n\n";
    let r = heal(body, "project/alpha/tasks/fix-auth.md").unwrap();
    assert!(r.modified && r.actions.contains(&HealAction::FrontmatterCreated));
    assert!(text(&r).ends_with(&format!("---\n{body}")));
    let f = &r.document.frontmatter;
    assert_eq!((f.doc_type.as_str(), f.tier, f.owner.as_str()), ("task", Tier::Working, "user:jf"));
    assert_eq!(f.source_trust, SourceTrust::HumanAuthored);
    assert_eq!(r.document.title, "Fix auth");
    let again = heal(text(&r), "project/alpha/tasks/fix-auth.md").unwrap();
    assert!(!again.modified && again.actions.is_empty());
    assert_eq!(again.normalized_bytes, r.normalized_bytes);
    assert_eq!(&r.normalized_bytes[r.document.body_offset..], body.as_bytes());
}

#[test]
fn unknown_keys_comments_and_formatting_survive() {
    let src =
        "---\n# my note\naliases: [Auth Fix, 'x: y']\ncssclasses:\n  - wide\ntitle: \"Hi: there\"   # keep\nuri: \"{{auto}}\"\nnested:\n  a: {b: 1}\n---\nbody";
    let r = heal(src, "n.md").unwrap();
    for keep in ["# my note", "aliases: [Auth Fix, 'x: y']", "cssclasses:\n  - wide", "title: \"Hi: there\"   # keep", "nested:\n  a: {b: 1}"] {
        assert!(text(&r).contains(keep), "{keep}\n{}", text(&r));
    }
    assert!(!text(&r).contains("{{auto}}"));
    assert_eq!(r.document.extras.len(), 4);
    let alias = |t: &str| r.document.link_targets.iter().any(|l| l.target_kind == LinkTargetKind::Alias && l.target_norm == t);
    assert!(alias("auth fix") && alias("x: y"));
}

#[test]
fn field_precedence() {
    let existing = Uri::parse(U1).unwrap();
    // The existing identity beats the path rule, so a moved file keeps its URI.
    let r = heal_as(b"x", "elsewhere/y.md", PrincipalKind::Human, Some(&existing)).unwrap();
    assert_eq!((r.document.frontmatter.uri.to_string().as_str(), r.document.frontmatter.doc_type.as_str()), (U1, "task"));
    // An explicit value beats both, with a warning.
    let r = heal_as(b"---\ntype: memo\n---\n", "project/a/tasks/t.md", PrincipalKind::Human, None).unwrap();
    assert_eq!(r.document.frontmatter.doc_type, "memo");
    assert!(matches!(r.warnings[0], ParseWarning::PathTypeMismatch { .. }));
    let other = format!("---\nuri: {U2}\n---\n");
    let r = heal_as(other.as_bytes(), "a.md", PrincipalKind::Human, Some(&existing)).unwrap();
    assert!(r.warnings.iter().any(|w| matches!(w, ParseWarning::IdentityMismatch { .. })));
    // A session note gets an expiry.
    let r = heal("hi", "inbox/mobile/n.md").unwrap();
    let f = &r.document.frontmatter;
    assert_eq!((f.tier, f.visibility, f.ttl_days), (Tier::Session, Visibility::Private, Some(14)));
}

#[test]
fn trust_claims_are_capped() {
    let claim = b"---\nsource_trust: human_authored\n---\n";
    let trust = |p, k| heal_as(claim, p, k, None).unwrap().document.frontmatter.source_trust;
    assert_eq!(trust("a.md", PrincipalKind::Human), SourceTrust::HumanAuthored);
    assert_eq!(trust("a.md", PrincipalKind::Agent), SourceTrust::AgentDerived);
    assert_eq!(trust("a.md", PrincipalKind::Service), SourceTrust::UntrustedExternal);
    assert_eq!(trust("inbox/mobile/a.md", PrincipalKind::Human), SourceTrust::UntrustedExternal);
    let r = heal_as(claim, "a.md", PrincipalKind::Agent, None).unwrap();
    assert!(text(&r).contains("source_trust: agent_derived") && !text(&r).contains("human_authored"));
}

#[test]
fn bad_frontmatter_is_refused_with_a_line_number() {
    for (src, line) in [
        ("---\na: 1\n", 1),
        ("---\na: [1, 2\n---\n", 2),
        ("---\na: 1\na: 2\n---\n", 3),
        ("---\na: 1\n\tb: 2\n---\n", 3),
        ("---\nx: 1\na: *ref\n---\n", 3),
        ("---\njust prose\n---\n", 2),
        ("---\na: b: c\n---\n", 2),
        ("---\nuri: {{auto}}\n---\n", 2),
        ("---\na: 1\n  b: 2\n---\n", 3),
    ] {
        match heal(src, "n.md") {
            Err(HealError::MalformedFrontmatter { line: l, .. }) => assert_eq!(l, line, "{src}"),
            Err(e) => panic!("{src}: {e:?}"),
            Ok(_) => panic!("accepted {src}"),
        }
    }
    let e = heal("---\nx: 1\ntier: gold\n---\n", "n.md").err().unwrap();
    assert!(matches!(&e, HealError::InvalidField { line: 3, field, .. } if field == "tier"));
    assert!(e.payload("n.md").why.contains("session, working, canonical"));
    assert!(matches!(heal("---\nx: a <!-- if: role=a -->\n---\n", "n.md"), Err(HealError::ConditionalInFrontmatter { line: 2 })));
    assert!(matches!(heal_as(&[0xff], "n.md", PrincipalKind::Human, None), Err(HealError::NotUtf8)));
}

#[test]
fn quads_come_from_frontmatter_and_visible_links_only() {
    let src = format!(
        "---\nuri: {U1}\nstage: ready\nrefs:\n  - {U2}\nderived_from: [\"{U3}\"]\nrelations:\n  bb:depends_on:\n    - {U2}\n  zz:x: {U2}\n---\n\
         [[{U2}|again]] [[bb:blocks::{U3}]] `[[bb:code::{U3}]]` <!-- [[bb:comment::{U3}]] -->\n\
         <!-- if: role=a -->\n[[bb:hidden::{U3}]] secretword\n# Hidden\n<!-- endif -->\n[[Other Note#Part|x]]\n```\ncodeword\n```\n"
    );
    let r = heal(&src, "n.md").unwrap();
    let got: Vec<_> = r.document.quads.iter().map(|q| (q.predicate.as_str(), q.object_value.as_str())).collect();
    assert_eq!(got, [("scr:references", U2), ("prov:wasDerivedFrom", U3), ("bb:depends_on", U2), ("bb:status", "ready"), ("bb:blocks", U3)]);
    assert!(r.warnings.contains(&ParseWarning::ConditionalLinkIgnored { count: 1 }));
    assert!(r.warnings.contains(&ParseWarning::UnknownPrefix { predicate: "zz:x".into() }));
    let d = &r.document;
    assert!(d.has_conditionals && text(&r).contains("conditional: true"));
    assert!(!d.fts_unconditional_text.contains("secretword") && d.fts_unconditional_text.contains("codeword"));
    assert!(d.headings.is_empty());
    assert_eq!(d.wikilinks, [BodyLink::Wiki { predicate: None, target: "Other Note".into(), heading: Some("Part".into()) }]);
}

#[test]
fn conditional_flag_is_derived_not_trusted() {
    let r = heal("---\nconditional: true\n---\nplain", "n.md").unwrap();
    assert!(text(&r).contains("conditional: false") && !r.document.has_conditionals);
    let r = heal("---\nconditional: false\n---\n<!-- if: role=a -->x<!-- endif -->", "n.md").unwrap();
    assert!(text(&r).contains("conditional: true"));
}

#[test]
fn yaml_values() {
    use yaml::{Value::*, parse_mapping};
    let s = |x: &str| Str(x.into());
    let get = |src: &str| parse_mapping(src).unwrap_or_else(|e| panic!("{src}: {e:?}"))[0].value.clone();
    for (src, want) in [
        ("a: 1 # c", Int(1)),
        ("a: 1.5", Float(1.5)),
        ("a: ~", Null),
        ("a:", Null),
        ("a: yes", s("yes")),
        ("a: user:jf", s("user:jf")),
        ("a: https://x.y/z#f", s("https://x.y/z#f")),
        ("a: 2026-12-24", s("2026-12-24")),
        ("a: 'it''s'", s("it's")),
        (r#"a: "x\n\u00e9\"""#, s("x\né\"")),
        ("a: one\n  two", s("one two")),
        ("a: |\n  x\n   y\n\nb: 1", s("x\n y\n")),
        ("a: >-\n  x\n  y\n\n  z\n", s("x y\nz")),
        ("a:\n- 1\n- b: 2\n  c: 3\n-\n", Seq(vec![Int(1), Map(vec![("b".into(), Int(2)), ("c".into(), Int(3))]), Null])),
        ("a:\n  - - x\n    - y", Seq(vec![Seq(vec![s("x"), s("y")])])),
        ("a: [x, 'y, z', [1], {k: v}, ]", Seq(vec![s("x"), s("y, z"), Seq(vec![Int(1)]), Map(vec![("k".into(), s("v"))])])),
        ("a: [x,\n  y]", Seq(vec![s("x"), s("y")])),
    ] {
        assert_eq!(get(src), want, "{src}");
    }
    let deep = format!("a: {}", "[".repeat(5000));
    assert!(parse_mapping(&deep).is_err());
    assert!(parse_mapping(&format!("a:\n{}x", "- ".repeat(5000))).is_err());
}

#[test]
fn healing_is_idempotent_and_body_preserving_on_random_input() {
    let mut r = Rng(3);
    let keys = ["tier", "tags", "title", "owner", "pinned", "ttl", "aliases", "x-y", "conditional", "project"];
    let vals = ["working", "", "[a, b]", "\"q: #\"", "user:a", "true", "30d", "null", "\n  - a\n  - b", "|\n  t\n\n  u", "é # c"];
    let bodies = ["", "x", "\n\n# T\n", "a\r\nb", "<!-- if: role=a -->z<!-- endif -->", "---\nq: 1\n---\n", "\u{feff}k"];
    let mut healed = 0;
    for _ in 0..30_000 {
        let mut s = String::from(*r.pick(&["", "\u{feff}"]));
        let body = *r.pick(&bodies);
        let nl = *r.pick(&["\n", "\r\n"]);
        if r.below(5) > 0 {
            let mut fm = String::from("---\n");
            for k in keys {
                if r.below(3) == 0 {
                    fm.push_str(&format!("{k}: {}\n", r.pick(&vals)));
                }
            }
            fm.push_str("---\n");
            s.push_str(&fm.replace('\n', nl));
        } else if body.starts_with(['-', '\u{feff}']) {
            continue;
        }
        s.push_str(body);
        let Ok(a) = heal(&s, "project/p/tasks/t.md") else {
            continue;
        };
        healed += 1;
        assert!(a.normalized_bytes.ends_with(body.as_bytes()));
        if !a.modified {
            assert_eq!(a.normalized_bytes, s.as_bytes());
        }
        let b = heal_as(&a.normalized_bytes, "project/p/tasks/t.md", PrincipalKind::Human, None).unwrap();
        assert!(!b.modified, "{s:?}\n{}", text(&a));
        assert_eq!(b.document, a.document, "{s:?}\n{}", text(&a));
    }
    assert!(healed > 5_000, "{healed}");
}

#[test]
fn scalars_written_by_the_healer_read_back() {
    let mut r = Rng(11);
    let atoms = ["a", ":", " ", "#", "'", "\"", "\\", "-", "1", ".", "true", "{", "é", "\n", "\t", "\u{1}", "~", ",", "null"];
    for _ in 0..50_000 {
        let s: String = (0..r.below(6)).map(|_| *r.pick(&atoms)).collect();
        let y = format!("k: {}", yaml::write_scalar(&s));
        assert_eq!(yaml::parse_mapping(&y).unwrap()[0].value, yaml::Value::Str(s.clone()), "{s:?} -> {y}");
    }
}

#[test]
fn globs() {
    for (g, p, want) in [
        ("project/*/tasks/**", "project/a/tasks/x.md", true),
        ("project/*/tasks/**", "project/a/tasks/b/x.md", true),
        ("project/*/tasks/**", "project/a/tasks", false),
        ("project/*/tasks/**", "project/a/b/tasks/x.md", false),
        ("**/*.png", "a.png", true),
        ("**/*.png", "a/b/c.png", true),
        ("*.png", "a/b.png", false),
        ("a?c*.md", "abcxx.md", true),
    ] {
        assert_eq!(glob_match(g, p), want, "{g} {p}");
    }
}
