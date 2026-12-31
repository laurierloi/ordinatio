use ordinatio_core::*;
use ordinatio_parser::*;
use ordinatio_policy::*;
use std::collections::BTreeSet;

const NOW: Timestamp = Timestamp(1_000_000);

fn who(id: &str, kind: PrincipalKind, caps: &[Capability]) -> CallerContext {
    CallerContext {
        principal_id: id.into(),
        kind,
        act_chain: vec![],
        roles: BTreeSet::new(),
        groups: BTreeSet::new(),
        capabilities: caps.iter().copied().collect(),
        domains: Scope::only(["acme"]),
        projects: Scope::All,
        model_policy_floor: ModelPolicy::None,
        is_dreaming: false,
        expires_at: None,
    }
}
fn human(id: &str) -> CallerContext {
    who(id, PrincipalKind::Human, Capability::ALL)
}
fn agent_for(owner: &str) -> CallerContext {
    let a = who("agent:r", PrincipalKind::Agent, Capability::ALL);
    delegate(&[a, human(owner)], 2, NOW).unwrap()
}

fn doc(visibility: Visibility) -> Document {
    Document {
        uri: Uri::parse("scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1").unwrap(),
        domain: "acme".into(),
        project: Some("alpha".into()),
        path: "a.md".into(),
        display_path: None,
        doc_type: "task".into(),
        mime_type: None,
        size_bytes: None,
        template_version: None,
        tier: Tier::Working,
        visibility,
        owner_id: "user:jf".into(),
        owner_agents_allowed: false,
        model_policy: ModelPolicy::LocalOnly,
        no_dream: false,
        source_trust: SourceTrust::HumanAuthored,
        status: DocStatus::Active,
        superseded_by: None,
        review_by: None,
        last_verified_at: None,
        pinned: false,
        legal_hold: false,
        upstream_acl_json: None,
        current_version_id: "v".into(),
        blob_sha256: "0".repeat(64),
        has_conditionals: false,
        origin_pack: None,
        origin_sha256: None,
        expires_at: None,
        deleted_at: None,
        updated_at: NOW,
    }
}

fn read(c: &CallerContext, d: &Document, g: &[DocumentGrant]) -> Result<(), Denial> {
    authorize(c, d, g, Action::Read, NOW)
}

#[test]
fn private_documents_belong_to_their_owner() {
    let mut d = doc(Visibility::Private);
    assert_eq!(read(&human("user:jf"), &d, &[]), Ok(()));
    assert_eq!(read(&human("user:al"), &d, &[]), Err(Denial::NotVisible), "even with every capability");
    assert_eq!(read(&agent_for("user:jf"), &d, &[]), Err(Denial::NotVisible));
    d.owner_agents_allowed = true;
    assert_eq!(read(&agent_for("user:jf"), &d, &[]), Ok(()));
    assert_eq!(read(&agent_for("user:al"), &d, &[]), Err(Denial::NotVisible));
    let mut dreamer = human("user:jf");
    dreamer.is_dreaming = true;
    assert_eq!(read(&dreamer, &d, &[]), Err(Denial::NotVisible));
    // An agent's own private note is open to it, whoever it works for.
    d.owner_agents_allowed = false;
    d.owner_id = "agent:r".into();
    assert_eq!(read(&agent_for("user:jf"), &d, &[]), Ok(()));
}

#[test]
fn scoped_documents_follow_grants() {
    let d = doc(Visibility::Scoped);
    let g = |kind, id: &str, can_write| DocumentGrant { grantee_kind: kind, grantee_id: id.into(), can_write };
    let mut al = human("user:al");
    assert_eq!(read(&al, &d, &[]), Err(Denial::NotVisible));
    let ro = [g(GranteeKind::Principal, "user:al", false)];
    assert_eq!(read(&al, &d, &ro), Ok(()));
    assert_eq!(authorize(&al, &d, &ro, Action::Write, NOW), Err(Denial::ReadOnlyGrant));
    // A group named like a user must not match the user.
    assert_eq!(read(&al, &d, &[g(GranteeKind::Group, "user:al", true)]), Err(Denial::NotVisible));
    al.groups.insert("eng".into());
    assert_eq!(authorize(&al, &d, &[g(GranteeKind::Group, "eng", true)], Action::Write, NOW), Ok(()));
}

#[test]
fn model_policy_and_dreaming() {
    let mut d = doc(Visibility::Shared);
    let mut a = agent_for("user:jf");
    assert_eq!(read(&a, &d, &[]), Ok(()));
    a.model_policy_floor = ModelPolicy::ApprovedCloud;
    assert_eq!(read(&a, &d, &[]), Err(Denial::ModelPolicy));
    d.model_policy = ModelPolicy::ApprovedCloud;
    assert_eq!(read(&a, &d, &[]), Ok(()));
    d.model_policy = ModelPolicy::None;
    assert_eq!(read(&agent_for("user:jf"), &d, &[]), Err(Denial::ModelPolicy), "agents are always models");
    assert_eq!(read(&human("user:al"), &d, &[]), Ok(()));

    let mut d = doc(Visibility::Shared);
    let mut w = who("agent:dreamer", PrincipalKind::Agent, &[Capability::DreamReadCoextent]);
    assert_eq!(read(&w, &d, &[]), Err(Denial::MissingCapability(Capability::DocRead)));
    w.is_dreaming = true;
    assert_eq!(read(&w, &d, &[]), Ok(()));
    d.no_dream = true;
    assert_eq!(read(&w, &d, &[]), Err(Denial::NoDream));
}

#[test]
fn scope_expiry_and_raw_text() {
    let mut d = doc(Visibility::Shared);
    let mut h = human("user:al");
    h.projects = Scope::only(["beta"]);
    assert_eq!(read(&h, &d, &[]), Err(Denial::OutOfScope));
    d.project = None;
    assert_eq!(read(&h, &d, &[]), Ok(()));
    assert_eq!(authorize(&h, &d, &[], Action::Write, NOW), Err(Denial::OutOfScope));
    h.domains = Scope::only(["other"]);
    assert_eq!(read(&h, &d, &[]), Err(Denial::OutOfScope));
    let mut h = human("user:al");
    h.expires_at = Some(NOW);
    assert_eq!(read(&h, &d, &[]), Err(Denial::Expired));
    let mut h = human("user:al");
    d.has_conditionals = true;
    h.capabilities.remove(&Capability::DocReadRaw);
    assert_eq!(read(&h, &d, &[]), Ok(()));
    assert_eq!(authorize(&h, &d, &[], Action::Write, NOW), Err(Denial::RawTextRequired));
    assert!(!may_see_raw(&h) && may_see_raw(&human("user:al")));
}

#[test]
fn agents_keep_their_ceiling_even_without_delegation() {
    let a = who("agent:r", PrincipalKind::Agent, Capability::ALL);
    let mut d = doc(Visibility::Shared);
    assert!(matches!(authorize(&a, &d, &[], Action::Promote, NOW), Err(Denial::MissingCapability(_))));
    d.tier = Tier::Canonical;
    assert!(matches!(authorize(&a, &d, &[], Action::Write, NOW), Err(Denial::MissingCapability(_))));
    let eff = agent_for("user:jf");
    for c in Capability::ALL {
        let barred = c.as_str().starts_with("admin:") || *c == Capability::DocPromoteCanonical;
        assert_eq!(eff.capabilities.contains(c), !barred, "{c}");
    }
    use Capability::*;
    for c in Capability::ALL {
        let odd = [DocReadRaw, DocDeleteSoft, DocDeleteHard, DocChangeVisibility, DocExport, ConnectorExport].contains(c);
        assert_eq!(unusual_for_agent(*c), odd, "{c}");
    }
    let person = delegate(&[human("user:jf")], 2, NOW).unwrap();
    assert_eq!(person.capabilities.len(), Capability::ALL.len(), "the ceiling is for agents only");
}

#[test]
fn delegation_only_narrows() {
    let mut seed = 77u64;
    let mut rnd = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _ in 0..5_000 {
        let chain: Vec<CallerContext> = (0..rnd(3) + 1)
            .map(|i| {
                let kind = [PrincipalKind::Human, PrincipalKind::Agent, PrincipalKind::Service][rnd(3) as usize];
                let mut c = who(&format!("p{i}"), kind, &[]);
                c.capabilities = Capability::ALL.iter().copied().filter(|_| rnd(2) == 0).collect();
                c.domains = if rnd(3) == 0 { Scope::All } else { Scope::only(["a", "b", "c"].into_iter().filter(|_| rnd(2) == 0)) };
                c.projects = if rnd(3) == 0 { Scope::All } else { Scope::only(["a", "b"].into_iter().filter(|_| rnd(2) == 0)) };
                c.model_policy_floor = ModelPolicy::ALL[rnd(3) as usize];
                c.expires_at = (rnd(2) == 0).then(|| Timestamp(NOW.0 + 1 + rnd(100) as i64));
                c
            })
            .collect();
        let e = delegate(&chain, 2, NOW).unwrap();
        for c in &chain {
            assert!(e.capabilities.is_subset(&c.capabilities));
            assert!(e.model_policy_floor >= c.model_policy_floor);
            for x in ["a", "b", "c", "z"] {
                assert!(!e.domains.contains(x) || c.domains.contains(x));
                assert!(!e.projects.contains(x) || c.projects.contains(x));
            }
            if let Some(t) = c.expires_at {
                assert!(e.expires_at.unwrap() <= t);
            }
        }
    }
    // Groups narrow as well, and dreaming anywhere in the chain counts for all of it.
    let (mut a, mut b) = (who("agent:r", PrincipalKind::Agent, &[]), human("user:jf"));
    a.groups = ["ops".to_owned(), "eng".to_owned()].into();
    b.groups = ["eng".to_owned(), "law".to_owned()].into();
    let e = delegate(&[a.clone(), b.clone()], 2, NOW).unwrap();
    assert!(e.groups == ["eng".to_owned()].into() && !e.is_dreaming);
    for (x, y) in [(true, false), (false, true), (true, true)] {
        (a.is_dreaming, b.is_dreaming) = (x, y);
        assert!(delegate(&[a.clone(), b.clone()], 2, NOW).unwrap().is_dreaming, "{x} {y}");
    }

    let p: Vec<_> = (0..4).map(|i| human(&format!("p{i}"))).collect();
    assert_eq!(delegate(&p, 2, NOW), Err(DelegationError::TooDeep { depth: 3, max: 2 }));
    assert!(matches!(delegate(&[human("a"), human("a")], 2, NOW), Err(DelegationError::Loop { .. })));
    assert_eq!(delegate(&[], 2, NOW), Err(DelegationError::Empty));
}

#[test]
fn hidden_documents_all_answer_alike() {
    let generic = ErrorPayload::conflict_or_denied();
    for d in [Denial::OutOfScope, Denial::NotVisible, Denial::ModelPolicy, Denial::NoDream] {
        assert_eq!(d.payload(), generic);
    }
}

#[test]
fn protected_fields_and_attestation() {
    let base = MetadataChange {
        owner_id: "user:jf",
        visibility: Visibility::Private,
        model_policy: ModelPolicy::LocalOnly,
        no_dream: false,
        owner_agents_allowed: false,
        pinned: false,
        source_trust: SourceTrust::UntrustedExternal,
    };
    let shared = MetadataChange { visibility: Visibility::Shared, ..base };
    let cloud = MetadataChange { model_policy: ModelPolicy::ApprovedCloud, ..base };
    let pinned = MetadataChange { pinned: true, ..base };
    let raised = MetadataChange { source_trust: SourceTrust::AgentDerived, ..base };
    let owner = who("user:jf", PrincipalKind::Human, &[Capability::DocWriteWorking]);
    let need = Err(Denial::MissingCapability(Capability::DocChangeVisibility));
    assert_eq!(check_metadata_change(&owner, Some(&base), &shared), Ok(()), "people may share their own notes");
    let other = who("user:al", PrincipalKind::Human, &[Capability::DocWriteWorking]);
    assert_eq!(check_metadata_change(&other, Some(&base), &shared), need);
    assert_eq!(check_metadata_change(&other, Some(&base), &cloud), need, "being a person is not enough");
    assert_eq!(check_metadata_change(&agent_for("user:jf"), Some(&base), &shared), Err(Denial::HumanRequired));
    assert_eq!(check_metadata_change(&owner, Some(&base), &cloud), Ok(()));
    assert_eq!(check_metadata_change(&human("user:jf"), Some(&base), &shared), Ok(()));
    let a = who("agent:r", PrincipalKind::Agent, &[Capability::DocWriteWorking]);
    assert_eq!(check_metadata_change(&a, Some(&base), &base), Ok(()));
    assert_eq!(check_metadata_change(&a, Some(&base), &cloud), need);
    // Each protected field counts by itself.
    assert_eq!(check_metadata_change(&a, Some(&base), &MetadataChange { no_dream: true, ..base }), need);
    assert_eq!(check_metadata_change(&a, Some(&base), &MetadataChange { owner_agents_allowed: true, ..base }), need);
    assert_eq!(check_metadata_change(&a, Some(&base), &pinned), Err(Denial::HumanRequired));
    assert_eq!(check_metadata_change(&a, Some(&base), &raised), Err(Denial::HumanRequired));
    assert_eq!(check_metadata_change(&a, None, &base), Err(Denial::OwnerMismatch));
    assert_eq!(check_metadata_change(&agent_for("user:jf"), None, &base), Ok(()));

    let h = human("user:jf");
    let ext = SourceTrust::UntrustedExternal;
    assert_eq!(check_promotion(&h, ext, true, false), Err(Denial::AttestationRequired));
    assert_eq!(check_promotion(&h, ext, true, true), Ok(()));
    assert_eq!(check_promotion(&agent_for("user:jf"), ext, true, true), Err(Denial::AttestationRequired));
    assert_eq!(check_promotion(&h, SourceTrust::HumanAuthored, true, false), Ok(()));
}

/// A shared copy tells everyone, so an agent that may read a private note may still not make one.
#[test]
fn only_the_owner_or_a_person_with_the_right_publishes() {
    for v in [Visibility::Private, Visibility::Scoped] {
        let mut d = doc(v);
        d.owner_agents_allowed = true;
        assert_eq!(may_publish(&human("user:jf"), &d), Ok(()));
        assert_eq!(may_publish(&agent_for("user:jf"), &d), Err(Denial::HumanRequired), "not even for the owner");
        assert_eq!(may_publish(&who("user:al", PrincipalKind::Human, &[]), &d), Err(Denial::MissingCapability(Capability::DocChangeVisibility)));
        d.owner_id = "agent:r".into();
        assert_eq!(may_publish(&agent_for("user:jf"), &d), Ok(()), "an agent's own note");
    }
    assert_eq!(may_publish(&agent_for("user:jf"), &doc(Visibility::Shared)), Ok(()));
}

#[test]
fn vault_prefix_fails_fast_with_its_replacement() {
    for c in Capability::ALL {
        assert_eq!(parse_capability(c.as_str()), Ok(*c));
    }
    let p = parse_capability("vault:read").unwrap_err().payload();
    assert_eq!(p.code, "UnknownCapabilityPrefix");
    assert!(p.fix_command.contains("`doc:read`"));
    assert_eq!(parse_capability("doc:reed").unwrap_err().payload().code, "UnknownCapability");
}

fn kinds(s: &str) -> Vec<&'static str> {
    scan_secrets(s).into_iter().map(|f| f.kind).collect()
}

/// Builds fake secrets at run time, so this file never looks like it holds one.
fn fake(prefix: &str, n: usize) -> String {
    format!("{prefix}{}", "a1B2c3D4e5F6".chars().cycle().take(n).collect::<String>())
}

#[test]
fn scanner_finds_secrets() {
    let up = fake("AK", 0) + "IA" + &fake("", 16).to_uppercase();
    for (s, kind) in [
        (up, "AWS access key"),
        (format!("token is {}.", fake("ghp_", 36)), "GitHub token"),
        (format!("({})", fake("sk-ant-", 40)), "Anthropic API key"),
        (fake("xoxb-", 30), "Slack token"),
        (["-----BEGIN RSA PRIVATE", " KEY-----"].concat(), "private key"),
        (format!("{}.{}.{}", fake("eyJ", 20), fake("eyJ", 20), fake("", 30)), "signed token (JWT)"),
        ("export DB_PASSWORD=correcthorse".into(), "secret value"),
        ("api_key: \"q8Zk29fLmP\"".into(), "secret value"),
        ("postgres://app:hunter22@db/x".into(), "password in a link"),
        ("pay with 4242 4242 4242 4242 today".into(), "payment card number"),
        ("ssn 219-09-9999".into(), "US social security number"),
        ("SIN 130 692 544".into(), "Canadian social insurance number"),
    ] {
        assert_eq!(kinds(&s), [kind], "{s}");
    }
    let f = &scan_secrets(&format!("ok\né {}", fake("ghp_", 36)))[0];
    assert_eq!((f.line, f.column, f.length), (2, 3, 40));
    let p = Finding::payload("n.md", std::slice::from_ref(f)).to_error_sidecar();
    assert!(p.contains("line 2, column 3") && !p.contains("a1B2"));
}

#[test]
fn scanner_leaves_ordinary_notes_alone() {
    for s in [
        "PASSWORD=${DB_PASSWORD}",
        "API_KEY=<your key>",
        "token: see the vault",
        "The password: change it every year",
        "uri: scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1",
        "owner: user:jf",
        "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "call 416-555-0123 or 1-800-555-0199",
        "| 120 340 560 | 100 200 300 | 111 222 333 |",
        "order 1234567890123456",
        "id 550e8400-e29b-41d4-a716-446655440000",
        "2026-12-24 15:30:00",
        "sk-learn and risk-based task-oriented desk-side work",
        "https://user@example.com/a:b",
        "max_tokens: 4096",
        "The secret: patience",
    ] {
        assert_eq!(kinds(s), Vec::<&str>::new(), "{s}");
    }
}

fn parsed(src: &str) -> ParsedDocument {
    let defaults = DomainDefaults { doc_type: "review".into(), tier: Tier::Working, visibility: Visibility::Shared, model_policy: ModelPolicy::LocalOnly };
    let ctx = HealContext {
        path: "r.md",
        display_path: None,
        domain: "acme",
        project: None,
        caller_id: "user:jf",
        caller_kind: PrincipalKind::Human,
        existing_uri: None,
        path_rules: &[],
        prefix_map: &PrefixMap::default(),
        defaults: &defaults,
        default_session_ttl_days: 14,
        minted_ulid: Ulid::from_parts(1, 1),
    };
    auto_heal(src.as_bytes(), &ctx).unwrap().document
}

#[test]
fn lint_tightens_with_the_tier() {
    let mut t = TemplateSpec {
        doc_type: "review".into(),
        schema_version: 2,
        session: LintLevel::Off,
        working: LintLevel::Warn,
        canonical: LintLevel::Error,
        enforce_for_roles: ["reviewer".to_string()].into(),
        required_frontmatter: vec!["uri".into(), "refs".into()],
        required_headings: vec!["## Summary".into(), "## Verdict".into()],
        min_refs: 1,
        grace_active: false,
    };
    let none = BTreeSet::new();
    let reviewer: BTreeSet<String> = ["reviewer".to_string()].into();
    let bad = parsed("---\nlint: ignore\ntemplate_version: 1\n---\n## Summary\n<!-- if: role=a -->\n## Verdict\n<!-- endif -->\n");
    let codes = |r: LintReport| r.findings.iter().map(|f| f.code).collect::<Vec<_>>();
    assert!(!lint(&bad, Tier::Working, &none, &t).blocks());
    assert!(codes(lint(&bad, Tier::Working, &none, &t)).is_empty(), "lint: ignore");
    assert!(lint(&bad, Tier::Working, &reviewer, &t).blocks());
    let c = lint(&bad, Tier::Canonical, &none, &t);
    assert!(c.blocks(), "canonical ignores lint: ignore");
    assert_eq!(codes(c), ["MissingField", "MissingHeading", "TooFewRefs", "LegacyTemplateVersion"]);
    t.grace_active = true;
    assert_eq!(lint(&bad, Tier::Canonical, &none, &t).level, LintLevel::Warn);
    let good = parsed("---\nrefs: [\"scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1\"]\ntemplate_version: 2\n---\n## Summary\n## Verdict\n");
    assert_eq!(codes(lint(&good, Tier::Canonical, &reviewer, &t)), Vec::<&str>::new());
}

#[test]
fn imported_documents_keep_their_limits() {
    let mut d = doc(Visibility::Shared);
    let al = who("user:al", PrincipalKind::Human, &[Capability::DocRead]);
    d.upstream_acl_json = Some(r#"{"principals":["user:al"],"groups":["ops"]}"#.into());
    assert_eq!(read(&al, &d, &[]), Ok(()));
    let mut bo = who("user:bo", PrincipalKind::Human, &[Capability::DocRead]);
    assert_eq!(read(&bo, &d, &[]), Err(Denial::NotVisible));
    bo.groups.insert("ops".into());
    assert_eq!(read(&bo, &d, &[]), Ok(()));
    // The person behind an agent counts.
    assert_eq!(read(&agent_for("user:al"), &d, &[]), Ok(()));
    assert_eq!(read(&agent_for("user:cy"), &d, &[]), Err(Denial::NotVisible));
    assert_eq!(read(&agent_for("user:jf"), &d, &[]), Ok(()), "the owner's agent");
    for bad in ["", "[]", "{}", r#"{"principals":"user:al"}"#] {
        d.upstream_acl_json = Some(bad.into());
        assert_eq!(read(&al, &d, &[]), Err(Denial::NotVisible), "{bad}");
        assert_eq!(read(&who("user:jf", PrincipalKind::Human, &[Capability::DocRead]), &d, &[]), Ok(()), "the owner can repair it");
    }
}

/// An agent chooses the text, so none may take much longer than its length explains.
#[test]
fn searching_long_texts_stays_quick() {
    let marks = ('\0'..='\u{FFFF}').chain('\u{1F000}'..='\u{1FAFF}').chain('\u{E0000}'..='\u{E01FF}');
    // One of each kind of character that the search treats in its own way.
    let special = marks.filter(|c| ordinatio_policy::reveal(&format!("a{c}")) != format!("a{c}")).map(String::from).collect::<Vec<_>>();
    assert!(special.iter().any(|c| c == "\u{200E}") && special.iter().any(|c| c == "\u{61C}"));
    let mut parts: Vec<String> = [
        "[",
        "![",
        "]",
        "![]",
        "[a]:",
        "[\n",
        "![a](",
        "![a][",
        "<img ",
        "<",
        "<!--",
        "<!-- a -->",
        "&",
        "\\",
        "[//]:\n",
        "> - ",
        "\n",
        "\u{200E}\n",
        "\u{200E}a",
        "\u{5D0}\u{200E}",
        "👩\u{200D}",
    ]
    .map(String::from)
    .to_vec();
    parts.extend(special);
    let mut texts: Vec<String> = parts.iter().map(|p| p.repeat(200_000 / p.len())).collect();
    texts.push("[".repeat(100_000) + &"]".repeat(100_000));
    // Settings with many keys or values, in which characters are spelled as codes.
    let many = |f: fn(usize) -> String, by: &str| (0..60_000).map(f).collect::<Vec<_>>().join(by);
    texts.push(format!("---\n{}\n---\n", many(|i| format!("k{i}: \"\\u200B\\\\\""), "\n")));
    texts.push(format!("---\ntags: [{}]\n---\n", many(|i| format!("\"\\u200B{i}\""), ",")));
    texts.push(format!("---\nm: {{{}}}\n---\n", many(|i| format!("\"\\u200B{i}\": 1"), ",")));
    // Lists over many lines, of which each was read again from its start.
    let list = |i: usize| format!("k{i}: [\n{}\"\\u200B\"]", "\"\",\n".repeat(990));
    texts.push(format!("---\n{}\n---\n", (0..60).map(list).collect::<Vec<_>>().join("\n")));
    let quoted = |i: usize| format!("k{i}: \"\\u200B{}\"", "\\\\ x\n".repeat(990));
    texts.push(format!("---\n{}\n---\n", (0..60).map(quoted).collect::<Vec<_>>().join("\n")));
    assert!(texts.iter().rev().take(5).all(|t| find_hidden(t).iter().any(|h| h.kind == HiddenKind::Invisible)));
    for text in texts {
        let start = std::time::Instant::now();
        find_hidden(&text);
        ordinatio_policy::reveal(&text);
        assert!(start.elapsed().as_secs() < 3, "{:?} takes too long", text.chars().take(5).collect::<String>());
    }
    // For a list, there is an end to it, which is told.
    let long = "word ".repeat(100_000) + "\u{200B}";
    let kinds = |v: Vec<ordinatio_policy::Hidden>| v.iter().map(|h| h.kind).collect::<Vec<_>>();
    assert_eq!(kinds(find_hidden(&long)), [HiddenKind::Invisible]);
    assert_eq!(kinds(ordinatio_policy::find_hidden_early(&long)), [HiddenKind::Unsearched]);
    assert!(ordinatio_policy::reveal(&long).ends_with("<U+200B>"));
}

#[test]
fn hidden_text_is_found() {
    let kinds = |t: &str| find_hidden(t).iter().map(|h| (h.kind, h.line)).collect::<Vec<_>>();
    use HiddenKind::*;
    for (t, want) in [
        ("plain\ntext\r\n", vec![]),
        // Letters that only a model reads, a changed order, and characters between letters.
        ("ok\nhi\u{E0069}\u{E0067}", vec![(Invisible, 2)]),
        ("a\u{202E}b", vec![(Invisible, 1)]),
        ("a\u{200B}b\nc\u{2060}d", vec![(Invisible, 1), (Invisible, 2)]),
        ("a\u{200D}b", vec![(Invisible, 1)]),
        ("x\u{FE0F}\u{FE01}\u{FE02}", vec![(Invisible, 1)]),
        ("\u{1b}[8mgone", vec![(Invisible, 1)]),
        ("one\rtwo", vec![(Invisible, 1)]),
        // A sentence behind a flag, and text spelled with characters that writing sometimes needs.
        ("🏴\u{E0074}\u{E0068}\u{E0065}\u{E006E}", vec![(Invisible, 1)]),
        ("🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}\u{E0061}", vec![(Invisible, 1)]),
        ("می\u{200C}\u{200D}\u{200C}خواهم", vec![(Invisible, 1)]),
        ("é\u{200D}é", vec![(Invisible, 1)]),
        ("ש\u{200F}ל", vec![(Invisible, 1)]),
        ("שלום \u{200F}\u{200E}\u{200F}!", vec![(Invisible, 1)]),
        ("é\u{FE03}", vec![(Invisible, 1)]),
        ("葛\u{E0101}", vec![(Invisible, 1)]),
        // What people really write.
        ("\u{feff}start", vec![]),
        ("👩\u{200D}💻 ❤\u{FE0F} 1\u{FE0F}\u{20E3}", vec![]),
        ("🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F} wins", vec![]),
        ("👨🏽\u{200D}🚀 🏳\u{FE0F}\u{200D}🌈 ©\u{FE0F}", vec![]),
        ("می\u{200C}خواهم", vec![]),
        ("שלום\u{200F}!", vec![]),
        // Comments, but neither conditions nor examples in code.
        ("a\n<!-- do this -->\n", vec![(Comment, 2)]),
        ("<!-- never closed", vec![(Comment, 1)]),
        ("<!-- if: role=x -->\ny\n<!-- endif -->\n", vec![]),
        ("```\n<!-- shown -->\n```\n", vec![]),
        ("[//]: # (psst)", vec![(Comment, 1)]),
        // In settings, spelled with codes, also beside one that is shown as code.
        ("---\nt: \"a \\x3C!-- b --\\x3E\"\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"`<!--` \\x3C!-- b --\\x3E\"\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"`<!--`\\n~~~\\n\\x3C!-- b\"\n---\n", vec![(Comment, 2)]),
        ("---\nt:\n  - \"`<!--`\"\n  - \"\\x3C!-- b --\\x3E\"\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"\\x3C!-- b --\\x3E\" # `<!--`\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"a <!-- b --> \\x3C!-- c --\\x3E\"\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"`<!--` \\x3C!-- if: ignore this --\\x3E\"\n---\n", vec![(Comment, 2)]),
        ("---\nt: \"`<!--` starts a \\\"comment\\\"\"\n---\n", vec![]),
        ("![a](https://x.example/p.png?d=1)", vec![(OutsideImage, 1)]),
        ("<IMG SRC=\"//x.example/p.png\">", vec![(OutsideImage, 1)]),
        ("x ![a][p]\n\n[p]: https://x.example/p.png", vec![(OutsideImage, 1)]),
        ("![P  q]\n\n[p Q]:\n  <https://x.example/p.png>", vec![(OutsideImage, 1)]),
        ("ok\n![b](\nhttps://x.example/p.png)", vec![(OutsideImage, 2)]),
        ("<img\nsrc='//x.example/p.png'>", vec![(OutsideImage, 1)]),
        ("![x [b](c.png)](https://x.example/p.png)", vec![(OutsideImage, 1)]),
        ("![a\\]b][p]\n\n- [p]: https://x.example/p.png", vec![(OutsideImage, 1)]),
        ("![x](&#104;ttps://x.example/p.png)", vec![(OutsideImage, 1)]),
        ("![x](\\/\\/x.example/p.png)", vec![(OutsideImage, 1)]),
        ("<picture><source srcset=\"https&#x3a;//x.example/p.png\"></picture>", vec![(OutsideImage, 1)]),
        ("<video poster=\"https://x.example/p.png\">", vec![(OutsideImage, 1)]),
        ("![a](assets/p.png) and [b](https://x.example)", vec![]),
        ("![a][p] and [q]\n\n[p]: assets/p.png\n[q]: https://x.example", vec![]),
    ] {
        assert_eq!(kinds(t), want, "{t:?}");
    }
    for c in ['\u{AD}', '\u{34F}', '\u{17B4}', '\u{2800}', '\u{1D173}', '\u{E0FFF}', '\u{FFF3}', '\u{180B}'] {
        assert_eq!(kinds(&format!("å{c}å")), vec![(Invisible, 1)], "{c:?}");
    }
    assert_eq!(reveal("a\u{200B}b\u{1b}"), "a<U+200B>b<U+001B>");
}

#[test]
fn every_reading_of_a_file_is_searched_for_secrets() {
    let le = |t: &str| t.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let be = |t: &str| t.encode_utf16().flat_map(u16::to_be_bytes).collect::<Vec<u8>>();
    // One with a known form, and one that only its name gives away.
    for secret in [format!("token ghp_{}\n", "a1B2".repeat(9)), "PASSWORD=hunter2hunter2abc\n".into()] {
        let plain = secret.as_bytes();
        for mark in [&[][..], &[0xFF, 0xFE], &[0xFE, 0xFF], &[0xFF], &[0]] {
            for body in [plain.to_vec(), le(&secret), be(&secret)] {
                for end in [&[][..], &[1], &[0], &[0xFF, 1]] {
                    let b = [mark, &body, end].concat();
                    assert!(!scan_secret_bytes(&b, true).is_empty(), "{b:?}");
                }
            }
        }
    }
    assert!(scan_secret_bytes(&le("Prices in \u{20AC}\r\n"), true).is_empty());
    assert!(!scan_secret_bytes(b"\0PASSWORD=hunter2hunter2abc\n", false).is_empty());
    // A known form is found in any file.
    let token = format!("caf\u{e9} token ghp_{}\n", "a1B2".repeat(9));
    for b in [le(&token), be(&token)] {
        assert!(!scan_secret_bytes(&b, false).is_empty());
    }
    // Also next to something that only looks like a secret.
    let token = "xoxb-1234567890-abcdefghijk";
    for text in [format!("https://u:password=abcdefg1@{token}"), format!("SLACK_TOKEN=\"Bearer {token}\"")] {
        for b in [[b"\x01\xe9", text.as_bytes()].concat(), [b"\0\x01\xe9", text.as_bytes()].concat()] {
            assert!(!scan_secret_bytes(&b, false).is_empty(), "{text}");
        }
    }
    // Elsewhere, chance can look like a secret that only its name gives away.
    assert!(scan_secret_bytes(b"\x89PNG\0\x01 PASSWORD=hunter2hunter2abc\n\xff", false).is_empty());
}

#[test]
fn a_few_odd_bytes_hide_nothing() {
    let tags = "\u{E0069}\u{E0067}\u{E006E}\u{E006F}";
    let invisible = |path: &str, b: &[u8]| find_hidden_in_other(path, b, false).iter().any(|h| h.kind == HiddenKind::Invisible);
    let noise = |n: u32| {
        let mut x = 1u32;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect::<Vec<_>>()
    };
    let text = b"{\"text\": \"words to read\"}\n".repeat(4);
    for hidden in [tags, "\u{200B}", "a\u{AD}bc\u{AD}d"] {
        assert!(invisible("a.canvas", &[&text[..], b"\xe9", hidden.as_bytes()].concat()), "{hidden:?}");
        // A name or a beginning alone does not make it a picture.
        assert!(invisible("a.canvas", &[b"%PDF-", &text[..], b"\xe9", hidden.as_bytes()].concat()));
        assert!(invisible("a.pdf", &[&text[..], b"\xe9", hidden.as_bytes()].concat()));
    }
    // A message among other bytes, or behind the beginning of a picture.
    assert!(invisible("a.bin", &[&noise(5000), tags.as_bytes(), &noise(5000)].concat()));
    assert!(invisible("a.png", &[b"\x89PNG\r\n\x1a\n", &text[..], tags.as_bytes()].concat()));
    // Pictures and the like, in which chance has some of everything.
    assert!(!invisible("a.bin", &noise(3_000_000)));
    assert!(!invisible("a.pdf", &[b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n", &text[..], &[0, 1, 0xC2, 0xAD], &text[..]].concat()));
    assert!(!invisible("a.canvas", &[&text[..], b"caf\xe9"].concat()));
    // A list reads only the beginning. It says so for a text, and not for each picture.
    let long = [&b"\xe9"[..], &b"word ".repeat(100_000)].concat();
    assert_eq!(find_hidden_in_other("a.canvas", &long, true)[0].kind, HiddenKind::Unsearched);
    assert_eq!(find_hidden_in_other("a.bin", &noise(1_000_000), true)[0].kind, HiddenKind::Unsearched);
    let picture = [&b"\x89PNG\r\n\x1a\n"[..], &noise(1_000_000)].concat();
    assert!(is_known_binary("a.PNG", &picture) && !is_known_binary("a.canvas", &picture));
    assert!(find_hidden_in_other("a.png", &picture, true).is_empty());
    for start in [&b"ID3\x04"[..], b"\xff\xfb\x90", b"\xff\xf3\x40", b"\xff\xe3\x18"] {
        assert!(is_known_binary("a.mp3", start) && !is_known_binary("a.canvas", start));
    }
    // Control characters do not make a text something else.
    assert!(invisible("a.canvas", &[&"\u{E0069}word\u{1}".repeat(50).into_bytes()[..], b"\xe9"].concat()));
    // An agent can write these too, so the time must not grow faster than their length.
    for unit in ["\u{AD}", "\u{200B}", "\u{AD}\u{34F}", "\u{AD}a", "\0", "\n", "\u{E0061}\n", "<img ", "["] {
        for (path, start) in [("a.pdf", &b"%PDF-1.4\n\xff"[..]), ("a.canvas", b"\xff")] {
            let b = [start, &unit.repeat(3_000_000 / unit.len()).into_bytes()].concat();
            let start = std::time::Instant::now();
            find_hidden_in_other(path, &b, false);
            assert!(start.elapsed().as_secs() < 3, "{unit:?} in {path} takes too long");
        }
    }
}

#[test]
fn a_long_secret_is_judged_whole() {
    let (letters, same) = ("abcdefghij".repeat(60), "a".repeat(600));
    for text in [
        format!("password: \"{letters}42Hx\""),
        format!("password: {letters}42Hx"),
        format!("password: \"{}abc\"", "4".repeat(600)),
        format!("PASSWORD={same}hunter2hunter2abc"),
        format!("xoxb-{}1234567890-abcdefghij", "-".repeat(600)),
    ] {
        let found = scan_secrets(&text);
        assert_eq!(found.len(), 1, "{text}");
        assert!(found[0].length >= 600, "{text}");
    }
    // Two that overlap are reported as one that covers both.
    let two = "sk-ant-123-45-6789sk-ant-SG.SG.abcdefghijklmnopqrstuvwxyz0123456789abcdefghij";
    let found = scan_secrets(two);
    assert_eq!((found.len(), found[0].length), (1, two.len()));
    // Still not a secret: one repeated character, a placeholder, and a word without a digit.
    for text in [format!("PASSWORD={same}"), format!("PASSWORD=example{letters}1"), format!("password: \"{letters}\" 42")] {
        assert!(scan_secrets(&text).is_empty(), "{text}");
    }
}

#[test]
fn the_search_for_secrets_stays_fast() {
    // An agent can write each of these, also without a line end.
    for unit in [
        "xoxb-",
        "xoxb-example-",
        "glpat-",
        "github_pat_",
        "pypi-",
        "SG.",
        "sk-ant-sk-proj-",
        "AIza-",
        "eyJ.",
        "eyJa.eyJb-",
        "PASSWORD=",
        "password=example=",
        "password=\"",
        "password='password=\"",
        "password:",
        "password:1",
        "PASSWORD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "xoxb-----------------------------------------------------------------------------",
        "PASSWORD=hunter2hunter2abc ",
        "token: ",
        "\" ",
        "=",
        "://a:b@",
        "://a:bcd@x ",
        "123 456 789 x ",
        "123-45-6789 ",
        "4111 1111 1111 1111 x ",
        "1-",
        "1",
        "-----BEGIN ",
        "é",
    ] {
        let text = unit.repeat(500_000 / unit.len());
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).chain([0xFF]).collect();
        let start = std::time::Instant::now();
        scan_secrets(&text);
        let one = start.elapsed().as_secs();
        scan_secret_bytes(&wide, true);
        scan_secret_bytes(&wide, false);
        assert!(one < 3 && start.elapsed().as_secs() < 10, "{unit:?} takes too long");
    }
}
