mod common;
use common::Rng;
use ordinatio_parser::conditional::*;

fn ctx(roles: &[&str]) -> RenderContext {
    RenderContext {
        roles: roles.iter().map(|s| s.to_string()).collect(),
        domain: "acme".into(),
        tier: "canonical".into(),
        capabilities: ["doc:read".to_string()].into(),
        ..Default::default()
    }
}
fn render(b: &str, roles: &[&str]) -> Rendered {
    analyze(b).render(b, &ctx(roles))
}

#[test]
fn branches_and_expressions() {
    let b = "top\n<!-- if: role=a -->\nA\n<!-- elseif: role IN (b, c) AND NOT role=d -->\nB\n<!-- else -->\nC\n<!-- endif -->\nend\n";
    for (r, want) in
        [(&["a"][..], "top\nA\nend\n"), (&["a", "b"], "top\nA\nend\n"), (&["c"], "top\nB\nend\n"), (&["c", "d"], "top\nC\nend\n"), (&[], "top\nC\nend\n")]
    {
        let x = render(b, r);
        assert_eq!((x.text.as_str(), x.errors.len()), (want, 0), "{r:?}");
    }
    for (e, want) in [
        ("role=x OR role=a", true),
        ("NOT (role=a OR role=b)", false),
        ("role=x AND role=x OR role=a", true),
        ("role=x AND (role=x OR role=a)", false),
        ("cap=doc:read", true),
        ("domain=acme AND tier=canonical", true),
        ("project=alpha", false),
        ("NOT NOT role=a", true),
    ] {
        let b = format!("<!-- if: {e} -->Y<!-- endif -->");
        let x = render(&b, &["a"]);
        assert!(x.errors.is_empty(), "{e}: {:?}", x.errors);
        assert_eq!(x.text == "Y", want, "{e}");
    }
}

#[test]
fn malformed_markup_never_shows_the_affected_text() {
    let deep = format!("{}SECRET{}", "<!-- if: role=a -->".repeat(5), "<!-- endif -->".repeat(5));
    let huge = format!("<!-- if: {}role=a -->SECRET<!-- endif -->", "NOT ".repeat(100_000));
    let nest = "<!-- if: role=a -->".repeat(50_000);
    let paren = format!("<!-- if: {} -->SECRET<!-- endif -->", "(".repeat(100_000));
    for b in [
        "x <!-- if: role=a -->SECRET",
        "x <!-- if: role=a SECRET",
        "x <!-- if: rank=a -->SECRET<!-- endif -->",
        "x <!-- if: role==a -->SECRET<!-- endif -->",
        "x <!-- if: role = a -->SECRET<!-- endif -->",
        "x <!-- if: role=a XOR role=b -->SECRET<!-- endif -->",
        "x <!-- if: role=a and role=b -->SECRET<!-- endif -->",
        "x <!-- if: (role=a -->SECRET<!-- endif -->",
        "x <!-- if: role IN (a -->SECRET<!-- endif -->",
        "x <!-- if: -->SECRET<!-- endif -->",
        "x <!-- if:role=a -->SECRET<!-- endif -->",
        "x <!-- if role=a -->SECRET<!-- endif -->",
        "x <!-- IF: role=a -->SECRET<!-- endif -->",
        "x <!--if : role=a-->SECRET<!--endif-->",
        "x <!-- if: role=a -->SECRET<!-- end if -->",
        "x <!-- if: role=a -->SECRET<!-- endif: -->",
        "x <!-- if: role=a -->q<!-- else -->q<!-- else -->SECRET<!-- endif -->",
        "x <!-- if: role=a -->q<!-- else -->q<!-- elseif: role=a -->SECRET<!-- endif -->",
        "x <!-- if: role=a -->q<!-- else if: role=a -->SECRET<!-- endif -->",
        "SECRET <!-- endif --> y",
        "<!-- else -->SECRET<!-- endif --> y",
        "<!-- elseif: role=a -->SECRET y",
        "SECRET<!-- else --><!-- if: role=a -->q<!-- endif -->SECRET<!-- endif --> y",
        &deep,
        &huge,
        &nest,
        &paren,
    ] {
        let short: String = b.chars().take(90).collect();
        let a = analyze(b);
        assert!(a.has_conditionals, "{short}");
        assert!(!a.errors.is_empty(), "{short}");
        assert!(!a.render(b, &ctx(&["a", "b"])).text.contains("SECRET"), "{short}");
    }
}

#[test]
fn code_and_prose_are_not_tags() {
    for b in [
        "`<!-- if: role=a -->`",
        "``a ` <!-- if: role=a -->``",
        "```\n<!-- if: role=a -->\n```\n",
        "~~~~ md\n<!-- if: role=a -->\n~~~\n~~~~\n",
        "- item\n\n  ```\n  <!-- if: role=a -->\n  ```\n",
        "10. item\n    ```\n    <!-- if: role=a -->\n    ```\n",
        "> ```\n> <!-- if: role=a -->\n> ```\n",
        "<!-- if you read this, hello -->",
        "<!-- else we would be lost -->",
        "<!-- ordinary comment -->",
    ] {
        let a = analyze(b);
        assert!(!a.has_conditionals, "{b}");
        assert_eq!(a.render(b, &ctx(&[])).text, b);
    }
}

#[test]
fn tricky_markdown_cannot_disable_a_live_tag() {
    let tail = "<!-- if: role=a -->\nSECRET\n<!-- endif -->\n";
    for pre in [
        "```\nnever closed\n",
        "\\`",
        "`\n\n",
        "`open\n",
        "<!--\n```\n-->\n",
        "<!-- c --> `",
        "<div>\n```\n</div>\n\n",
        "<pre>\n\n```\n</pre>\n\n",
        "> ```\n",
        "- ```\n",
        "- ```\nx\n",
        "    ```\n",
        "``` a`b\n",
        "1. x\n    ```\n    y\n    ```\n",
        "~~~\n~~\n~~~\n",
    ] {
        for post in ["", "```\n", "`\n", "~~~\n"] {
            if pre.contains("never closed") && post.starts_with("```") {
                continue; // That is a complete code block, so the tag really is code.
            }
            let b = format!("{pre}{tail}{post}");
            assert!(!render(&b, &[]).text.contains("SECRET"), "{b}");
        }
    }
}

#[test]
fn errors_point_at_the_problem() {
    let a = analyze("one\ntwo é <!-- if: role=a XOR -->x<!-- endif -->");
    assert_eq!((a.errors[0].line, a.errors[0].column), (2, 23));
    let p = a.errors[0].payload("rules/x.md", 10);
    assert!(p.what.contains("line 12, column 23") && p.fix_command.contains("<!-- if: role=reviewer -->"));
}

/// Builds a random valid document and, separately, what each reader should see.
fn build(r: &mut Rng, depth: usize, roles: &[&str], live: bool, src: &mut String, want: &mut String, n: &mut usize) {
    for _ in 0..r.below(4) + 1 {
        if depth < MAX_NESTING && r.below(3) == 0 {
            let nl = if r.below(2) == 0 { "\n" } else { "" };
            if !nl.is_empty() && !src.is_empty() && !src.ends_with('\n') {
                src.push('\n');
                if live {
                    want.push('\n');
                }
            }
            let mut taken = false;
            for k in 0..r.below(3) + 1 {
                let role = *r.pick(&["a", "b", "c"]);
                let neg = r.below(4) == 0;
                let word = if k == 0 { "if" } else { "elseif" };
                src.push_str(&format!("<!-- {word}: {}role={role} -->{nl}", if neg { "NOT " } else { "" }));
                let hit = !taken && (roles.contains(&role) != neg);
                taken |= hit;
                build(r, depth + 1, roles, live && hit, src, want, n);
                if !nl.is_empty() && !src.ends_with('\n') {
                    src.push('\n');
                    if live && hit {
                        want.push('\n');
                    }
                }
            }
            src.push_str(&format!("<!-- endif -->{nl}"));
        } else {
            *n += 1;
            let t = format!("t{n}{}", r.pick(&[" ", ".\n", " [[scr://x/y/01JGY8X9K2M4N5P6Q7R8S9T0V1]] ", " é "]));
            src.push_str(&t);
            if live {
                want.push_str(&t);
            }
        }
    }
}

#[test]
fn random_documents_match_an_independent_model() {
    let mut r = Rng(7);
    for _ in 0..20_000 {
        let roles: Vec<&str> = ["a", "b", "c"].into_iter().filter(|_| r.below(2) == 0).collect();
        let (mut src, mut want, mut n) = (String::new(), String::new(), 0);
        build(&mut r, 0, &roles, true, &mut src, &mut want, &mut n);
        let x = render(&src, &roles);
        assert!(x.errors.is_empty(), "{src}\n{:?}", x.errors);
        // A tag alone on its line takes the line break with it, so compare text only.
        let flat = |s: &str| s.replace('\n', "");
        assert_eq!(flat(&x.text), flat(&want), "roles {roles:?}\n{src}");
    }
}

#[test]
fn cutting_or_damaging_a_document_never_reveals_guarded_text() {
    let mut r = Rng(99);
    let guard = "<!-- if: role=nobody -->";
    for _ in 0..30_000 {
        // Text marked SECRET always sits directly inside a guard no reader passes.
        let mut s = String::new();
        for _ in 0..r.below(6) + 1 {
            if r.below(6) == 0 {
                // A complete code block, starting on its own line.
                s.push_str("\n```\ncode\n```\n");
            }
            s.push_str(r.pick(&["a ", "\n", "\n\n", "- x\n", "> q\n", "# h\n", "<div>\n", "`c` ", "\\*"]));
            if r.below(2) == 0 {
                if r.below(2) == 0 && !s.ends_with('\n') {
                    s.push('\n');
                }
                s.push_str(guard);
                s.push_str(r.pick(&["SECRET", "\nSECRET\n", " `x` SECRET ", "\n```\nSECRET\n```\n"]));
                s.push_str(r.pick(&["<!-- endif -->", "<!-- endif -->\n", "<!-- endiff -->", "<!-- end if -->", ""]));
            }
        }
        let mut cut = r.below(s.len() + 1);
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        for t in [&s[..], &s[..cut]] {
            assert!(!render(t, &["a"]).text.contains("SECRET"), "{t:?}");
        }
    }
}

#[test]
fn token_soup_never_panics() {
    let toks = [
        "<!--",
        "-->",
        " if: ",
        "elseif:",
        "else",
        "endif",
        "role=a",
        "role IN (",
        ")",
        "`",
        "```",
        "\n",
        "~~~",
        "> ",
        "- ",
        "  ",
        "\t",
        "é",
        "\\",
        "NOT ",
        " AND ",
        "[[",
        "]]",
        "<pre>",
        "</pre>",
        "1. ",
        "\r\n",
        "\u{0}",
        "😀",
    ];
    let mut r = Rng(5);
    for _ in 0..60_000 {
        let s: String = (0..r.below(25)).map(|_| *r.pick(&toks)).collect();
        let _ = render(&s, &["a"]);
        let _ = common::heal(&s, "a.md");
        let _ = common::heal(&format!("---\n{s}\n---\n{s}"), "a.md");
    }
}
