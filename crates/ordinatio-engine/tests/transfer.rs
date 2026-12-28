//! T3-08: documents that go to another instance.
mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_engine::*;

fn docs(p: &Pc, w: &[&str], strip: bool) -> ordinatio_protocol::CpResult<ExportReport> {
    p.tick(1000);
    let all: Vec<String> = w.iter().map(|x| (*x).to_owned()).collect();
    p.e.export_bundle(&p.me(), &Selection::Documents(&all), strip)
}

fn text(r: &ExportReport, path: &str) -> String {
    String::from_utf8(r.bundle.files.iter().find(|f| f.path == path).unwrap_or_else(|| panic!("{path}")).content_base64.0.clone()).unwrap()
}

#[test]
fn from_one_instance_to_another() {
    let p = Pc::new("pc");
    let shared = "---\nvisibility: shared\n---\n";
    p.write("work/b.md", &format!("{shared}# B\n"));
    p.clean_sync();
    let b = p.doc("work/b.md").uri;
    let body = "# A\n\nSee [[UB]].\n\n<!-- if: role=reviewer -->\nonly reviewers\n<!-- endif -->\nend\n".replace("UB", &b.to_string());
    p.write("work/project/alpha/a.md", &format!("---\nvisibility: shared\ntags: [x]\nmodel_policy: approved_cloud\n---\n{body}"));
    p.write("work/project/alpha/secret.md", "---\nvisibility: private\n---\nmine\n");
    p.write("work/project/alpha/names.md", "---\nvisibility: shared\n---\nx\n");
    p.write("work/assets/pic.png", "pixels");
    p.write("work/assets/pic.png.meta.yaml", "tags: [photo]\n");
    p.clean_sync();
    let secret = p.doc("work/project/alpha/secret.md").uri;
    p.write("work/project/alpha/names.md", &format!("---\nvisibility: shared\n---\n[[{secret}|the plan to sell]]\n"));
    p.clean_sync();

    // Nothing private leaves, and nothing that names something private.
    let all = Selection::Project { name: "alpha", domain: None };
    assert_eq!(code(&p.e.export_bundle(&p.me(), &all, false).unwrap_err()), "NotExportable");
    let r = p.e.export_bundle(&p.me(), &all, true).unwrap();
    assert_eq!(r.bundle.files.len(), 1);
    assert_eq!(r.skipped.len(), 2);
    let r = docs(&p, &["work/b.md", "work/project/alpha/a.md", "work/assets/pic.png"], false).unwrap();
    let a = text(&r, "work/project/alpha/a.md");
    for gone in ["owner", "user:me", "visibility", "reviewers", "model_policy", "source_trust"] {
        assert!(!a.contains(gone), "{gone}\n{a}");
    }
    assert!(a.contains("tags: [x]") && a.contains("end"));
    assert!(!text(&r, "work/assets/pic.png.meta.yaml").contains("user:me"));
    assert_eq!(r.bundle, docs(&p, &["work/assets/pic.png", "work/project/alpha/a.md", "work/b.md"], true).unwrap().bundle, "always the same bundle");
    let agent = p.ctx(&["agent:helper", "user:me"]);
    assert!(p.e.export_bundle(&agent, &all, true).is_err());

    // At the other side everything waits, with new addresses.
    let q = Pc::new("other");
    q.tick(5000);
    let i = q.e.import_bundle(&q.me(), &r.bundle, "personal").unwrap();
    assert!(i.skipped.is_empty() && i.imported.len() == 3, "{i:?}");
    let at = |x: &str| format!("{}/{x}", i.folder);
    for x in ["b.md", "project/alpha/a.md", "assets/pic.png", "assets/pic.png.meta.yaml"] {
        let d = q.doc(&at(x));
        assert_eq!(
            (d.tier, d.visibility, d.source_trust, d.no_dream, d.model_policy, d.owner_id.as_str()),
            (Tier::Working, Visibility::Private, SourceTrust::UntrustedExternal, true, ModelPolicy::LocalOnly, "user:me"),
            "{x}"
        );
    }
    let nb = q.doc(&at("b.md")).uri;
    let t = q.read(&at("project/alpha/a.md"));
    assert_ne!(nb, b);
    assert!(t.contains(&format!("[[{nb}]]")) && t.contains("external_ref: scr://work/"), "{t}");
    assert!(q.read(&at("assets/pic.png.meta.yaml")).contains("photo"));
    // What nobody sees in it is named, in the text and in a description.
    let mut b = r.bundle.clone();
    for (path, from, to) in [("work/b.md", "\n---\n", "\n---\n\u{200B}"), ("work/assets/pic.png.meta.yaml", "photo", "pho\u{200B}to")] {
        let f = b.files.iter_mut().find(|f| f.path == path).unwrap();
        f.content_base64.0 = String::from_utf8(f.content_base64.0.clone()).unwrap().replacen(from, to, 1).into_bytes();
        let e = b.manifest.documents.iter_mut().find(|e| e.path == path).unwrap();
        (e.size, e.sha256) = (f.content_base64.0.len() as i64, sha256::sha256_hex(&f.content_base64.0));
    }
    let h = q.e.import_bundle(&q.me(), &b, "personal").unwrap();
    let marked: Vec<_> = h.warnings.iter().flatten().filter(|w| w.error.code == "HiddenText").map(|w| w.path.rsplit('/').next().unwrap()).collect();
    assert_eq!(marked, ["pic.png", "b.md"], "{h:?}");
    let d = q.e.digest(&q.me(), false).unwrap();
    assert!(d.sections.iter().flat_map(|s| &s.items).any(|i| i.what.ends_with("b.md") && i.why.contains("invisible characters")), "{d:?}");
    // The same bundle again changes nothing.
    let again = q.e.import_bundle(&q.me(), &r.bundle, "personal").unwrap();
    assert!(again.imported.is_empty() && again.present.len() == 3 && again.skipped.is_empty(), "{again:?}");
    q.clean_sync();
    q.check();
    p.check();
    // A person vouches for it, and only then can it become a rule.
    q.tick(1000);
    let move_on = |attest| {
        block_on(ordinatio_protocol::ControlPlane::promote(
            &q.e,
            &q.me(),
            ordinatio_protocol::PromoteRequest {
                uri: nb.clone(),
                base_version_id: q.doc(&at("b.md")).current_version_id,
                mode: ordinatio_protocol::PromoteMode::InPlace,
                to_tier: Tier::Canonical,
                to_type: Some("rule".into()),
                to_domain: None,
                to_path: Some("rules/b.md".into()),
                attest_trust: attest,
            },
        ))
    };
    assert!(move_on(false).is_err());
    move_on(true).unwrap();
}

#[test]
fn hostile_bundles() {
    let p = Pc::new("pc");
    p.write("work/a.md", "---\nvisibility: shared\n---\nfine\n");
    p.clean_sync();
    let good = docs(&p, &["work/a.md"], false).unwrap().bundle;
    let q = Pc::new("other");
    let with = |path: &str, text: &str| {
        let mut b = good.clone();
        b.files[0] = BundleFile { path: path.into(), content_base64: base64::Bytes(text.as_bytes().to_vec()) };
        b.manifest.documents[0] =
            BundleEntry { path: path.into(), sha256: sha256::sha256_hex(text.as_bytes()), size: text.len() as i64, ..good.manifest.documents[0].clone() };
        b
    };
    let into = |b: &Bundle| q.e.import_bundle(&q.me(), b, "work");
    // Its frontmatter cannot choose an owner, an address, a tier or a reader.
    let r = into(&with("work/a.md", "---\nowner: user:guest\nvisibility: shared\nshared_with: [everyone]\ntier: canonical\nsource_trust: human_authored\nmodel_policy: approved_cloud\nno_dream: false\npinned: true\nuri: scr://work/rule/01ARZ3NDEKTSV4RRFFQ69G5FAV\n---\nx\n")).unwrap();
    let d = q.doc(&r.imported[0]);
    assert_eq!(
        (d.owner_id.as_str(), d.visibility, d.tier, d.source_trust, d.model_policy, d.no_dream, d.pinned),
        ("user:me", Visibility::Private, Tier::Working, SourceTrust::UntrustedExternal, ModelPolicy::LocalOnly, true, false)
    );
    assert_ne!(d.uri.to_string(), "scr://work/rule/01ARZ3NDEKTSV4RRFFQ69G5FAV");
    for path in ["work/../../rules/a.md", "work//etc/x.md", "work/CON.md", "a.md/../../b.md", "work/run.exe"] {
        let r = into(&with(path, "x\n")).unwrap();
        assert!(r.imported.is_empty() && r.skipped.len() == 1, "{path}: {r:?}");
    }
    let key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLQ");
    let r = into(&with("work/k.md", &format!("key {key}\n"))).unwrap();
    assert!(r.imported.is_empty() && r.skipped.len() == 1);
    let mut b = good.clone();
    b.files[0].content_base64.0.push(b'!');
    assert_eq!(code(&into(&b).unwrap_err()), "DamagedBundle");
    let mut b = good.clone();
    b.manifest.format = 9;
    assert_eq!(code(&into(&b).unwrap_err()), "DamagedBundle");
    let mut b = good.clone();
    b.files.push(b.files[0].clone());
    b.manifest.documents.push(b.manifest.documents[0].clone());
    assert_eq!(code(&into(&b).unwrap_err()), "DamagedBundle");
    q.check();
}
