//! T3-01: `<file>.meta.yaml` next to a file that has no frontmatter.
mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_engine::*;
use ordinatio_protocol::*;
use ordinatio_store::*;

const PIC: &str = "work/assets/plan.png";
const META: &str = "work/assets/plan.png.meta.yaml";

#[test]
fn a_description_guards_its_file() {
    let p = Pc::new("pc");
    p.write("work/a.md", "one\n");
    p.clean_sync();
    let a = p.doc("work/a.md").uri;
    // Both files are new. The file must never have been visible with other settings.
    p.write(PIC, "bytes");
    p.write(META, &format!("visibility: private\nno_dream: true\nmodel_policy: none\ntitle: Floor plan\ntags: [house, zebra]\nrefs: [{a}]\n"));
    let r = p.clean_sync();
    assert_eq!(r.saved, [META, PIC]);
    let d = p.doc(PIC);
    assert_eq!((d.visibility, d.no_dream, d.model_policy, d.source_trust), (Visibility::Private, true, ModelPolicy::None, SourceTrust::UntrustedExternal));
    assert_eq!(p.versions(PIC), 1);
    let t = p.read(META);
    assert!(t.contains(&format!("uri: {}", d.uri)) && t.contains("title: Floor plan") && !t.contains("---"), "{t}");
    assert_eq!(p.doc(META).visibility, Visibility::Private);
    assert!(p.clean_sync().saved.is_empty());

    // What it says is found, and is about the file.
    let q = p.e.store.query_quads(&p.me(), &QuadFilter::default(), p.e.now()).unwrap();
    assert!(q.iter().any(|q| q.subject == d.uri.to_string() && q.object_value == a.to_string()), "{q:?}");
    let find = |ctx: &CallerContext, w: &str| {
        let q = SearchRequest { query: w.into(), domain: None, project: None, doc_type: None, tier: None, limit: 10, active_slice: None };
        block_on(p.e.search(ctx, q)).unwrap().hits.len()
    };
    assert_eq!((find(&p.me(), "zebra"), find(&p.me(), "floor")), (1, 1));
    let agent = p.ctx(&["agent:helper", "user:me"]);
    assert_eq!(find(&agent, "zebra"), 0);
    let sees = |ctx: &CallerContext, x: &str| p.e.store.get_by_uri(ctx, &p.doc(x).uri, p.e.now()).unwrap().document().is_some();
    assert!(!sees(&agent, PIC) && !sees(&agent, META));

    // A changed line changes the file, without a new object.
    p.write(META, &t.replace("no_dream: true", "no_dream: false").replace("model_policy: none", "model_policy: local_only"));
    p.clean_sync();
    let n = p.doc(PIC);
    assert_eq!((n.no_dream, n.model_policy, &n.uri, &n.blob_sha256), (false, ModelPolicy::LocalOnly, &d.uri, &d.blob_sha256));
    assert_eq!(p.read(PIC), "bytes");
    // New bytes keep all settings.
    p.write(PIC, "other bytes");
    p.clean_sync();
    assert_eq!((p.doc(PIC).visibility, p.doc(PIC).uri), (Visibility::Private, d.uri));
    p.check();
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn sharing_covers_both() {
    let p = Pc::new("pc");
    p.write(PIC, "bytes");
    p.write(META, "visibility: private\n");
    p.clean_sync();
    let old = p.read(META);
    let guests = [p.e.grantee("group:household").unwrap()];
    p.e.share(&p.me(), META, &guests, false, false, true).unwrap();
    for x in [PIC, META] {
        assert_eq!(p.doc(x).visibility, Visibility::Scoped, "{x}");
    }
    p.clean_sync();
    assert!(p.read(META).contains("visibility: scoped") && p.read(META).contains("shared_with"));
    // An edit that began before the share keeps it.
    let m = p.doc(META);
    let first = p.e.store.versions(&p.me(), &m.uri).unwrap().iter().find(|v| v.parent_version_id.is_none()).unwrap().version_id.clone();
    let mut o = SaveOptions::default();
    o.fork = true;
    p.tick(1000);
    p.e.save(&p.me(), "work", "assets/plan.png.meta.yaml", format!("{old}tags: [x]\n").as_bytes(), Some(&first), o).unwrap();
    assert_eq!(p.doc(PIC).visibility, Visibility::Scoped);
    p.clean_sync();
    // Revoking the file revokes the description.
    p.e.unshare(&p.me(), PIC, &[], false, true).unwrap();
    let r = p.e.share(&p.me(), "work/assets/", &[], false, true, true).unwrap();
    assert_eq!(r.changed.len(), 1, "{r:?}");
    assert_eq!((p.doc(META).visibility, p.e.shared_documents(&p.me()).unwrap().len()), (Visibility::Shared, 1));
    let r = p.e.unshare(&p.me(), "work/assets/", &[], true, true).unwrap();
    assert_eq!(r.changed.len(), 1, "{r:?}");
    for x in [PIC, META] {
        assert_eq!(p.doc(x).visibility, Visibility::Private, "{x}");
        assert!(p.e.store.grants(&p.me(), &p.doc(x).uri).unwrap().is_empty());
    }
    p.clean_sync();
    p.check();
}

#[test]
fn a_description_gives_no_rights() {
    let p = Pc::new("pc");
    p.write(PIC, "bytes");
    p.write("work/assets/open.png", "bytes 2");
    p.write("work/assets/open.png.meta.yaml", "visibility: shared\n");
    p.write(META, "visibility: private\n");
    p.clean_sync();
    let agent = p.ctx(&["agent:helper", "user:me"]);
    // Neither whether a private file exists, nor what it says.
    let probe = |path: &str| p.commit(&agent, "work", path, "tags: [a]\n", None).unwrap_err();
    p.delete(META);
    p.clean_sync();
    assert_eq!(code(&probe("assets/plan.png.meta.yaml")), "PathConflictOrDenied");
    // Weaker protection needs the same right as anywhere else.
    let m = p.doc("work/assets/open.png.meta.yaml");
    let t = p.read("work/assets/open.png.meta.yaml");
    let weaker = t.replace("model_policy: local_only", "model_policy: approved_cloud");
    assert_ne!(t, weaker);
    assert!(p.commit(&agent, "work", &m.path, &weaker, Some(&m.current_version_id)).is_err());
    assert_eq!(p.doc("work/assets/open.png").model_policy, ModelPolicy::LocalOnly);
    // What is no list of settings is refused with an explanation.
    for bad in ["just words\n", "visibility: open\n", "a: 1\n---\nmore\n", "tags: [a\n"] {
        p.write("work/assets/open.png.meta.yaml", bad);
        let r = p.sync();
        assert_eq!(r.errors.len(), 1, "{bad:?} {:?}", r.errors);
    }
    // Without a file to describe it, it is an ordinary unknown type.
    p.write("work/notes.meta.yaml", "a: 1\n");
    assert!(p.sync().errors.iter().any(|e| e.1.code == "UnsupportedFile"));
}
