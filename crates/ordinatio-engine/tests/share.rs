//! Sharing, revoking, and what must never undo a revocation.
mod common;
use common::*;
use ordinatio_core::*;
use ordinatio_engine::*;
use ordinatio_store::MetadataStore;
use std::fs;

const NOTE: &str = "personal/note.md";

fn reads(p: &Pc, who: &[&str], rel: &str) -> bool {
    p.e.find(&p.ctx(who), rel).is_ok()
}
fn to(p: &Pc, names: &[&str]) -> Vec<Grantee> {
    names.iter().map(|n| p.e.grantee(n).unwrap()).collect()
}
fn paths(v: &[ShareItem]) -> Vec<&str> {
    v.iter().map(|i| i.path.as_str()).collect()
}
/// `user:guest` writes and owns a private note.
fn guest_note(p: &Pc, rel: &str, body: &str) {
    p.write(rel, body);
    p.tick(1000);
    let r = p.e.sync(&p.ctx(&["user:guest"]), false).unwrap();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
}
/// Everything that a sync service would carry over, for one side after the other.
fn carry(from: &Pc, to: &Pc, files: bool) {
    for (rel, b) in tree(&from.root()) {
        let f = to.root().join(&rel);
        // Each machine writes only its own journal, so the longer copy is the newer one.
        let newer = fs::metadata(&f).map_or(0, |m| m.len()) < b.len() as u64;
        if if rel.starts_with(".ordinatio/") { newer } else { files } {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b).unwrap();
        }
    }
}

#[test]
fn people_share_and_revoke_their_own_notes() {
    let p = Pc::new("pc");
    guest_note(&p, NOTE, "# Note\nold secret\n");
    guest_note(&p, NOTE, &p.read(NOTE).replace("old secret", "new text"));
    let (guest, before) = (p.ctx(&["user:guest"]), p.read(NOTE));
    assert!(!guest.capabilities.contains(&Capability::DocChangeVisibility));
    let private = ["user:me"];
    assert!(!reads(&p, &private, NOTE), "a private note is private");
    // Neither others nor the owner's agent can share it.
    assert_eq!(code(&p.e.share(&p.me(), NOTE, &[], false, false, true).unwrap_err()), "NotFound");
    let agent = p.ctx(&["agent:helper", "user:guest"]);
    let e = p.e.share(&agent, NOTE, &[], false, false, true).unwrap_err();
    assert!(["NotFound", "NotYours"].contains(&code(&e)), "{e:?}");

    let r = p.e.share(&guest, NOTE, &to(&p, &["user:me"]), false, false, true).unwrap();
    assert_eq!((r.changed[0].visibility, r.changed[0].shared_with.as_slice()), (Visibility::Scoped, &["user:me".to_owned()][..]));
    assert!(p.read(NOTE).contains("\nvisibility: scoped\n") && p.read(NOTE).contains("\nshared_with: [\"user:me\"]\n"), "{}", p.read(NOTE));
    let d = p.e.find(&p.me(), NOTE).expect("now readable");
    // What was written before the note was shared stays private.
    let old = p.e.store.versions(&guest, &d.uri).unwrap()[0].version_id.clone();
    let mut other = p.me();
    other.capabilities.remove(&Capability::DocChangeVisibility);
    assert!(p.e.old_text_for(&other, &d, &old).is_err());
    let t = p.read(NOTE).replace("new text", "changed");
    assert!(p.commit(&p.me(), "personal", "note.md", &t, Some(&d.current_version_id)).is_err(), "reading is not editing");
    p.e.share(&guest, NOTE, &to(&p, &["user:me"]), true, false, true).unwrap();
    let d = p.doc(NOTE);
    p.commit(&p.me(), "personal", "note.md", &p.read(NOTE).replace("new text", "changed"), Some(&d.current_version_id)).unwrap();
    assert!(p.read(NOTE).contains("shared_with: [\"user:me (edit)\"]"), "an edit by someone else keeps the shares");

    p.e.share(&guest, NOTE, &[], false, false, true).unwrap();
    assert!(p.read(NOTE).contains("shared_with: [\"everyone\", \"user:me (edit)\"]"));
    assert_eq!(p.e.shared_documents(&guest).unwrap()[0].shares.len(), 2);
    assert!(p.e.share(&guest, NOTE, &[], false, false, true).unwrap().changed.is_empty(), "sharing twice changes nothing");
    p.e.unshare(&guest, NOTE, &to(&p, &["everyone"]), false, true).unwrap();
    assert_eq!(p.doc(NOTE).visibility, Visibility::Scoped);
    p.check();
    p.e.unshare(&guest, NOTE, &[], false, true).unwrap();
    assert!(!reads(&p, &private, NOTE));
    assert_eq!(p.read(NOTE), before.replace("new text", "changed"), "the file looks as it did before it was shared");
    assert!(p.e.store.grants(&guest, &p.doc(NOTE).uri).unwrap().is_empty() && p.e.shared_documents(&guest).unwrap().is_empty());
    p.check();
    assert_eq!(code(&p.e.grantee("user:nobody").unwrap_err()), "UnknownGrantee");
    assert_eq!(code(&p.e.share(&guest, NOTE, &[], true, false, true).unwrap_err()), "WriteNeedsNames");
}

#[test]
fn the_visibility_line_can_be_edited_too() {
    let p = Pc::new("pc");
    p.write(NOTE, "# Note\n");
    p.clean_sync();
    p.write(NOTE, &p.read(NOTE).replace("visibility: private", "visibility: shared"));
    p.clean_sync();
    assert!(p.read(NOTE).contains("shared_with: [\"everyone\"]"));
    // `shared_with` only reports.
    p.write(NOTE, &p.read(NOTE).replace("[\"everyone\"]", "[\"user:guest\"]"));
    let r = p.clean_sync();
    assert_eq!(r.warnings[0].1.code, "SharedWithIsGenerated");
    assert!(p.read(NOTE).contains("shared_with: [\"everyone\"]"));
    // A lost line decides nothing.
    p.write(NOTE, &p.read(NOTE).replace("visibility: shared\n", ""));
    p.clean_sync();
    assert_eq!(p.doc(NOTE).visibility, Visibility::Shared);
    p.write(NOTE, &p.read(NOTE).replace("visibility: shared", "visibility: private"));
    p.clean_sync();
    assert!(!p.read(NOTE).contains("shared_with"));
    assert!(!reads(&p, &["user:guest"], NOTE));
    p.check();
}

#[test]
fn nothing_stands_in_the_way_of_revoking() {
    let p = Pc::new("pc");
    p.write(NOTE, "# Note\n");
    p.clean_sync();
    p.e.share(&p.me(), NOTE, &[], false, false, true).unwrap();
    // Unsaved edits are neither lost nor a reason to refuse, and do not share again.
    p.write(NOTE, &(p.read(NOTE) + "more\n"));
    assert_eq!(code(&p.e.share(&p.me(), NOTE, &to(&p, &["user:guest"]), false, false, true).unwrap_err()), "UnsavedEdits");
    p.e.unshare(&p.me(), NOTE, &[], false, true).unwrap();
    assert!(!reads(&p, &["user:guest"], NOTE));
    assert!(p.read(NOTE).contains("more"));
    let r = p.clean_sync();
    assert!(r.conflicts.is_empty(), "{:?}", r.conflicts);
    let t = p.read(NOTE);
    assert!(t.contains("visibility: private") && t.ends_with("more\n") && !t.contains("shared_with"), "{t}");
    assert!(!reads(&p, &["user:guest"], NOTE));
    p.check();
}

#[test]
fn an_edit_from_elsewhere_does_not_undo_a_revocation() {
    for received_first in [false, true] {
        let (a, b) = (Pc::new("a"), Pc::new("b"));
        a.write(NOTE, "# Note\n");
        a.clean_sync();
        a.e.share(&a.me(), NOTE, &[], false, false, true).unwrap();
        carry(&a, &b, true);
        b.clean_sync();
        a.tick(5_000);
        a.e.unshare(&a.me(), NOTE, &[], false, true).unwrap();
        // B edits the text that still says `shared`, later and without knowing.
        b.tick(60_000);
        b.write(NOTE, &(b.read(NOTE) + "from b\n"));
        if received_first {
            carry(&a, &b, false);
        }
        b.clean_sync();
        carry(&b, &a, false);
        carry(&a, &b, false);
        for p in [&a, &b, &a, &b] {
            p.clean_sync();
            carry(&a, &b, false);
            carry(&b, &a, false);
        }
        for p in [&a, &b] {
            p.clean_sync();
            let t = p.read(NOTE);
            assert_eq!(p.doc(NOTE).visibility, Visibility::Private, "{}", p.name);
            assert!(t.contains("visibility: private") && t.ends_with("from b\n") && !t.contains("shared_with"), "{t}");
            assert!(p.e.store.forks().unwrap().is_empty(), "sharing and editing do not conflict");
            p.check();
        }
        assert_eq!(dump(&a.e), dump(&b.e));
    }
}

/// The sync service may deliver an old file long before the journal that explains it.
#[test]
fn an_old_file_that_arrives_first_shares_nothing() {
    let (a, b) = (Pc::new("a"), Pc::new("b"));
    a.write(NOTE, "# Note\n");
    a.clean_sync();
    a.e.share(&a.me(), NOTE, &[], false, false, true).unwrap();
    let old = a.read(NOTE);
    a.tick(5_000);
    a.e.unshare(&a.me(), NOTE, &[], false, true).unwrap();
    b.tick(3_600_000);
    b.write(NOTE, &old);
    b.clean_sync();
    for _ in 0..3 {
        carry(&a, &b, false);
        carry(&b, &a, false);
        a.clean_sync();
        b.clean_sync();
    }
    for p in [&a, &b] {
        assert_eq!(p.doc(NOTE).visibility, Visibility::Private, "{}", p.name);
        assert!(p.read(NOTE).contains("visibility: private"));
        p.check();
    }
}

#[test]
fn recursive_shares_are_revoked_exactly() {
    let p = Pc::new("pc");
    guest_note(&p, "personal/theirs.md", "# Theirs\n");
    p.e.share(&p.ctx(&["user:guest"]), "personal/theirs.md", &to(&p, &["user:me"]), false, false, true).unwrap();
    for f in ["d", "c", "b", "far"] {
        p.write(&format!("personal/x/{f}.md"), &format!("# {f}\n"));
        p.clean_sync();
    }
    let link = |f: &str| format!("[[{}]]", p.doc(f).uri);
    p.write("personal/x/c.md", &(p.read("personal/x/c.md") + &link("personal/x/d.md")));
    p.write("personal/x/b.md", &(p.read("personal/x/b.md") + &link("personal/x/c.md")));
    p.clean_sync();
    p.write("personal/a.md", &format!("# A\n{} {}\n", link("personal/x/b.md"), link("personal/theirs.md")));
    p.clean_sync();
    p.write("personal/x/d.md", &(p.read("personal/x/d.md") + &link("personal/a.md")));
    p.clean_sync();
    let (me, guest) = (p.me(), ["user:guest"]);
    let with = to(&p, &["group:household"]);
    let see = |f: &str| reads(&p, &guest, &format!("personal/x/{f}.md"));

    let before = dump(&p.e);
    let r = p.e.share(&me, "personal/a.md", &with, false, true, false).unwrap();
    assert_eq!(paths(&r.changed), ["personal/a.md", "personal/x/b.md", "personal/x/c.md", "personal/x/d.md"]);
    assert_eq!(before, dump(&p.e), "a preview changes nothing");
    p.e.share(&me, "personal/x/c.md", &to(&p, &["user:guest"]), false, false, true).unwrap();
    let r = p.e.share(&me, "personal/a.md", &with, false, true, true).unwrap();
    assert_eq!((r.changed.len(), r.skipped[0].path.as_str()), (4, "personal/theirs.md"), "other people's documents are left out");
    assert!(see("b") && see("c") && see("d") && !see("far"));
    p.check();

    // Revoking the start alone says what is still open.
    assert_eq!(p.e.unshare(&me, "personal/a.md", &[], false, false).unwrap().dependents, 3);
    // The start may get another address meanwhile.
    p.rename("personal/a.md", "personal/moved.md");
    p.clean_sync();
    let r = p.e.unshare(&me, "personal/moved.md", &[], true, true).unwrap();
    assert_eq!((r.changed.len(), paths(&r.still_shared)), (4, vec!["personal/x/c.md"]), "a share of its own stays");
    assert!(!see("b") && see("c") && !see("d"));
    p.e.unshare(&me, "personal/x/c.md", &[], false, true).unwrap();
    p.check();

    // Folders.
    assert_eq!(code(&p.e.share(&me, "personal/x", &[], false, false, true).unwrap_err()), "FolderNeedsRecursive");
    let r = p.e.share(&me, "files/personal/x/", &[], false, true, true).unwrap();
    assert_eq!(r.changed.len(), 4);
    assert!(see("far") && !reads(&p, &guest, "personal/moved.md"));
    p.delete("personal/x/far.md");
    let far = p.doc("personal/x/far.md");
    p.clean_sync();
    let r = p.e.unshare(&me, "personal/x", &[], true, true).unwrap();
    assert_eq!((r.changed.len(), r.still_shared.len()), (4, 0), "deleted documents are covered too");
    assert!(!see("b") && !see("c") && !see("d"));
    let far = p.e.store.get_unchecked(&far.uri.to_string()).unwrap().unwrap();
    assert!(far.deleted_at.is_some() && far.visibility == Visibility::Private);
    p.clean_sync();
    p.check();
}

#[test]
fn sharing_says_when_it_does_not_help() {
    let p = Pc::new("pc");
    p.write("work/n.md", "# N\n");
    p.clean_sync();
    let r = p.e.share(&p.me(), "work/n.md", &to(&p, &["user:guest"]), false, false, true).unwrap();
    assert_eq!(r.warnings[0].code, "StillNoAccess");
    assert!(!reads(&p, &["user:guest"], "work/n.md"));
}
