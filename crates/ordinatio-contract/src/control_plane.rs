//! What every [`ControlPlane`] must do, whether it runs in the same process or behind
//! HTTP. Uses the configuration in `examples/scriptorium-personal`.

use ordinatio_core::*;
use ordinatio_protocol::*;
use std::collections::BTreeMap;

/// A control plane under test, and the callers that may use it. A chain starts with the
/// acting principal.
pub trait Bench {
    type C: ControlPlane;
    fn plane(&self) -> &Self::C;
    fn caller(&self, chain: &[&str]) -> CallerContext;
}

fn wait<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

struct T<'a, B: Bench> {
    b: &'a B,
}

impl<B: Bench> T<'_, B> {
    fn commit(&self, who: &[&str], path: &str, text: &str, base: Option<&str>) -> CpResult<CommitResponse> {
        let (domain, path) = path.split_once('/').unwrap();
        let q = CommitRequest {
            domain: domain.into(),
            path: path.into(),
            content_base64: base64::Bytes(text.as_bytes().to_vec()),
            base_version_id: base.map(str::to_owned),
            mime_type: None,
        };
        wait(self.b.plane().commit(&self.b.caller(who), q))
    }
    fn manifest(&self, who: &[&str], slice: &str) -> SliceManifest {
        let q = SliceManifestRequest { slice_id: slice.into(), budget: None, index_mode: None };
        wait(self.b.plane().get_slice_manifest(&self.b.caller(who), q)).unwrap()
    }
    fn blobs(&self, who: &[&str], shas: &[&str]) -> BTreeMap<String, Vec<u8>> {
        let q = GetBlobsRequest { sha256s: shas.iter().map(|s| (*s).to_owned()).collect() };
        let r = wait(self.b.plane().get_blobs(&self.b.caller(who), q)).unwrap();
        r.blobs.into_iter().map(|b| (b.sha256, b.content_base64.expect("small objects come with the answer").0)).collect()
    }
    /// The slice as files.
    fn tree(&self, who: &[&str], slice: &str) -> BTreeMap<String, (String, FileMode)> {
        let m = self.manifest(who, slice);
        let shas: Vec<&str> = m.entries.iter().map(|e| e.blob_sha256.as_str()).collect();
        let b = self.blobs(who, &shas);
        let mut out = BTreeMap::new();
        for e in &m.entries {
            let bytes = &b[&e.blob_sha256];
            assert_eq!(sha256::sha256_hex(bytes), e.blob_sha256);
            assert_eq!(bytes.len() as i64, e.size, "{}", e.path);
            out.insert(e.path.clone(), (String::from_utf8_lossy(bytes).into_owned(), e.mode));
        }
        out
    }
    fn events(&self, who: &[&str], since: i64) -> Vec<SequencedEvent> {
        let q = EventsSinceRequest { slice_id: "work".into(), since_seq: since };
        wait(self.b.plane().events_since(&self.b.caller(who), q)).unwrap()
    }
    fn search(&self, who: &[&str], q: &str) -> Vec<String> {
        let q = SearchRequest { query: q.into(), domain: None, project: None, doc_type: None, tier: None, limit: 20, active_slice: Some("work".into()) };
        wait(self.b.plane().search(&self.b.caller(who), q)).unwrap().hits.into_iter().map(|h| h.path).collect()
    }
}

fn fails<X: std::fmt::Debug>(r: CpResult<X>, status: u32, code: &str) -> ErrorPayload {
    let e = r.unwrap_err();
    assert_eq!((e.status, e.error.code.as_str()), (status, code), "{e:?}");
    // T4-10: every failure says what happened, why, and what to do.
    assert!(!e.error.what.is_empty() && !e.error.why.is_empty() && !e.error.fix_command.is_empty(), "{e:?}");
    *e.error
}

const ME: &[&str] = &["user:me"];
const HELPER: &[&str] = &["agent:helper", "user:me"];

/// Runs every check on one new instance.
pub fn control_plane_contract<B: Bench>(b: &B) {
    let t = T { b };

    // Commit: heals, stores, and refuses a stale base.
    let a = t.commit(ME, "work/a.md", "---\nvisibility: shared\n---\n# Walrus\nfirst\n", None).unwrap();
    let healed = String::from_utf8(a.normalized_base64.clone().expect("frontmatter was added").0).unwrap();
    assert!(healed.contains(&format!("uri: {}\n", a.uri)) && healed.contains("owner: user:me"), "{healed}");
    let second = healed.replace("first", "second");
    let b1 = t.commit(ME, "work/a.md", &second, Some(&a.version_id)).unwrap();
    assert_eq!((&b1.uri, b1.normalized_base64.is_none()), (&a.uri, true), "a complete text comes back unchanged");
    assert!(b1.seq > a.seq);
    let e = fails(t.commit(ME, "work/a.md", &healed, Some(&a.version_id)), 409, "VersionConflict");
    let current = e.details.as_ref().and_then(|d| d.get("current_version_id")).and_then(json::Json::as_str);
    assert_eq!(current, Some(b1.version_id.as_str()));
    fails(t.commit(ME, "work/a.md", "other\n", None), 409, "VersionConflict");
    // The same text again makes no version.
    assert_eq!(t.commit(ME, "work/a.md", &second, Some(&b1.version_id)).unwrap().version_id, b1.version_id);

    // Refused before anything is stored.
    let key = format!("key ghp_{}\n", "a1B2".repeat(9));
    let e = fails(t.commit(ME, "work/k.md", &key, None), 422, "SecretDetected");
    assert!(!format!("{e:?}").contains("ghp_a1B2a1B2"), "the answer does not repeat the secret");
    fails(t.commit(ME, "work/../x.md", "x\n", None), 422, "InvalidPath");
    fails(t.commit(ME, "work/c.md", "<!-- if: role=x -->\nopen\n", None), 422, "ConditionalSyntax");
    fails(t.commit(ME, "nowhere/x.md", "x\n", None), 409, "PathConflictOrDenied");

    // Slices: agents get what is shared, with rights per file and generated views.
    let hidden = t.commit(ME, "work/private.md", "walrus secret\n", None).unwrap().uri;
    let cond = "---\nvisibility: shared\n---\nplain\n<!-- if: role=boss -->\nBONUS\n<!-- endif -->\n";
    t.commit(ME, "work/cond.md", cond, None).unwrap();
    let mine = t.tree(ME, "work");
    let theirs = t.tree(HELPER, "work");
    assert!(mine.contains_key("private.md") && mine["cond.md"].0.contains("BONUS"));
    assert!(!theirs.contains_key("private.md") && theirs["cond.md"].0.contains("plain") && !theirs["cond.md"].0.contains("BONUS"));
    assert_eq!((theirs["a.md"].1, theirs["cond.md"].1), (FileMode::ReadWrite, FileMode::ReadOnly));
    let m = t.manifest(ME, "work");
    let private = m.entries.iter().find(|e| e.path == "private.md").unwrap().blob_sha256.clone();
    let raw = m.entries.iter().find(|e| e.path == "cond.md").unwrap().blob_sha256.clone();
    assert!(t.blobs(HELPER, &[&private, &raw, &"0".repeat(64)]).is_empty(), "a hash is no key");
    let gen_ = |n: &str| m.synthesized.iter().find(|f| f.path == n).map(|f| f.content.clone()).unwrap_or_default();
    assert!(gen_("_index.md").contains("private.md") && m.synthesized.iter().any(|f| f.path == "_graph/trama.jsonl"));
    assert!(m.synthesized.iter().any(|f| f.path.starts_with("_templates/")) && m.seq >= b1.seq);
    let e = wait(b.plane().get_slice_manifest(&b.caller(ME), SliceManifestRequest { slice_id: "none".into(), budget: None, index_mode: None }));
    fails(e, 404, "UnknownSlice");
    let few = SliceBudget { max_files: Some(1), max_bytes: None, recency_top_k: None, overflow: Overflow::TruncateOldest };
    let q = |budget| SliceManifestRequest { slice_id: "work".into(), budget: Some(budget), index_mode: Some(IndexMode::Summary) };
    let r = wait(b.plane().get_slice_manifest(&b.caller(ME), q(few.clone()))).unwrap();
    assert_eq!((r.entries.len(), r.truncated), (1, true));
    fails(wait(b.plane().get_slice_manifest(&b.caller(ME), q(SliceBudget { overflow: Overflow::Error, ..few }))), 422, "SliceTooLarge");

    // Agents: may edit shared notes, may not probe private ones or raise a tier.
    let text = theirs["a.md"].0.replace("second", "third");
    let c = t.commit(HELPER, "work/a.md", &text, Some(&b1.version_id)).unwrap();
    // A folder can hold one file of a name, a database one for each owner. Either way,
    // the agent learns nothing about the note that is there.
    match t.commit(HELPER, "work/private.md", "x\n", None) {
        Ok(own) => {
            assert_ne!(own.uri, hidden);
            wait(b.plane().delete(&b.caller(ME), DeleteRequest { uri: own.uri, base_version_id: own.version_id })).ok();
        }
        r => {
            fails(r, 409, "PathConflictOrDenied");
        }
    }
    let up = PromoteRequest {
        uri: a.uri.clone(),
        base_version_id: c.version_id.clone(),
        mode: PromoteMode::InPlace,
        to_tier: Tier::Canonical,
        to_domain: None,
        to_type: None,
        to_path: None,
        attest_trust: false,
    };
    assert_eq!(wait(b.plane().promote(&b.caller(HELPER), up)).unwrap_err().status, 403);

    // Search: words, prefixes, and never what the caller cannot read.
    assert_eq!(t.search(ME, "walrus").len(), 2);
    assert_eq!(t.search(HELPER, "walr"), ["work/a.md"]);
    assert!(t.search(ME, "bonus").is_empty() && t.search(HELPER, "secret").is_empty(), "conditional text cannot be found");

    // Promotion with a new address: the old one keeps working.
    let s = t.commit(ME, "work/inbox/proposals/s.md", "# S\n\n## When to use\nx\n\n## Steps\ny\n", None).unwrap();
    let q = |base: &str| PromoteRequest {
        uri: s.uri.clone(),
        base_version_id: base.into(),
        mode: PromoteMode::InPlace,
        to_tier: Tier::Canonical,
        to_domain: None,
        to_type: Some("skill".into()),
        to_path: None,
        attest_trust: true,
    };
    fails(wait(b.plane().promote(&b.caller(ME), q("01J00000000000000000000000"))), 409, "VersionConflict");
    let p = wait(b.plane().promote(&b.caller(ME), q(&s.version_id))).unwrap();
    assert_eq!((p.aliased_from.as_ref(), p.uri.ulid(), p.uri.doc_type()), (Some(&s.uri), s.uri.ulid(), "skill"));
    let del = |who: &[&str], uri: &Uri, base: &str| wait(b.plane().delete(&b.caller(who), DeleteRequest { uri: uri.clone(), base_version_id: base.into() }));
    // A derived copy gets an address of its own.
    let d = PromoteRequest {
        uri: s.uri.clone(),
        base_version_id: p.version_id.clone(),
        mode: PromoteMode::Derived,
        to_path: Some("copies/s2.md".into()),
        ..q(&p.version_id)
    };
    let d = wait(b.plane().promote(&b.caller(ME), d)).unwrap();
    assert!(d.uri.ulid() != s.uri.ulid() && d.aliased_from.is_none());
    assert!(t.tree(ME, "work")["copies/s2.md"].0.contains(&format!("derived_from: [\"{}\"]", p.uri)));

    // Delete, then use the path again.
    let start = t.manifest(ME, "work").seq;
    fails(del(ME, &a.uri, &b1.version_id), 409, "VersionConflict");
    assert!(del(ME, &a.uri, &c.version_id).unwrap().seq > start);
    fails(del(ME, &a.uri, &c.version_id), 409, "PathConflictOrDenied");
    assert!(!t.tree(ME, "work").contains_key("a.md") && t.search(ME, "third").is_empty());
    assert_ne!(t.commit(ME, "work/a.md", "---\nvisibility: shared\n---\nnew\n", None).unwrap().uri, a.uri);

    // Events: in order, complete, and without private activity of others.
    let all = t.events(ME, 0);
    assert!(all.windows(2).all(|w| w[0].seq < w[1].seq));
    let kinds: Vec<EventType> = t.events(ME, start).into_iter().map(|e| e.event.event_type).collect();
    assert_eq!(kinds, [EventType::Delete, EventType::Upsert]);
    assert!(all.iter().any(|e| e.event.uri.as_ref() == Some(&hidden)));
    assert!(!t.events(HELPER, 0).iter().any(|e| e.event.uri.as_ref() == Some(&hidden)));
}
