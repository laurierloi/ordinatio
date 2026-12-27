use ordinatio_core::base64::Bytes;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_protocol::*;

fn round<T: JsonCodec + PartialEq + std::fmt::Debug>(v: T) -> String {
    let s = v.to_json().to_string();
    assert_eq!(T::from_json(&Json::parse(&s).unwrap()).unwrap(), v);
    s
}

#[test]
fn messages_round_trip() {
    let uri = Uri::parse("scr://acme/task/01JGY8X9K2M4N5P6Q7R8S9T0V1").unwrap();
    let s = round(ManifestEntry {
        uri: uri.clone(),
        path: "a.md".into(),
        display_path: None,
        mode: FileMode::ReadOnly,
        version_id: "v".into(),
        blob_sha256: "0".repeat(64),
        size: 3,
        materialization: Materialization::Inline,
    });
    assert!(s.contains(r#""mode":"0444","version_id":"v""#));
    round(CommitRequest { domain: "acme".into(), path: "a.md".into(), content_base64: Bytes(vec![0, 255, 10]), base_version_id: None, mime_type: None });
    round(PromoteRequest {
        uri: uri.clone(),
        base_version_id: "v".into(),
        mode: PromoteMode::Derived,
        to_tier: Tier::Canonical,
        to_domain: None,
        to_type: Some("skill".into()),
        to_path: None,
        attest_trust: true,
    });
    round(ControlPlaneError::conflict(ErrorPayload::conflict_or_denied()));
    round(SequencedEvent {
        seq: 7,
        event: DomainEvent {
            event_id: "e".into(),
            event_type: EventType::PolicyRefresh,
            domain: "*".into(),
            project: None,
            visibility: Visibility::Shared,
            owner_id: "user:jf".into(),
            uri: None,
            version_id: None,
            path: None,
            emitted_at: Timestamp(0),
        },
    });
}

#[test]
fn bad_messages_name_the_field() {
    let e = |s: &str| DeleteRequest::from_json(&Json::parse(s).unwrap()).unwrap_err().0;
    assert_eq!(e("{}"), "uri: missing field");
    assert!(e(r#"{"uri":"x","base_version_id":"v"}"#).starts_with("uri: expected a scr://"));
    assert_eq!(e("[]"), "expected an object");
}

/// The trait can be implemented and called generically without a runtime library.
#[test]
fn control_plane_is_implementable() {
    struct Deny;
    fn no<T>() -> CpResult<T> {
        Err(ControlPlaneError::forbidden(ErrorPayload::conflict_or_denied()))
    }
    impl ControlPlane for Deny {
        async fn get_slice_manifest(&self, _: &CallerContext, _: SliceManifestRequest) -> CpResult<SliceManifest> {
            no()
        }
        async fn get_blobs(&self, _: &CallerContext, _: GetBlobsRequest) -> CpResult<GetBlobsResponse> {
            no()
        }
        async fn commit(&self, _: &CallerContext, _: CommitRequest) -> CpResult<CommitResponse> {
            no()
        }
        async fn delete(&self, _: &CallerContext, _: DeleteRequest) -> CpResult<DeleteResponse> {
            no()
        }
        async fn promote(&self, _: &CallerContext, _: PromoteRequest) -> CpResult<PromoteResponse> {
            no()
        }
        async fn events_since(&self, _: &CallerContext, _: EventsSinceRequest) -> CpResult<Vec<SequencedEvent>> {
            no()
        }
        async fn search(&self, _: &CallerContext, _: SearchRequest) -> CpResult<SearchResponse> {
            no()
        }
    }
    fn takes<C: ControlPlane>(_: C) {}
    takes(Deny);
}
