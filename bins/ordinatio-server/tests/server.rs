//! The whole server over real connections, with PostgreSQL. `ORD_TEST_PG` as in the
//! store tests.
mod common;
use common::*;
use ordinatio_client::HttpControlPlaneClient;
use ordinatio_contract::control_plane::{Bench, control_plane_contract};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::*;
use ordinatio_engine::{desired_identities, system_clock};
use ordinatio_net::Request;
use ordinatio_protocol::*;
use ordinatio_store::iam::Actor;
use std::time::{Duration, Instant};

const ME: &[&str] = &["user:me"];
const GUEST: &[&str] = &["user:guest"];
const HELPER: &[&str] = &["agent:helper", "user:me"];

/// Sends each request with the token of the caller that the contract names.
struct Fleet<'a>(&'a World);
impl Fleet<'_> {
    fn of(&self, c: &CallerContext) -> HttpControlPlaneClient {
        let chain: Vec<&str> = [c.principal_id.as_str()].into_iter().chain(c.act_chain.iter().map(String::as_str)).collect();
        self.0.as_(&chain)
    }
}
impl ControlPlane for Fleet<'_> {
    async fn get_slice_manifest(&self, c: &CallerContext, q: SliceManifestRequest) -> CpResult<SliceManifest> {
        self.of(c).get_slice_manifest(c, q).await
    }
    async fn get_blobs(&self, c: &CallerContext, q: GetBlobsRequest) -> CpResult<GetBlobsResponse> {
        self.of(c).get_blobs(c, q).await
    }
    async fn commit(&self, c: &CallerContext, q: CommitRequest) -> CpResult<CommitResponse> {
        self.of(c).commit(c, q).await
    }
    async fn delete(&self, c: &CallerContext, q: DeleteRequest) -> CpResult<DeleteResponse> {
        self.of(c).delete(c, q).await
    }
    async fn promote(&self, c: &CallerContext, q: PromoteRequest) -> CpResult<PromoteResponse> {
        self.of(c).promote(c, q).await
    }
    async fn events_since(&self, c: &CallerContext, q: EventsSinceRequest) -> CpResult<Vec<SequencedEvent>> {
        self.of(c).events_since(c, q).await
    }
    async fn search(&self, c: &CallerContext, q: SearchRequest) -> CpResult<SearchResponse> {
        self.of(c).search(c, q).await
    }
}
impl<'a> Bench for Fleet<'a> {
    type C = Fleet<'a>;
    fn plane(&self) -> &Fleet<'a> {
        self
    }
    fn caller(&self, chain: &[&str]) -> CallerContext {
        self.0.cfg.context(chain, system_clock()).unwrap()
    }
}

fn status<T: std::fmt::Debug>(r: CpResult<T>) -> u32 {
    r.unwrap_err().status
}

#[test]
fn passes_the_control_plane_contract_over_http() {
    // Once with S3, and once with an encrypted folder.
    for s3 in [true, false] {
        let Some(w) = World::start(s3, "") else { return };
        control_plane_contract(&Fleet(&w));
        let f = w.settings.engine().unwrap().fsck_team().unwrap();
        assert!(f.iter().all(|x| x.severity == ordinatio_engine::Severity::Warning), "{f:?}");
    }
}

#[test]
fn signing_in() {
    let Some(w) = World::start(false, "") else { return };
    let j = w.sign_in("idp").unwrap();
    assert_eq!(text(&j, "principal"), "user:me");
    let me = w.client(text(&j, "access_token"));
    assert_eq!(text(&me.get("/v1/me", &[]).unwrap(), "principal"), "user:me");
    assert_eq!(text(&w.sign_in("hub").unwrap(), "principal"), "user:me", "GitHub: by the account's number");
    w.idp.next("tid", s("T1"));
    w.idp.next("oid", s("O1"));
    assert_eq!(text(&w.sign_in("entra").unwrap(), "principal"), "user:guest");
    assert!(w.sign_in("entra").unwrap_err().contains("did not say who"), "without a tenant there is no subject");

    // INV-06: a known address with an unknown subject is a stranger.
    w.idp.next("sub", s("9999"));
    let p = w.sign_in("idp").unwrap_err();
    assert!(p.contains("not linked to anyone") && p.contains("link-identity idp 9999"), "{p}");
    assert!(w.sign_in("corp").unwrap_err().contains("not allowed"), "no hosted domain");
    // Every claim that ties the answer to this sign-in is checked.
    for (k, v, why) in [
        ("nonce", s("other"), "another sign-in"),
        ("aud", s("someone-else"), "another sign-in"),
        ("azp", s("someone-else"), "another sign-in"),
        ("iss", s("http://127.0.0.1:1"), "not issued by"),
        ("exp", Json::Int(secs() - 120), "expired"),
        ("iat", Json::Int(secs() + 600), "not valid yet"),
    ] {
        w.idp.next(k, v);
        let p = w.sign_in("idp").unwrap_err();
        assert!(p.contains(why), "{k}: {p}");
    }
    assert!(w.sign_in("ci").unwrap_err().contains("for programs"));
    assert!(w.sign_in("nobody").unwrap_err().contains("no sign-in service"));

    // The code works once, only with the verifier, and only in the browser that asked.
    let start = |redirect: &str| {
        let q = format!("provider=idp&redirect_uri={redirect}&state={}&code_challenge={}&code_challenge_method=S256", "s".repeat(20), s256(&"v".repeat(43)));
        format!("{}/v1/auth/login?{q}", w.url)
    };
    for bad in ["https://evil.example/cb", "http://127.0.0.1:x/cb", "http://127.0.0.1:0/", "http://127.0.0.1:9@evil.example/", "http://localhost.evil.example/"]
    {
        assert_eq!(w.browse(&start(bad)).0, 400, "{bad}");
    }
    let (_, to, _) = w.browse(&start("http://127.0.0.1:9/cb"));
    let code = to.split("code=").nth(1).unwrap().split('&').next().unwrap().to_owned();
    let trade = |v: &str| w.client("").post("/v1/auth/token", &obj(vec![("grant_type", s("authorization_code")), ("code", s(&code)), ("code_verifier", s(v))]));
    assert_eq!(status(trade("wrong")), 401);
    assert_eq!(status(trade(&"v".repeat(43))), 401, "a wrong try uses the code up");
    let r = Request::new("GET", start("http://127.0.0.1:9/cb")).send().unwrap();
    let at_idp = Request::new("GET", r.header("location").unwrap()).send().unwrap();
    let back = at_idp.header("location").unwrap().to_owned();
    let other_browser = Request::new("GET", &back).header("Cookie", "ord_login=stolen").send().unwrap();
    assert_eq!(other_browser.status, 401);
    let cookie = r.header("set-cookie").unwrap().split(';').next().unwrap().to_owned();
    assert_eq!(Request::new("GET", &back).header("Cookie", &cookie).send().unwrap().status, 401, "and the attempt ended the sign-in");
    assert!(r.header("set-cookie").unwrap().contains("HttpOnly; SameSite=Lax"));
    // No secret is kept in readable form.
    assert!(!w.sql("SELECT * FROM auth_sessions").contains(text(&j, "refresh_token")));
}

#[test]
fn tokens_are_checked() {
    let Some(w) = World::start(false, "") else { return };
    let t = w.token(ME);
    let me = |t: &str| w.client(t).get("/v1/me", &[]);
    assert!(me(&t).is_ok());
    let p: Vec<&str> = t.split('.').collect();
    let head = String::from_utf8(base64::decode_url(p[0]).unwrap()).unwrap();
    let body = String::from_utf8(base64::decode_url(p[1]).unwrap()).unwrap();
    let e = |x: &str| base64::encode_url(x.as_bytes());
    let forged = body.replace("user:me", "user:guest");
    let forger = ordinatio_crypto::Key::generate_es256().unwrap();
    let signed = |h: &str, b: &str| {
        let x = format!("{}.{}", e(h), e(b));
        format!("{x}.{}", base64::encode_url(&forger.sign(x.as_bytes()).unwrap()))
    };
    for bad in [
        String::new(),
        "x".into(),
        format!("{}.{}.{}", p[0], e(&forged), p[2]),
        format!("{}.{}.", e(&head.replace("ES256", "none")), p[1]),
        format!("{}.{}.{}", e(&head.replace("ES256", "HS256")), p[1], p[2]),
        format!("{}.{}", p[0], p[1]),
        signed(&head, &body),
        signed(&head.replace("kid", "kiddo"), &body),
        w.idp.sign(vec![("iss", s(&w.url)), ("sub", s("user:me")), ("exp", Json::Int(secs() + 60))]),
    ] {
        assert_eq!(status(me(&bad)), 401, "{bad}");
    }
    // Everyone can check tokens with the published keys, as MCP gateways do.
    let keys = w.client("").get("/.well-known/jwks.json", &[]).unwrap();
    let c = ordinatio_server::token::verify(&t, &ordinatio_server::token::parse_jwks(&keys), system_clock()).unwrap();
    assert!(ordinatio_server::token::is_for(&c, "ordinatio-mcp-gateway") && !keys.to_string().contains("\"d\""));

    // Refreshing changes the token. Using an old one again ends the session for everyone.
    w.idp.next("sub", s("2002"));
    let j = w.sign_in("idp").unwrap();
    let refresh = |t: &str| w.client("").post("/v1/auth/token", &obj(vec![("grant_type", s("refresh_token")), ("refresh_token", s(t))]));
    let first = text(&j, "refresh_token");
    let j2 = refresh(first).unwrap();
    assert!(me(text(&j2, "access_token")).is_ok());
    assert_eq!(status(refresh(first)), 401);
    assert_eq!(status(refresh(text(&j2, "refresh_token"))), 401);
    assert_eq!(status(me(text(&j2, "access_token"))), 401);

    // Signing out here, and at the sign-in service.
    let a = w.sign_in("idp").unwrap();
    let c = w.client(text(&a, "access_token"));
    c.post("/v1/auth/logout", &obj(vec![])).unwrap();
    assert_eq!((status(c.get("/v1/me", &[])), status(refresh(text(&a, "refresh_token")))), (401, 401));
    let a = w.sign_in("idp").unwrap();
    let out = |extra: Vec<(&str, Json)>| {
        let mut c = vec![("iss", s(&w.idp.url)), ("aud", s("ord-test")), ("exp", Json::Int(secs() + 60)), ("sid", s("idp-session-1"))];
        c.extend(extra);
        let body = format!("logout_token={}", w.idp.sign(c));
        Request::new("POST", format!("{}/v1/auth/backchannel/idp", w.url))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body.as_bytes())
            .send()
            .unwrap()
            .status
    };
    let event = || ("events", obj(vec![("http://schemas.openid.net/event/backchannel-logout", obj(vec![]))]));
    assert_eq!((out(vec![]), out(vec![event(), ("nonce", s("x"))])), (401, 401), "an identity token is no sign-out message");
    assert!(me(text(&a, "access_token")).is_ok());
    assert_eq!(out(vec![event()]), 200);
    assert_eq!(status(me(text(&a, "access_token"))), 401);
}

#[test]
fn devices_and_programs_sign_in() {
    let Some(w) = World::start(false, "") else { return };
    let anon = w.client("");
    let d = anon.post("/v1/auth/device", &obj(vec![("provider", s("idp"))])).unwrap();
    let ask = |code: &str| anon.post("/v1/auth/token", &obj(vec![("grant_type", s("device_code")), ("device_code", s(code))]));
    assert_eq!(status(ask(text(&d, "device_code"))), 428);
    let page = Request::new("GET", text(&d, "verification_uri")).header("Accept", "text/html").send().unwrap();
    assert!(page.header("content-security-policy").unwrap().contains("default-src 'none'"));
    assert!(String::from_utf8_lossy(&page.body).contains("Only continue if you started this yourself"));
    let enter = |code: &str| {
        let b = format!("code={code}");
        Request::new("POST", format!("{}/device", w.url)).header("Content-Type", "application/x-www-form-urlencoded").body(b.as_bytes()).send().unwrap()
    };
    assert!(String::from_utf8_lossy(&enter("AAAA-AAAA").body).contains("wrong or has expired"));
    let user = text(&d, "user_code").to_lowercase();
    let (page, cookie) = w.device_question(&user);
    assert_eq!(enter(&user).status, 200, "the code can be entered once");
    // Signing in alone gives the device nothing. A web page that started all this could
    // have led the person here. The page names the code and the person, and asks.
    assert!(page.contains(text(&d, "user_code")) && page.contains("user:me"), "{page}");
    assert_eq!(status(ask(text(&d, "device_code"))), 428);
    assert_eq!(w.agree(&page, &cookie, "cross-site").0, 403);
    let done = w.agree(&page, &cookie, "same-origin");
    assert!(done.0 == 200 && done.1.contains("user:me"), "{done:?}");
    assert_ne!(w.agree(&page, &cookie, "same-origin").0, 200, "it can be answered once");
    let j = ask(text(&d, "device_code")).unwrap();
    // Another browser cannot answer the question.
    let d2 = anon.post("/v1/auth/device", &obj(vec![("provider", s("idp"))])).unwrap();
    let (page, _) = w.device_question(text(&d2, "user_code"));
    assert_ne!(w.agree(&page, "ord_login=other", "same-origin").0, 200);
    assert_eq!(status(ask(text(&d2, "device_code"))), 428);
    assert!(w.client(text(&j, "access_token")).get("/v1/me", &[]).is_ok());
    assert_eq!(status(ask(text(&d, "device_code"))), 401);

    // A cloud job shows the token of its platform, and gets a short one without a refresh.
    let job = |sub: &str, aud: &str, exp: i64| w.idp.sign(vec![("iss", s(&w.idp.url)), ("sub", s(sub)), ("aud", s(aud)), ("exp", Json::Int(exp))]);
    let start = |t: String| anon.post("/v1/auth/token", &obj(vec![("grant_type", s("workload")), ("provider", s("ci")), ("token", s(&t))]));
    let j = start(job("repo:org/x", "ordinatio", secs() + 600)).unwrap();
    let ttl = if let Some(Json::Int(n)) = j.get("expires_in") { *n } else { 0 };
    assert!(j.get("refresh_token").is_none() && (500..=600).contains(&ttl) && text(&j, "principal") == "agent:helper");
    assert_eq!(status(start(job("repo:org/x", "elsewhere", secs() + 600))), 401);
    assert_eq!(status(start(job("repo:evil/x", "ordinatio", secs() + 600))), 401);
    assert_eq!(status(start(job("repo:org/x", "ordinatio", secs() - 600))), 401);
    // New keys at the service are found, but nobody can make this server ask all the time.
    {
        let mut st = w.idp.state.lock().unwrap();
        st.key = ordinatio_crypto::Key::generate_es256().unwrap();
        st.kid = "idp-2".into();
        st.jwks_reads = 0;
    }
    for _ in 0..5 {
        let _ = start(job("repo:org/x", "ordinatio", secs() + 600));
    }
    assert!(w.idp.state.lock().unwrap().jwks_reads <= 1);
}

#[test]
fn rights_are_handed_down_and_taken_back() {
    let Some(w) = World::start(false, "") else { return };
    w.save(ME, "work/shared.md", "---\nvisibility: shared\n---\nx\n");
    w.save(ME, "personal/p.md", "---\nvisibility: shared\n---\nx\n");
    let me = w.as_(ME);
    let mint = |c: &HttpControlPlaneClient, f: Vec<(&str, Json)>| c.post("/v1/tokens", &obj(f));
    let t = mint(&me, vec![("agent", s("agent:helper")), ("slice", s("work")), ("ttl_seconds", Json::Int(120))]).unwrap();
    assert_eq!(t.get("expires_in"), Some(&Json::Int(120)));
    let a = w.client(text(&t, "access_token"));
    let get = |c: &HttpControlPlaneClient, x: &str| c.get("/v1/documents", &[("what", x)]);
    assert!(get(&a, "work/shared.md").is_ok());
    assert_eq!(status(get(&a, "personal/p.md")), 404, "outside the slice");
    let q = SliceManifestRequest { slice_id: String::new(), budget: None, index_mode: None }.to_json();
    assert_eq!(status(a.post("/v1/slices/everything/manifest", &q)), 403);
    // An agent cannot widen or lengthen what it got, nor become a person.
    let wider = mint(&a, vec![("agent", s("agent:dreamer")), ("ttl_seconds", Json::Int(80_000))]);
    if let Ok(x) = wider {
        assert!(matches!(x.get("expires_in"), Some(Json::Int(n)) if *n <= 120));
        assert_eq!(status(get(&w.client(text(&x, "access_token")), "personal/p.md")), 404);
    }
    assert_eq!(status(mint(&a, vec![("agent", s("agent:helper"))])), 403, "no loops");
    assert_eq!(status(mint(&me, vec![("agent", s("user:guest"))])), 422);
    assert!(
        w.token(HELPER).split('.').nth(1).is_some_and(|b| String::from_utf8(base64::decode_url(b).unwrap()).unwrap().contains("\"act\":{\"sub\":\"user:me\"}"))
    );

    // Tools for an MCP gateway
    let tool = |t: &str, name: &str| w.client(t).post("/v1/authz/tool", &obj(vec![("tool", s(name))])).unwrap().get("allowed") == Some(&Json::Bool(true));
    let h = w.token(HELPER);
    assert!(
        tool(&h, "github:get_issue")
            && tool(&h, "linear:search")
            && !tool(&h, "github:delete_repo")
            && !tool(&w.token(ME), "github:get_issue")
            && !tool("x", "linear:search")
    );

    // Someone listens while the administrator takes rights away.
    let (url, tok) = (w.url.clone(), h.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    let listener = std::thread::spawn(move || HttpControlPlaneClient::new(&url, &tok).listen("work", 0, &mut |e| tx.send(e.name).is_ok()));
    let next = || rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!((next(), next()), ("policy_refresh".into(), "upsert".into()));
    let started = Instant::now();
    w.save(ME, "work/second.md", "---\nvisibility: shared\n---\ny\n");
    assert_eq!(next(), "upsert");
    assert!(started.elapsed() < Duration::from_secs(2));
    let now = system_clock();
    w.admin().suspend("agent:helper", true, &Actor { id: "user:me", event_id: "stop", now }).unwrap();
    let mut last = next();
    while last != "session_ended" {
        last = next();
    }
    listener.join().unwrap().unwrap();
    assert_eq!(status(get(&w.client(&h), "work/shared.md")), 401);
    assert!(!tool(&h, "github:get_issue"));
    assert!(get(&me, "work/shared.md").is_ok(), "others go on working");
    // A smaller set of rights in the files ends old tokens at once as well.
    let mut want = desired_identities(&w.cfg);
    want.principals.iter_mut().find(|p| p.id == "user:me").unwrap().capabilities.remove(&Capability::DocExport);
    w.admin().apply(&want, &Actor { id: "user:me", event_id: "less", now }).unwrap();
    assert_eq!(status(get(&me, "work/shared.md")), 401);
}

/// A token for a slice reaches nothing beside it, also where the domain is the same.
#[test]
fn a_slice_is_a_wall() {
    let Some(w) = World::start(false, "") else { return };
    let shared = "---\nvisibility: shared\n---\n";
    let inside = w.save(ME, "work/in.md", &format!("{shared}pelican inside\n"));
    let outside = w.save(ME, "work/session/out.md", &format!("{shared}pelican outside\n"));
    let me = w.as_(ME);
    let t = me.post("/v1/tokens", &obj(vec![("agent", s("agent:helper")), ("slice", s("work"))])).unwrap();
    let a = w.client(text(&t, "access_token"));
    let whole = w.as_(HELPER);
    let find = |c: &HttpControlPlaneClient, limit| c.post("/v1/search", &obj(vec![("query", s("pelican")), ("limit", Json::Int(limit))])).unwrap().to_string();
    assert!(find(&whole, 9).contains("out.md"), "the same agent without the limit finds both");
    assert!(find(&a, 9).contains("in.md") && !find(&a, 9).contains("out.md") && find(&a, 1).contains("in.md"));
    for x in ["work/session/out.md", text(&outside, "uri")] {
        assert!(whole.get("/v1/documents", &[("what", x)]).is_ok());
        assert_eq!(status(a.get("/v1/documents", &[("what", x)])), 404, "{x}");
        assert_eq!(status(a.get("/v1/documents/versions", &[("what", x)])), 404, "{x}");
        assert_eq!(status(a.get("/v1/documents/history", &[("what", x)])), 404, "{x}");
        assert_eq!(status(a.post("/v1/documents/restore", &obj(vec![("what", s(x)), ("version", s("x"))]))), 404, "{x}");
        assert_eq!(status(a.post("/v1/documents/pin", &obj(vec![("what", s(x))]))), 404, "{x}");
    }
    let sha = |x: &str| text(whole.get("/v1/documents", &[("what", x)]).unwrap().get("document").unwrap(), "blob_sha256").to_owned();
    let (i, o) = (sha("work/in.md"), sha("work/session/out.md"));
    let q = GetBlobsRequest { sha256s: vec![i.clone(), o.clone()] }.to_json();
    let got = a.post("/v1/blobs/batch", &q).unwrap().to_string();
    assert!(got.contains(&i) && !got.contains(&o));
    assert!(whole.post("/v1/blobs/batch", &q).unwrap().to_string().contains(&o));
    // Saving
    let put = |c: &HttpControlPlaneClient, path: &str, body: &str, base: Option<&str>| {
        c.post(
            "/v1/documents/commit",
            &obj(vec![
                ("domain", s("work")),
                ("path", s(path)),
                ("content_base64", s(&base64::encode(body.as_bytes()))),
                ("base_version_id", base.map(str::to_owned).to_json()),
            ]),
        )
    };
    assert!(put(&a, "new.md", "x\n", None).is_ok());
    assert_eq!(status(put(&a, "session/new.md", "x\n", None)), 404);
    assert_eq!(status(put(&a, "Session/New.md", "x\n", None)), 404, "paths are compared as they are stored");
    assert!(put(&whole, "session/new.md", "x\n", None).is_ok());
    // A document cannot be fetched into the slice by moving it there.
    let moved = format!("---\nuri: \"{}\"\nvisibility: shared\n---\nmine now\n", text(&outside, "uri"));
    assert_eq!(status(put(&a, "moved.md", &moved, Some(text(&outside, "version_id")))), 404);
    // Events say that something happened elsewhere, but not what.
    let ev = a.get("/v1/events", &[("slice", "work")]).unwrap().to_string();
    assert!(ev.contains(text(&inside, "uri")) && !ev.contains(text(&outside, "uri")) && !ev.contains("out.md"), "{ev}");
    // It can ask about what is in the slice only. Not in a second place either, since the
    // answer would say something about the other document.
    let mine = w.save(ME, "work/inbox/proposals/in.md", &format!("{shared}a proposal\n"));
    let ask = |rest: &[&str]| {
        let c = ["promote", text(&mine, "uri")].iter().chain(rest).map(|x| (*x).to_owned()).collect::<Vec<_>>();
        a.post("/v1/requests", &obj(vec![("why", s("x")), ("command", c.to_json())]))
    };
    ask(&["--into", "work/in.md"]).unwrap();
    for into in [&["--into", "work/session/out.md"][..], &["--into=work/session/out.md"], &["--into", text(&outside, "uri")]] {
        assert_eq!(status(ask(into)), 404, "{into:?}");
    }
    // The same holds for documents that were deleted.
    for d in [&inside, &outside] {
        let d = whole.get("/v1/documents", &[("what", text(d, "uri"))]).unwrap().get("document").unwrap().clone();
        me.post("/v1/documents/delete", &obj(vec![("uri", s(text(&d, "uri"))), ("base_version_id", s(text(&d, "current_version_id")))])).unwrap();
    }
    let back = |x: &str| a.post("/v1/requests", &obj(vec![("why", s("x")), ("command", ["restore", x].map(str::to_owned).to_vec().to_json())]));
    back("work/in.md").unwrap();
    for x in ["work/session/out.md", text(&outside, "uri")] {
        assert_eq!(status(back(x)), 404, "{x}");
    }
    // Whatever looks at the whole instance is closed.
    for (m, p) in [
        ("GET", "/v1/digest"),
        ("GET", "/v1/requests"),
        ("POST", "/v1/requests/approve"),
        ("GET", "/v1/shares"),
        ("POST", "/v1/links/normalize"),
        ("POST", "/v1/share"),
        ("POST", "/v1/transfer/export"),
    ] {
        let r = if m == "GET" { a.get(p, &[]) } else { a.post(p, &obj(vec![])) };
        assert_eq!(status(r), 403, "{p}");
    }
}

/// Whoever answers for a text names the versions that they were shown.
#[test]
fn answering_for_a_text_names_its_version() {
    let Some(w) = World::start(false, "") else { return };
    let me = w.as_(ME);
    let old = w.save(ME, "work/plan.md", "Limit 5.\n");
    let new = w.save(ME, "work/inbox/proposals/plan.md", "Limit 6.\n");
    let accept = |version: Option<String>| {
        me.post(
            "/v1/documents/accept",
            &obj(vec![("what", s(text(&new, "uri"))), ("into", s(text(&old, "uri"))), ("version", version.to_json()), ("attest_trust", Json::Bool(true))]),
        )
    };
    assert_eq!(accept(None).unwrap_err().error.code, "VersionConflict");
    // The server searches descriptions too, and says it in its answer.
    let d = w.save(ME, "work/assets/a.png.meta.yaml", "title: a\u{200B}b\n");
    assert!(d.to_json().to_string().contains("HiddenText"), "{d:?}");
    accept(Some(format!("{}.{}", text(&new, "version_id"), text(&old, "version_id")))).unwrap();
}

/// Whoever asks or approves learns nothing that they may not read.
#[test]
fn requests_tell_nobody_more() {
    let Some(w) = World::start(false, "") else { return };
    let (me, helper, guest) = (w.as_(ME), w.as_(HELPER), w.as_(GUEST));
    let section = "Open part.\n\n<!-- if: role=reviewer -->\nguarded words\n<!-- endif -->\n";
    let old = w.save(ME, "work/plan.md", &format!("---\nvisibility: shared\n---\n{section}"));
    let new = w.save(ME, "work/inbox/proposals/plan.md", "---\nvisibility: shared\n---\nOther text.\n");
    let c = ["promote", text(&new, "uri"), "--into", text(&old, "uri")].map(str::to_owned).to_vec();
    let ask = |c: &HttpControlPlaneClient, cmd: &Vec<String>| c.post("/v1/requests", &obj(vec![("why", s("x")), ("command", cmd.to_json())]));
    let r = ask(&helper, &c).unwrap();
    assert!(!r.to_string().contains("guarded words") && !r.to_string().contains("Open part"), "{r}");
    let uri = text(r.get("request").unwrap(), "uri").to_owned();
    // A person who may not see all of it is told so, and sees none of it here.
    let there = w.save(ME, "personal/plan.md", &format!("---\nvisibility: shared\n---\n{section}"));
    let offer = w.save(GUEST, "personal/inbox/proposals/plan.md", "---\nvisibility: shared\n---\nOther text.\n");
    let own = ask(&guest, &["promote", text(&offer, "uri"), "--into", text(&there, "uri")].map(str::to_owned).to_vec()).unwrap();
    let v = guest.get("/v1/requests", &[("what", text(own.get("request").unwrap(), "uri"))]).unwrap();
    assert!(!v.to_string().contains("guarded words") && *v.get("problem").unwrap() != Json::Null, "{v}");
    let v = me.get("/v1/requests", &[("what", &uri)]).unwrap();
    assert!(text(&v, "replaces").contains("guarded words") && *v.get("problem").unwrap() == Json::Null, "{v}");
    let approve = |c: &HttpControlPlaneClient, v: &Json| {
        c.post(
            "/v1/requests/approve",
            &obj(vec![("what", s(&uri)), ("version", v.get("version_id").cloned().unwrap_or(Json::Null)), ("note", s("They said yes"))]),
        )
    };
    assert_eq!(status(approve(&helper, &v)), 403);
    assert!(approve(&guest, &v).is_err());
    let done = approve(&me, &v).unwrap();
    let log = helper.get("/v1/documents/history", &[("what", &uri)]).unwrap();
    assert!(guest.get("/v1/documents/history", &[("what", &uri)]).is_err());
    assert!(log.get("decided").unwrap().to_string().contains("They said yes"), "{log}");
    // What comes back names both versions, so it replaces exactly what was shown.
    let both = format!("{}.{}", text(&new, "version_id"), text(&old, "version_id"));
    assert!(done.get("command").unwrap().to_string().contains(&both), "{done}");
    assert!(approve(&me, &v).is_err());
    // Someone else's private document cannot be asked about.
    let secret = w.save(ME, "work/secret.md", "x\n");
    let c = ["promote", text(&new, "uri"), "--into", text(&secret, "uri")].map(str::to_owned).to_vec();
    assert_eq!(status(ask(&helper, &c)), 404);
}

/// What the network hears of a deleted document, of a very long text, and of failures.
#[test]
fn nothing_leaks_at_the_edges() {
    let Some(w) = World::start(false, "") else { return };
    let me = w.as_(ME);
    let secret = w.save(ME, "work/merger-with-acme.md", "---\nvisibility: shared\nmodel_policy: none\n---\nx\n");
    let plain = w.save(ME, "work/plain.md", "---\nvisibility: shared\n---\nx\n");
    for d in [&secret, &plain] {
        me.post("/v1/documents/delete", &obj(vec![("uri", s(text(d, "uri"))), ("base_version_id", s(text(d, "version_id")))])).unwrap();
    }
    let ev = |c: &HttpControlPlaneClient| c.get("/v1/events", &[("slice", "work")]).unwrap().to_string();
    assert!(ev(&me).contains("merger"));
    let seen = ev(&w.as_(HELPER));
    assert!(seen.contains(text(&plain, "uri")), "a deletion is announced to those who could read the document");
    assert!(!seen.contains("merger") && !seen.contains(text(&secret, "uri")), "{seen}");

    // Many different words are more than PostgreSQL's index takes for one text.
    let long: String = (0..150_000).map(|i| format!("w{i:07} ")).collect();
    w.save(ME, "work/long.md", &long);
    let r = me.post("/v1/search", &obj(vec![("query", s("w0000005")), ("limit", Json::Int(5))])).unwrap();
    assert!(r.to_string().contains("long.md"));

    // Failures of the storage are explained in the log only.
    w.sql("ALTER TABLE documents RENAME COLUMN legal_hold TO held");
    let e = me.get("/v1/documents", &[("what", "work/long.md")]).unwrap_err();
    assert_eq!((e.status, e.error.code.as_str()), (500, "StorageError"));
    assert!(!e.to_string().contains("legal_hold") && !e.error.why.contains("column"), "{e:?}");
}

#[test]
fn scheduled_runs_and_exports() {
    let Some(w) = World::start(true, "") else { return };
    let me = w.as_(ME);
    let claim = |c: &HttpControlPlaneClient| c.post("/v1/runs/claim", &obj(vec![("role", s("nightly")), ("window", s("w1"))]));
    // Each window brings a new allowance, so an agent cannot make one up.
    assert_eq!(claim(&w.as_(HELPER)).unwrap_err().error.code, "PersonNeeded");
    let r = claim(&me).unwrap();
    assert_eq!(r.get("claimed"), Some(&Json::Bool(true)));
    assert_eq!(claim(&me).unwrap().get("claimed"), Some(&Json::Bool(false)), "one worker for each window");
    let agent = w.client(text(&r, "access_token"));
    let propose = |c: &HttpControlPlaneClient, n: u32| {
        let t = format!("# S{n}\n\n## When to use\nx\n\n## Steps\n{n}\n");
        c.post(
            "/v1/documents/commit",
            &obj(vec![("domain", s("work")), ("path", s(&format!("inbox/proposals/s{n}.md"))), ("content_base64", s(&base64::encode(t.as_bytes())))]),
        )
    };
    propose(&agent, 1).unwrap();
    propose(&agent, 2).unwrap();
    let e = propose(&agent, 3).unwrap_err();
    assert_eq!(e.error.code, "ProposalLimit");
    let finish = |c: &HttpControlPlaneClient, st: &str| {
        c.post(
            "/v1/runs/finish",
            &obj(vec![
                ("status", s(st)),
                ("uris_read", Json::Arr(vec![])),
                ("tokens_in", Json::Int(10)),
                ("tokens_out", Json::Int(5)),
                ("cost_micro_usd", Json::Int(1_250_000)),
            ]),
        )
    };
    assert_eq!(status(finish(&me, "succeeded")), 403);
    assert_eq!(finish(&agent, "succeeded").unwrap().get("recorded"), Some(&Json::Bool(true)));
    assert_eq!(finish(&agent, "failed").unwrap().get("recorded"), Some(&Json::Bool(false)));
    assert_eq!(propose(&agent, 4).unwrap_err().error.code, "RunEnded");
    assert!(w.sql("SELECT cost_usd, status, jsonb_array_length(proposals_created_json) FROM runs").starts_with("1.250000|succeeded|2"));
    // A request counts like any other proposal. What is refused does not count.
    let r = me.post("/v1/runs/claim", &obj(vec![("role", s("nightly")), ("window", s("w0"))])).unwrap();
    let other = w.client(text(&r, "access_token"));
    let mine = w.save(ME, "work/inbox/proposals/mine.md", "---\nvisibility: shared\n---\n# M\n\n## When to use\nx\n\n## Steps\ny\n");
    let ask = |why: &str, domain: Option<&str>, c: &[&str]| {
        let c = c.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        other.post("/v1/requests", &obj(vec![("why", s(why)), ("domain", domain.map(str::to_owned).to_json()), ("command", c.to_json())]))
    };
    let good = ["promote", text(&mine, "uri"), "--to", "canonical", "--path", "notes/mine.md"];
    let key = ["ghp_", &"a1B2c3D4e5F6".repeat(3)].concat();
    for _ in 0..2 {
        assert_ne!(ask(&key, None, &good).unwrap_err().error.code, "ProposalLimit");
        assert_ne!(ask("x", Some("personal"), &["action", "release"]).unwrap_err().error.code, "ProposalLimit");
        assert_ne!(ask("x", None, &["promote", "work/none.md", "--to", "canonical"]).unwrap_err().error.code, "ProposalLimit");
    }
    ask("x", None, &good).unwrap();
    ask("x", None, &good).unwrap();
    assert_eq!(ask("x", None, &good).unwrap_err().error.code, "ProposalLimit");
    finish(&other, "succeeded").unwrap();
    // Repeated failures stop the role.
    for n in ["w2", "w3"] {
        let r = me.post("/v1/runs/claim", &obj(vec![("role", s("nightly")), ("window", s(n))])).unwrap();
        finish(&w.client(text(&r, "access_token")), "failed").unwrap();
    }
    assert_eq!(me.post("/v1/runs/claim", &obj(vec![("role", s("nightly")), ("window", s("w4"))])).unwrap_err().error.code, "RoleStopped");

    // Exports happen once for each version.
    let d = w.save(ME, "work/e.md", "---\nvisibility: shared\n---\nexport me\n");
    let begin = || me.post("/v1/exports/begin", &obj(vec![("what", s("work/e.md")), ("system", s("linear")), ("target_action", s("create_issue"))])).unwrap();
    let x = begin();
    assert!(text(&x, "state") == "new" && String::from_utf8(base64::decode(text(&x, "content_base64")).unwrap()).unwrap().contains("export me"));
    assert_eq!(text(&begin(), "state"), "running");
    let end = obj(vec![
        ("system", s("linear")),
        ("idempotency_key", s(text(&x, "idempotency_key"))),
        ("version_id", s(text(&x, "version_id"))),
        ("external_id", s("LIN-1")),
        ("response", obj(vec![("url", s("https://linear.example/LIN-1"))])),
    ]);
    assert_eq!(me.post("/v1/exports/finish", &end).unwrap().get("recorded"), Some(&Json::Bool(true)));
    let again = begin();
    assert!(text(&again, "state") == "done" && again.to_string().contains("LIN-1"));
    let b = me.get("/v1/bindings", &[("what", text(&d, "uri"))]).unwrap();
    assert!(b.to_string().contains("\"external_id\":\"LIN-1\"") && b.to_string().contains("\"direction\":\"push\""));
    assert_eq!(status(w.as_(HELPER).post("/v1/exports/begin", &obj(vec![("what", s("work/e.md")), ("system", s("linear")), ("target_action", s("x"))]))), 403);

    // An imported document is limited to those who can see its original.
    let get = |who: &[&str]| w.as_(who).get("/v1/documents", &[("what", "personal/imp.md")]);
    w.save(ME, "personal/imp.md", "---\nvisibility: shared\n---\nimported\n");
    assert!(get(GUEST).is_ok());
    let acl = |a: Json| me.post("/v1/documents/upstream", &obj(vec![("what", s("personal/imp.md")), ("acl", a)])).unwrap();
    acl(obj(vec![("principals", Json::Arr(vec![s("user:someone")]))]));
    assert_eq!((status(get(GUEST)), get(ME).is_ok()), (404, true));
    // A derived copy is as limited as its source.
    let d = me.get("/v1/documents", &[("what", "personal/imp.md")]).unwrap();
    let d = d.get("document").unwrap();
    let q = obj(vec![
        ("uri", s(text(d, "uri"))),
        ("base_version_id", s(text(d, "current_version_id"))),
        ("mode", s("derived")),
        ("to_tier", s("working")),
        ("to_path", s("copy.md")),
        ("attest_trust", Json::Bool(false)),
    ]);
    me.post("/v1/documents/promote", &q).unwrap();
    let copy = |who: &[&str]| w.as_(who).get("/v1/documents", &[("what", "personal/copy.md")]);
    assert_eq!((status(copy(GUEST)), copy(ME).is_ok()), (404, true));
    acl(Json::Null);
    assert!(get(GUEST).is_ok());
}

#[test]
fn links_open_without_signing_in() {
    let Some(w) = World::start(false, "") else { return };
    let guest = w.as_(ME);
    let b = w.save(ME, "personal/b.md", "# B\n<script>alert(1)</script>\n<!-- if: role=boss -->\nBONUS\n<!-- endif -->\n");
    w.save(ME, "personal/a.md", &format!("# A\nsee [[{}]]\n", text(&b, "uri")));
    let share = |f: Vec<(&str, Json)>| {
        let mut v = vec![("what", s("personal/a.md")), ("with", Json::Arr(vec![s("link")])), ("apply", Json::Bool(true))];
        v.extend(f);
        guest.post("/v1/share", &obj(v)).unwrap()
    };
    let r = share(vec![("recursive", Json::Bool(true))]);
    let link = text(&r, "link").to_owned();
    let open = |u: &str| {
        let r = Request::new("GET", u).header("Accept", "text/html").send().unwrap();
        (r.status, String::from_utf8_lossy(&r.body).into_owned(), r)
    };
    let (st, page, raw) = open(&link);
    assert!(st == 200 && page.contains("see [[<a href=\"/s/") && page.contains("Shared together"), "{page}");
    assert!(!page.contains("owner:") && !page.contains("user:me"), "names stay inside");
    assert!(raw.header("content-security-policy").unwrap().contains("default-src 'none'") && raw.header("referrer-policy") == Some("no-referrer"));
    let id = text(&b, "uri").rsplit('/').next().unwrap();
    let (st, page, _) = open(&format!("{link}/{id}"));
    assert!(st == 200 && page.contains("&lt;script&gt;") && !page.contains("<script>") && !page.contains("BONUS"), "{page}");
    assert!(open(&format!("{link}?raw")).1.starts_with("# A\n"));
    // The state is explicit, and the database does not hold the link itself.
    let d = guest.get("/v1/documents", &[("what", "personal/a.md")]).unwrap();
    let t = String::from_utf8(base64::decode(text(&d, "content_base64")).unwrap()).unwrap();
    assert!(t.contains("visibility: scoped") && t.contains("shared_with: [\"anyone with the link\"]"), "{t}");
    let secret = link.rsplit('/').next().unwrap();
    assert!(
        !w.sql("SELECT * FROM document_shares").contains(secret)
            && w.sql("SELECT count(*) FROM data_audit_log WHERE action IN ('share', 'link_opened')") == "4"
    );
    // A link is no way in for people who sign in.
    assert_eq!(status(w.as_(HELPER).get("/v1/documents", &[("what", "personal/a.md")])), 404);
    // An agent cannot make one.
    let e = w.as_(HELPER).post("/v1/share", &obj(vec![("what", s("personal/a.md")), ("with", Json::Arr(vec![s("link")])), ("apply", Json::Bool(true))]));
    assert!(matches!(status(e), 403 | 404));

    let second = text(&share(vec![]), "link").to_owned();
    assert!(second != link && open(&second).0 == 200);
    guest
        .post(
            "/v1/unshare",
            &obj(vec![("what", s("personal/a.md")), ("with", Json::Arr(vec![s("link")])), ("recursive", Json::Bool(true)), ("apply", Json::Bool(true))]),
        )
        .unwrap();
    for u in [link.clone(), second, format!("{link}/{id}"), format!("{}/s/x", w.url), format!("{}/s/", w.url)] {
        assert_eq!(open(&u).0, 404, "{u}");
    }
    assert!(guest.get("/v1/shares", &[]).unwrap().to_string() == "[]");
}

/// From a synced folder to the team server, with encrypted storage.
#[test]
fn a_folder_moves_to_the_server() {
    let Some(w) = World::start(false, "") else { return };
    let (folder, data) = (w.dir.join("synced"), w.dir.join("laptop"));
    std::fs::create_dir_all(&folder).unwrap();
    ordinatio_engine::Engine::init(&w.cfg, &folder).unwrap();
    let e = ordinatio_engine::Engine::open(w.cfg.clone(), &folder, &data, "laptop").unwrap();
    let me = w.cfg.context(ME, system_clock()).unwrap();
    let f = folder.join("files/work/old.md");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, "---\nvisibility: private\n---\nfirst\n").unwrap();
    std::fs::create_dir_all(folder.join("files/work/assets")).unwrap();
    std::fs::write(folder.join("files/work/assets/p.png"), "pixels").unwrap();
    std::fs::write(folder.join("files/work/assets/p.png.meta.yaml"), "visibility: private\n").unwrap();
    e.sync(&me, false).unwrap();
    std::fs::write(&f, std::fs::read_to_string(&f).unwrap().replace("first", "second")).unwrap();
    e.sync(&me, false).unwrap();
    drop(e);
    let before: Vec<_> = std::fs::read_dir(folder.join(".ordinatio/journal")).unwrap().flatten().map(|x| x.file_name()).collect();
    let m = w.settings.import(&folder).unwrap();
    assert_eq!((m.documents, m.already_there), (3, 0));
    assert_eq!(w.settings.import(&folder).unwrap().already_there, 3);
    let after: Vec<_> = std::fs::read_dir(folder.join(".ordinatio/journal")).unwrap().flatten().map(|x| x.file_name()).collect();
    assert_eq!(before, after, "nothing in the folder changes");
    let c = w.as_(ME);
    let j = c.get("/v1/documents", &[("what", "work/old.md")]).unwrap();
    let t = String::from_utf8(base64::decode(text(&j, "content_base64")).unwrap()).unwrap();
    assert!(t.contains("second"));
    assert!(matches!(c.get("/v1/documents/versions", &[("what", "work/old.md")]).unwrap(), Json::Arr(v) if v.len() == 2));
    assert_eq!(status(w.as_(GUEST).get("/v1/documents", &[("what", "work/old.md")])), 404);
    assert!(w.settings.engine().unwrap().fsck_team().unwrap().is_empty());
}

/// T3-01 with several people and row security.
#[test]
fn descriptions_of_files_in_a_team() {
    let Some(w) = World::start(false, "") else { return };
    let put = |who: &[&str], path: &str, t: &str, base: Option<&str>| {
        let q = obj(vec![
            ("domain", s("personal")),
            ("path", s(path)),
            ("content_base64", s(&base64::encode(t.as_bytes()))),
            ("base_version_id", base.map_or(Json::Null, s)),
        ]);
        w.as_(who).post("/v1/documents/commit", &q)
    };
    let sees = |who: &[&str], x: &str| w.as_(who).get("/v1/documents", &[("what", x)]).is_ok();
    let (pic, meta) = ("personal/assets/x.png", "personal/assets/x.png.meta.yaml");
    put(ME, "assets/x.png", "pixels", None).unwrap();
    let m = put(ME, "assets/x.png.meta.yaml", "visibility: private\ntags: [a]\n", None).unwrap();
    assert!(sees(ME, meta) && !sees(GUEST, pic) && !sees(GUEST, meta));
    // Private names do not collide, and what the guest writes there touches nothing of mine.
    let g = put(GUEST, "assets/x.png.meta.yaml", "visibility: private\ntags: [guest]\n", None).unwrap();
    let share = |write: bool| {
        w.as_(ME)
            .post(
                "/v1/share",
                &obj(vec![("what", s(pic)), ("with", vec!["user:guest".to_owned()].to_json()), ("write", Json::Bool(write)), ("apply", Json::Bool(true))]),
            )
            .unwrap()
    };
    share(false);
    assert!(sees(GUEST, pic) && sees(GUEST, meta));
    let newest = |x: &str| text(w.as_(ME).get("/v1/documents", &[("what", x)]).unwrap().get("document").unwrap(), "current_version_id").to_owned();
    assert_ne!(newest(meta), text(&m, "version_id"));
    let old = |x: &str| {
        let j = w.as_(ME).get("/v1/documents", &[("what", x)]).unwrap();
        String::from_utf8(base64::decode(text(&j, "content_base64")).unwrap()).unwrap()
    };
    assert!(old(meta).contains("visibility: scoped"));
    let q = obj(vec![("uri", s(text(&g, "uri"))), ("base_version_id", s(text(&g, "version_id")))]);
    w.as_(GUEST).post("/v1/documents/delete", &q).unwrap();
    // Reading is not writing, and writing is not deciding who reads.
    let edit = |a: &str, b: &str| put(GUEST, "assets/x.png.meta.yaml", &old(meta).replace(a, b), Some(&newest(meta)));
    assert_eq!(status(edit("[a]", "[b]")), 403);
    share(true);
    edit("[a]", "[b]").unwrap();
    assert!(old(meta).contains("[b]"));
    assert_eq!(status(edit("visibility: scoped", "visibility: shared")), 403);
    assert_eq!(status(edit("model_policy: local_only", "model_policy: approved_cloud")), 403);
    // The first description comes from the owner.
    put(ME, "assets/y.png", "pixels 2", None).unwrap();
    w.as_(ME)
        .post(
            "/v1/share",
            &obj(vec![
                ("what", s("personal/assets/y.png")),
                ("with", vec!["user:guest".to_owned()].to_json()),
                ("write", Json::Bool(true)),
                ("apply", Json::Bool(true)),
            ]),
        )
        .unwrap();
    assert_eq!(put(GUEST, "assets/y.png.meta.yaml", "tags: [c]\n", None).unwrap_err().error.code, "NotYours");
    w.as_(ME).post("/v1/unshare", &obj(vec![("what", s(meta)), ("apply", Json::Bool(true))])).unwrap();
    assert!(!sees(GUEST, pic) && !sees(GUEST, meta));
}
