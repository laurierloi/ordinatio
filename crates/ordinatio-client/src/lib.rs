//! [`ControlPlane`] over HTTP. The server decides who the caller is from the token, so
//! the context that callers pass in is not sent.

use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::{CallerContext, ErrorPayload, base64};
use ordinatio_net::{Request, encode};
use ordinatio_protocol::*;
use std::time::Duration;

pub struct HttpControlPlaneClient {
    base: String,
    token: String,
}

fn away(why: impl std::fmt::Display) -> ControlPlaneError {
    ControlPlaneError {
        status: 503,
        error: ErrorPayload::new(
            "ServerUnreachable",
            "The server could not be reached.",
            format!("{why}."),
            "Check the connection, then try again. Nothing was lost",
        )
        .boxed(),
    }
}

fn odd(why: impl std::fmt::Display) -> ControlPlaneError {
    ControlPlaneError::internal(ErrorPayload::new(
        "UnexpectedAnswer",
        "The server's answer was not understood.",
        format!("{why}."),
        "Update `ord`, or ask the administrator to update the server",
    ))
}

/// One event of a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEvent {
    pub name: String,
    pub data: String,
}

/// Cuts a byte stream into events.
#[derive(Default)]
pub struct EventParser {
    buf: Vec<u8>,
}
impl EventParser {
    pub fn feed(&mut self, b: &[u8]) -> Vec<StreamEvent> {
        self.buf.extend_from_slice(b);
        let mut out = Vec::new();
        while let Some(end) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.buf.drain(..end + 2).collect();
            let text = String::from_utf8_lossy(&block);
            let field = |n: &str| text.lines().filter_map(|l| l.strip_prefix(n)).map(str::trim_start).collect::<Vec<_>>().join("\n");
            let (name, data) = (field("event:"), field("data:"));
            if !name.is_empty() || !data.is_empty() {
                out.push(StreamEvent { name, data });
            }
        }
        out
    }
}

impl HttpControlPlaneClient {
    /// `base` is the server's address. An empty token suits calls that need none.
    pub fn new(base: &str, token: &str) -> Self {
        Self { base: base.trim_end_matches('/').to_owned(), token: token.to_owned() }
    }

    fn send(&self, method: &str, path: &str, body: Option<&Json>) -> CpResult<Json> {
        let text = body.map(ToString::to_string);
        let mut tries = 0;
        loop {
            let mut r = Request::new(method, format!("{}{path}", self.base))
                .header("Accept", "application/json")
                .timeout(Some(Duration::from_secs(120)))
                .limit(1 << 30);
            if !self.token.is_empty() {
                r = r.header("Authorization", &format!("Bearer {}", self.token));
            }
            if let Some(t) = &text {
                r = r.header("Content-Type", "application/json").body(t.as_bytes());
            }
            tries += 1;
            let r = match r.send() {
                Ok(r) => r,
                // Only what surely did not arrive is sent again.
                Err(e) if e.unsent && tries < 3 => {
                    std::thread::sleep(Duration::from_millis(300 * tries));
                    continue;
                }
                Err(e) => return Err(away(e)),
            };
            let wait = r.header("retry-after").and_then(|x| x.parse::<u64>().ok());
            // The server did nothing yet when it answers like this.
            if matches!(r.status, 429 | 503) && tries < 4 && wait.is_some_and(|w| w <= 10) {
                std::thread::sleep(Duration::from_secs(wait.unwrap_or(1).max(1)));
                continue;
            }
            let j = std::str::from_utf8(&r.body).ok().and_then(|t| Json::parse(t).ok());
            return match (r.status, j) {
                (200, Some(j)) => Ok(j),
                (n, Some(j)) => match j.get("error").and_then(|e| ErrorPayload::from_json(e).ok()) {
                    Some(e) => Err(ControlPlaneError { status: n, error: e.boxed() }),
                    None => Err(odd(format!("status {n}"))),
                },
                (n, None) => Err(odd(format!("status {n} without a readable text"))),
            };
        }
    }

    pub fn post(&self, path: &str, body: &Json) -> CpResult<Json> {
        self.send("POST", path, Some(body))
    }

    pub fn get(&self, path: &str, query: &[(&str, &str)]) -> CpResult<Json> {
        let q = query.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
        self.send("GET", &if q.is_empty() { path.to_owned() } else { format!("{path}?{q}") }, None)
    }

    fn ask<T: JsonCodec>(&self, path: &str, q: &impl JsonCodec) -> CpResult<T> {
        T::from_json(&self.post(path, &q.to_json())?).map_err(odd_json)
    }

    /// Listens to a slice until `each` returns false or the server ends the stream.
    pub fn listen(&self, slice: &str, since: i64, each: &mut dyn FnMut(StreamEvent) -> bool) -> CpResult<()> {
        let mut p = EventParser::default();
        let mut failed = Vec::new();
        let r = Request::new("GET", format!("{}/v1/slices/{}/events?since={since}", self.base, encode(slice)))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Accept", "text/event-stream")
            .timeout(None)
            .limit(usize::MAX)
            .stream(&mut |b| {
                if b.starts_with(b"{\"error\"") {
                    failed = b.to_vec();
                }
                p.feed(b).into_iter().all(&mut *each)
            })
            .map_err(away)?;
        if r.status != 200 {
            let e = std::str::from_utf8(&failed).ok().and_then(|t| ErrorPayload::from_json(Json::parse(t).ok()?.get("error")?).ok());
            return Err(e.map_or_else(|| odd(format!("status {}", r.status)), |e| ControlPlaneError { status: r.status, error: e.boxed() }));
        }
        Ok(())
    }
}

fn odd_json(e: ordinatio_core::json::JsonError) -> ControlPlaneError {
    odd(e.0)
}

impl ControlPlane for HttpControlPlaneClient {
    async fn get_slice_manifest(&self, _: &CallerContext, q: SliceManifestRequest) -> CpResult<SliceManifest> {
        self.ask(&format!("/v1/slices/{}/manifest", encode(&q.slice_id)), &q)
    }

    async fn get_blobs(&self, _: &CallerContext, q: GetBlobsRequest) -> CpResult<GetBlobsResponse> {
        let mut out: GetBlobsResponse = self.ask("/v1/blobs/batch", &q)?;
        for b in &mut out.blobs {
            if let Some(u) = b.url.take() {
                // The storage gets no token of ours, and what it sends is checked.
                let r = Request::new("GET", u).timeout(Some(Duration::from_secs(600))).limit(1 << 30).send().map_err(away)?;
                if r.status != 200 || sha256_hex(&r.body) != b.sha256 {
                    return Err(odd("an object from the storage is damaged"));
                }
                b.content_base64 = Some(base64::Bytes(r.body));
            }
        }
        Ok(out)
    }

    async fn commit(&self, _: &CallerContext, q: CommitRequest) -> CpResult<CommitResponse> {
        self.ask("/v1/documents/commit", &q)
    }
    async fn delete(&self, _: &CallerContext, q: DeleteRequest) -> CpResult<DeleteResponse> {
        self.ask("/v1/documents/delete", &q)
    }
    async fn promote(&self, _: &CallerContext, q: PromoteRequest) -> CpResult<PromoteResponse> {
        self.ask("/v1/documents/promote", &q)
    }
    async fn events_since(&self, _: &CallerContext, q: EventsSinceRequest) -> CpResult<Vec<SequencedEvent>> {
        let j = self.get("/v1/events", &[("slice", &q.slice_id), ("since", &q.since_seq.to_string())])?;
        Vec::from_json(&j).map_err(odd_json)
    }
    async fn search(&self, _: &CallerContext, q: SearchRequest) -> CpResult<SearchResponse> {
        self.ask("/v1/search", &q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_arrive_in_pieces() {
        let text = b": hello\n\nid: 1\nevent: upsert\ndata: {\"a\":1}\n\nevent: delete\ndata: x\ndata: y\n\n";
        for step in 1..text.len() {
            let mut p = EventParser::default();
            let all: Vec<_> = text.chunks(step).flat_map(|c| p.feed(c)).collect();
            let want = [("upsert", "{\"a\":1}"), ("delete", "x\ny")];
            assert_eq!(all.iter().map(|e| (e.name.as_str(), e.data.as_str())).collect::<Vec<_>>(), want, "{step}");
        }
    }
}
