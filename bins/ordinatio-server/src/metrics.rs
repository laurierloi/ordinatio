//! Counters and durations: as a page for Prometheus, and sent to an OpenTelemetry
//! collector when one is configured.

use ordinatio_core::Timestamp;
use ordinatio_core::json::Json;
use ordinatio_net::Request;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Upper bounds of the duration buckets, in milliseconds.
const BUCKETS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 5000, 30_000];

#[derive(Default, Clone)]
struct Route {
    by_status: BTreeMap<u16, u64>,
    buckets: [u64; BUCKETS.len() + 1],
    sum_ms: u64,
    count: u64,
}

#[derive(Default)]
pub struct Metrics {
    routes: Mutex<BTreeMap<&'static str, Route>>,
    pub streams: AtomicI64,
    events: Mutex<BTreeMap<&'static str, u64>>,
}

impl Metrics {
    pub fn request(&self, route: &'static str, status: u16, took: Duration) {
        let ms = took.as_millis() as u64;
        let mut m = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let r = m.entry(route).or_default();
        *r.by_status.entry(status).or_default() += 1;
        r.buckets[BUCKETS.iter().position(|b| ms <= *b).unwrap_or(BUCKETS.len())] += 1;
        r.sum_ms += ms;
        r.count += 1;
    }
    /// Counts something that happened, for example expired documents.
    pub fn count(&self, what: &'static str, n: u64) {
        *self.events.lock().unwrap_or_else(PoisonError::into_inner).entry(what).or_default() += n;
    }

    pub fn page(&self) -> String {
        let mut o = String::from("# TYPE ordinatio_requests_total counter\n");
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        for (n, r) in &routes {
            for (s, c) in &r.by_status {
                let _ = writeln!(o, "ordinatio_requests_total{{route=\"{n}\",status=\"{s}\"}} {c}");
            }
        }
        o.push_str("# TYPE ordinatio_request_duration_seconds histogram\n");
        for (n, r) in &routes {
            let mut sum = 0;
            for (i, c) in r.buckets.iter().enumerate() {
                sum += c;
                let le = BUCKETS.get(i).map_or("+Inf".to_owned(), |b| (*b as f64 / 1000.0).to_string());
                let _ = writeln!(o, "ordinatio_request_duration_seconds_bucket{{route=\"{n}\",le=\"{le}\"}} {sum}");
            }
            let _ = writeln!(o, "ordinatio_request_duration_seconds_sum{{route=\"{n}\"}} {}", r.sum_ms as f64 / 1000.0);
            let _ = writeln!(o, "ordinatio_request_duration_seconds_count{{route=\"{n}\"}} {}", r.count);
        }
        let _ = writeln!(o, "# TYPE ordinatio_event_streams gauge\nordinatio_event_streams {}", self.streams.load(Ordering::Relaxed));
        o.push_str("# TYPE ordinatio_care_total counter\n");
        for (n, c) in self.events.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            let _ = writeln!(o, "ordinatio_care_total{{what=\"{n}\"}} {c}");
        }
        o
    }

    /// The same numbers in the JSON form of the OpenTelemetry protocol.
    fn otlp(&self, start: Timestamp, now: Timestamp) -> Json {
        let s = |v: &str| Json::Str(v.to_owned());
        let obj = |f: Vec<(&str, Json)>| Json::Obj(f.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
        let ns = |t: Timestamp| s(&format!("{}000000", t.0));
        let attr = |k: &str, v: &str| obj(vec![("key", s(k)), ("value", obj(vec![("stringValue", s(v))]))]);
        let int = |n: u64| s(&n.to_string());
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut counts = Vec::new();
        let mut times = Vec::new();
        for (n, r) in &routes {
            for (st, c) in &r.by_status {
                counts.push(obj(vec![
                    ("attributes", Json::Arr(vec![attr("http.route", n), attr("http.response.status_code", &st.to_string())])),
                    ("startTimeUnixNano", ns(start)),
                    ("timeUnixNano", ns(now)),
                    ("asInt", int(*c)),
                ]));
            }
            times.push(obj(vec![
                ("attributes", Json::Arr(vec![attr("http.route", n)])),
                ("startTimeUnixNano", ns(start)),
                ("timeUnixNano", ns(now)),
                ("count", int(r.count)),
                ("sum", Json::Float(r.sum_ms as f64)),
                ("bucketCounts", Json::Arr(r.buckets.iter().map(|b| int(*b)).collect())),
                ("explicitBounds", Json::Arr(BUCKETS.iter().map(|b| Json::Float(*b as f64)).collect())),
            ]));
        }
        let gauge = obj(vec![("timeUnixNano", ns(now)), ("asInt", s(&self.streams.load(Ordering::Relaxed).to_string()))]);
        let metrics = vec![
            obj(vec![
                ("name", s("ordinatio.requests")),
                ("sum", obj(vec![("aggregationTemporality", Json::Int(2)), ("isMonotonic", Json::Bool(true)), ("dataPoints", Json::Arr(counts))])),
            ]),
            obj(vec![
                ("name", s("ordinatio.request.duration")),
                ("unit", s("ms")),
                ("histogram", obj(vec![("aggregationTemporality", Json::Int(2)), ("dataPoints", Json::Arr(times))])),
            ]),
            obj(vec![("name", s("ordinatio.event_streams")), ("gauge", obj(vec![("dataPoints", Json::Arr(vec![gauge]))]))]),
        ];
        let scope = obj(vec![("scope", obj(vec![("name", s("ordinatio-server"))])), ("metrics", Json::Arr(metrics))]);
        let resource = obj(vec![("attributes", Json::Arr(vec![attr("service.name", "ordinatio-server"), attr("service.version", env!("CARGO_PKG_VERSION"))]))]);
        obj(vec![("resourceMetrics", Json::Arr(vec![obj(vec![("resource", resource), ("scopeMetrics", Json::Arr(vec![scope]))])]))])
    }

    /// Sends everything to a collector. A collector that is away does no harm.
    pub fn send(&self, endpoint: &str, start: Timestamp, now: Timestamp) -> Result<(), String> {
        let body = self.otlp(start, now).to_string();
        let url = format!("{}/v1/metrics", endpoint.trim_end_matches('/'));
        let r = Request::new("POST", url).header("Content-Type", "application/json").body(body.as_bytes()).timeout(Some(Duration::from_secs(5))).send();
        match r {
            Ok(r) if r.status < 300 => Ok(()),
            Ok(r) => Err(format!("status {}", r.status)),
            Err(e) => Err(e.to_string()),
        }
    }
}
