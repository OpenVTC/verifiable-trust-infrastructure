//! Prometheus metrics for operational observability.
//!
//! Records request count and latency per endpoint. Exposed via
//! `GET /metrics` in Prometheus text format. Requires authentication
//! (any role including Monitor).

#[cfg(feature = "rest")]
use axum::{
    body::Body,
    extract::{MatchedPath, Request},
    http::Method,
    middleware::Next,
    response::Response,
};
pub use metrics_exporter_prometheus::PrometheusHandle;

/// Install the Prometheus metrics recorder (call once at startup).
///
/// Returns a handle for rendering metrics. The global recorder is installed
/// so all `counter!()` and `histogram!()` calls throughout the codebase
/// are captured.
/// Idempotent: the recorder is process-global and can be installed only once,
/// so a second call (a VTA restarted in the same process, as an embedding
/// application does) returns the handle the first installed.
pub fn install() -> PrometheusHandle {
    static HANDLE: std::sync::OnceLock<PrometheusHandle> = std::sync::OnceLock::new();
    HANDLE
        .get_or_init(|| {
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .install_recorder()
                .expect("failed to install Prometheus recorder")
        })
        .clone()
}

/// How often [`keep_up`] folds the recorded samples together.
#[cfg(feature = "rest")]
const UPKEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Fold the histograms' samples into their distributions, every few seconds.
///
/// The recorder keeps every sample until somebody reads the metrics or asks
/// for this, so without it a VTA nobody reads the metrics of would keep one
/// per request.
#[cfg(feature = "rest")]
pub async fn keep_up(handle: PrometheusHandle) {
    let mut every = tokio::time::interval(UPKEEP_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        handle.run_upkeep();
    }
}

/// The `path` label of a request that matches no route.
#[cfg(feature = "rest")]
const NO_ROUTE: &str = "unmatched";

/// The `method` label of a request whose method is none of the usual ones.
#[cfg(feature = "rest")]
const OTHER_METHOD: &str = "other";

/// The `method` label. A client may send any word as its method, so only the
/// usual ones are named.
#[cfg(feature = "rest")]
fn method_label(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        _ => OTHER_METHOD,
    }
}

/// Axum middleware that records per-request metrics.
///
/// Metrics emitted:
/// - `http_requests_total` (counter) — labels: method, path, status
/// - `http_request_duration_seconds` (histogram) — labels: method, path
///
/// `path` is the route as it was registered (`/calendar/feeds/{token}`), never
/// the path that was asked for, and `method` is one of a fixed set. Each new
/// pair of labels is a series the recorder keeps for good, so a label may not
/// hold what a client chooses; a path can also hold a secret.
#[cfg(feature = "rest")]
pub async fn track_metrics(req: Request<Body>, next: Next) -> Response {
    let method = method_label(req.method());
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| NO_ROUTE.to_string(), |route| route.as_str().to_string());

    let start = std::time::Instant::now();
    let response = next.run(req).await;
    let duration = start.elapsed().as_secs_f64();

    let status = response.status().as_u16().to_string();

    metrics::counter!("http_requests_total", "method" => method, "path" => path.clone(), "status" => status)
        .increment(1);
    metrics::histogram!("http_request_duration_seconds", "method" => method, "path" => path)
        .record(duration);

    response
}

#[cfg(all(test, feature = "rest"))]
mod tests {
    use super::*;
    use tower::ServiceExt;

    /// Send `requests` through the VTA's router and return the rendered lines
    /// of the two request metrics.
    fn rendered(requests: Vec<Request<Body>>) -> Vec<String> {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        // The recorder is this thread's only, and the runtime stays on it.
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(async {
                    let (app, _ctx) = crate::test_support::build_test_app().await;
                    let app = app.layer(axum::middleware::from_fn(track_metrics));
                    for request in requests {
                        app.clone().oneshot(request).await.expect("an answer");
                    }
                });
        });
        recorder
            .handle()
            .render()
            .lines()
            .filter(|line| line.starts_with("http_request"))
            .map(str::to_string)
            .collect()
    }

    fn request(method: &str, path: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .expect("a request")
    }

    /// The number of `http_requests_total` and `http_request_duration_seconds`
    /// series.
    fn series(lines: &[String]) -> (usize, usize) {
        let of = |name: &str| lines.iter().filter(|l| l.starts_with(name)).count();
        (
            of("http_requests_total{"),
            of("http_request_duration_seconds_count{"),
        )
    }

    #[test]
    fn made_up_paths_and_methods_add_no_series() {
        const MADE_UP: usize = 200;
        let mut requests = Vec::new();
        for i in 0..MADE_UP {
            requests.push(request("GET", &format!("/made/up/{i}")));
            requests.push(request("POST", &format!("/made-up-{i}")));
            requests.push(request(&format!("MADEUP{i}"), "/trust-tasks"));
        }
        let lines = rendered(requests);

        // GET and POST on an unknown path and "other" on a known one. An
        // unknown GET is answered 404 and then 429, once its limit is used up.
        let (counters, histograms) = series(&lines);
        assert!(counters <= 6, "{counters} counters: {lines:#?}");
        assert_eq!(histograms, 3, "{lines:#?}");
        assert!(
            !lines.iter().any(|l| l.to_lowercase().contains("made")),
            "what a client sent is in the metrics: {lines:#?}"
        );
        // Every request was counted all the same.
        let counted: usize = lines
            .iter()
            .filter(|l| l.starts_with("http_requests_total{"))
            .map(|l| l.rsplit(' ').next().unwrap().parse::<usize>().unwrap())
            .sum();
        assert_eq!(counted, 3 * MADE_UP);
    }

    #[test]
    fn a_known_route_is_counted_under_its_own_path() {
        let lines = rendered(vec![
            request("GET", "/auth/portal"),
            request("GET", "/auth/portal?a=1"),
        ]);
        let counter = lines
            .iter()
            .find(|l| l.starts_with("http_requests_total{"))
            .expect("a counter");
        assert!(
            counter.contains(r#"method="GET""#) && counter.contains(r#"path="/auth/portal""#),
            "{counter}"
        );
        assert!(counter.ends_with(" 2"), "{counter}");
        assert_eq!(series(&lines), (1, 1));
    }

    #[test]
    fn only_the_usual_methods_are_named() {
        for name in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            let method = Method::from_bytes(name.as_bytes()).unwrap();
            assert_eq!(method_label(&method), name);
        }
        for name in ["TRACE", "CONNECT", "get", "SOMETHINGLONGERTHANFIFTEEN"] {
            let method = Method::from_bytes(name.as_bytes()).unwrap();
            assert_eq!(method_label(&method), OTHER_METHOD);
        }
    }
}
