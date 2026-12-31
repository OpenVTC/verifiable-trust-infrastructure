//! Step 4a: the health probes and the metrics, in-process (plan §4, step 4).

mod support;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use support::*;
use tower::ServiceExt;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::admission::AllowList;
use vti_oidc_provider::http::router;
use vti_oidc_provider::metrics::{self, Metrics, Refusal, TokenKind};
use vti_oidc_provider::probes::{self, Probes};
use vti_oidc_provider::store::ProviderStore;
use vti_oob_server::{Eligibility, Gate, OobHost};

const STRANGER: &str = "did:key:z6MkStrangerNotOnTheList";
const GOOD_ALLOW: &str = "[[allow]]\ndid = \"did:key:z6MkAlice\"\n";

async fn get(app: &Router, uri: &str) -> (StatusCode, String, String) {
    let response = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let ctype = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, ctype, String::from_utf8_lossy(&body).into_owned())
}

/// `/readyz` once the store has answered in time. On a busy machine it can miss
/// the probe's limit, which is right for a service and says nothing here.
async fn readyz(app: &Router) -> (StatusCode, String) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (status, _, body) = get(app, "/readyz").await;
        if json(&body)["storage"] == "ok" || std::time::Instant::now() > deadline {
            return (status, body);
        }
        // The probe keeps an answer this long.
        tokio::time::sleep(vti_common::health::PROBE_CACHE).await;
    }
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or(Value::Null)
}

/// A provider's probes over a real on-disk store and allow file.
struct Rig {
    app: Router,
    data: std::path::PathBuf,
    allow_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn rig(signers_loaded: bool, allow: Option<&str>) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let allow_path = dir.path().join("allow.toml");
    if let Some(text) = allow {
        std::fs::write(&allow_path, text).unwrap();
    }
    let store = ProviderStore::open(&data).unwrap();
    let probes = Arc::new(Probes::new(
        store.oob_records().clone(),
        signers_loaded,
        Arc::new(AllowList::new(Some(allow_path.clone()))),
    ));
    Rig {
        app: probes::router(probes),
        data,
        allow_path,
        _dir: dir,
    }
}

#[tokio::test]
async fn step_4a_livez_answers_ok_without_authentication() {
    let r = rig(true, Some(GOOD_ALLOW));
    let (status, _, body) = get(&r.app, "/livez").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["status"], "ok");
}

#[tokio::test]
async fn step_4a_readyz_is_ready_when_store_signer_and_allow_list_are_good() {
    let r = rig(true, Some(GOOD_ALLOW));
    let (status, body) = readyz(&r.app).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let v = json(&body);
    assert_eq!(v["status"], "ready");
    assert_eq!(
        (&v["storage"], &v["signer"], &v["allowList"]),
        (&"ok".into(), &"ok".into(), &"ok".into())
    );
}

#[tokio::test]
async fn step_4a_readyz_with_no_allow_file_is_ready_and_closed() {
    // A missing file is an empty list: nobody signs in, but the provider is up.
    let r = rig(true, None);
    let (status, body) = readyz(&r.app).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn step_4a_readyz_fails_while_the_allow_list_does_not_parse_and_recovers() {
    let r = rig(true, Some("this is [not toml"));
    let (status, body) = readyz(&r.app).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let v = json(&body);
    assert_eq!(v["status"], "notReady");
    assert_eq!(v["allowList"], "unavailable");
    assert_eq!(v["storage"], "ok");
    // Liveness is not readiness: a restart would not fix a file.
    assert_eq!(get(&r.app, "/livez").await.0, StatusCode::OK);
    // Repaired (a different length, so the stamp changes), it is ready again.
    std::fs::write(&r.allow_path, format!("{GOOD_ALLOW}\n# repaired\n")).unwrap();
    assert_eq!(readyz(&r.app).await.0, StatusCode::OK);
}

#[tokio::test]
async fn step_4a_readyz_fails_when_the_signers_are_not_loaded() {
    let r = rig(false, Some(GOOD_ALLOW));
    let (status, _, body) = get(&r.app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["signer"], "unavailable");
}

#[tokio::test]
async fn step_4a_readyz_fails_while_the_store_is_gone_but_livez_stays_up() {
    let r = rig(true, Some(GOOD_ALLOW));
    std::fs::remove_dir_all(&r.data).unwrap();
    let (status, _, body) = get(&r.app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(json(&body)["storage"], "unavailable");
    assert_eq!(get(&r.app, "/livez").await.0, StatusCode::OK);
}

#[tokio::test]
async fn step_4a_a_probe_body_names_no_path_and_no_cause() {
    let r = rig(true, Some("this is [not toml"));
    let (_, _, body) = get(&r.app, "/readyz").await;
    assert!(
        !body.contains("allow.toml") && !body.contains('/'),
        "{body}"
    );
}

#[tokio::test]
async fn step_4a_the_public_router_has_no_metrics_route() {
    let h = harness();
    let app = router(h.door.clone());
    assert_eq!(get(&app, "/metrics").await.0, StatusCode::NOT_FOUND);
    // `/health` (task 1b) is as it was.
    let (status, _, body) = get(&app, "/health").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
}

#[tokio::test]
async fn step_4a_the_metrics_router_serves_text_and_nothing_else() {
    let app = metrics::router(Arc::new(Metrics::default()));
    let (status, ctype, body) = get(&app, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(ctype.starts_with("text/plain"), "{ctype}");
    assert!(body.contains("# TYPE vti_oidc_sign_ins_started_total counter"));
    for path in ["/livez", "/readyz", "/health", "/jwks.json", "/authorize"] {
        assert_eq!(get(&app, path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn step_4a_counters_start_at_zero_and_render_every_label() {
    let text = Metrics::default().render();
    for reason in Refusal::ALL {
        let line = format!(
            "vti_oidc_sign_ins_refused_total{{reason=\"{}\"}} 0",
            reason.label()
        );
        assert!(text.contains(&line), "{line}");
    }
    assert!(text.contains("vti_oidc_tokens_issued_total{token=\"refresh\"} 0"));
}

#[tokio::test]
async fn step_4a_a_started_and_an_approved_sign_in_are_counted() {
    let h = harness();
    let authz = h.new_authz().await;
    let k_b = party(31);
    let conn = Conn::browser("192.0.2.10", Some(&authz));
    let (reply, id) = request(&h, &k_b, &conn).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let text = h.host.metrics().render();
    assert!(text.contains("vti_oidc_sign_ins_started_total 1"), "{text}");
    assert!(
        text.contains("vti_oidc_sign_ins_approved_total 0"),
        "{text}"
    );
    let approved =
        wallet_approves(&h, &conn, &k_b, &id.unwrap(), &h.alice, now_epoch() + 600).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let text = h.host.metrics().render();
    assert!(
        text.contains("vti_oidc_sign_ins_approved_total 1"),
        "{text}"
    );
    for secret in [h.alice.did.as_str(), authz.as_str()] {
        assert!(!text.contains(secret), "{secret} leaked into the metrics");
    }
}

#[tokio::test]
async fn step_4a_refusals_are_counted_by_reason() {
    let h = harness();
    let aud = Default::default();
    // Not on the allow list, at `prove` step 3 and once proven.
    let stranger = h.host.gate(Gate::Known, aud, STRANGER).await.unwrap();
    assert!(matches!(stranger, Eligibility::Refused { .. }));
    let _ = h.host.gate(Gate::Proved, aud, STRANGER).await.unwrap();
    // Admission down: fails closed, counted apart.
    h.admission.set_down(true);
    let _ = h.host.gate(Gate::Decided, aud, &h.alice.did).await.unwrap();
    let text = h.host.metrics().render();
    assert!(
        text.contains("vti_oidc_sign_ins_refused_total{reason=\"not_allowed\"} 2"),
        "{text}"
    );
    assert!(
        text.contains("vti_oidc_sign_ins_refused_total{reason=\"admission_unavailable\"} 1"),
        "{text}"
    );
}

#[test]
fn step_4a_audit_stages_map_to_refusal_reasons() {
    for (stage, reason) in [
        ("declined", Refusal::Declined),
        ("expired", Refusal::Expired),
        ("cancelled", Refusal::Cancelled),
        ("proofFailed", Refusal::ProofFailed),
    ] {
        assert_eq!(Refusal::from_stage(stage), Some(reason));
    }
    assert_eq!(Refusal::from_stage("approved"), None);
    assert_eq!(Refusal::from_stage("requested"), None);
    let m = Metrics::default();
    m.token_issued(TokenKind::Refresh);
    assert!(
        m.render()
            .contains("vti_oidc_tokens_issued_total{token=\"refresh\"} 1")
    );
}
