use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use super::*;

const URL: &str = "https://signin.example.org";
const DID: &str = "did:webvh:QmSCID:signin.example.org";

#[test]
fn the_path_follows_the_did_to_https_transform() {
    let path = |did| served_path(did, URL);
    assert_eq!(path(DID).as_deref(), Some("/.well-known/did.jsonl"));
    assert_eq!(
        path("did:webvh:QmSCID:Signin.example.org:services:oidc").as_deref(),
        Some("/services/oidc/did.jsonl")
    );
    assert_eq!(
        path("did:scid:vh:1:QmSCID?src=signin.example.org").as_deref(),
        Some("/.well-known/did.jsonl")
    );
    // Hosted elsewhere, or nothing to host.
    for did in [
        "did:webvh:QmSCID:dids.example.net",
        "did:webvh:QmSCID:signin.example.org%3A8443",
        "did:webvh:QmSCID:signin.example.org:..",
        "did:webvh:QmSCID:signin.example.org:{x}",
        "did:webvh::signin.example.org",
        "did:key:z6Mk",
    ] {
        assert_eq!(path(did), None, "{did}");
    }
}

async fn fetch(app: &Router) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::get("/.well-known/did.jsonl")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_serverless_log_is_served_as_it_is_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(DID, URL, dir.path()).expect("this host's DID");
    assert_eq!(fetch(&app).await.status(), StatusCode::NOT_FOUND);

    for log in ["{\"versionId\":\"1-a\"}\n", "{\"versionId\":\"2-b\"}\n"] {
        install(dir.path(), log).unwrap();
        let r = fetch(&app).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/jsonl");
        let body = r.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), log.as_bytes());
    }
}

#[test]
fn a_log_hosted_elsewhere_has_no_route() {
    let dir = tempfile::tempdir().unwrap();
    assert!(router("did:webvh:QmSCID:dids.example.net", URL, dir.path()).is_none());
}

#[test]
fn a_log_continues_only_by_appending() {
    assert!(check_extends("a\nb\n", "a\nb\nc\n").is_ok());
    assert!(check_extends("a\nb\n", "a\nb").is_ok());
    assert!(check_extends("a\nb\n", "a\n").is_err());
    assert!(check_extends("a\nb\n", "a\nc\nb\n").is_err());
}
