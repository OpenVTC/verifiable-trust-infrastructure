use super::*;

#[test]
fn a_status_is_delivered_retried_or_refused() {
    for ok in [200, 204, 299] {
        assert_eq!(classify_status(ok), Delivery::Delivered, "{ok}");
    }
    // A failure that may pass.
    for later in [408, 429, 500, 502, 503, 599] {
        assert!(
            matches!(classify_status(later), Delivery::Retry(_)),
            "{later}"
        );
    }
    // The app's answer will not change: `400` says the token was refused, a
    // redirect is never followed.
    for never in [301, 302, 400, 401, 403, 404, 410] {
        assert!(
            matches!(classify_status(never), Delivery::Refused(_)),
            "{never}"
        );
    }
}

#[tokio::test]
async fn the_http_transport_refuses_targets_the_address_policy_refuses() {
    let public = HttpTransport {
        policy: vta_sdk::http::EndpointPolicy::public_only(),
    };
    // No connection is attempted for any of these: the guard refuses them first.
    for uri in [
        "http://app.example.org/logout",
        "https://127.0.0.1/logout",
        "https://localhost/logout",
        "https://10.0.0.5/logout",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pw@app.example.org/logout",
    ] {
        assert!(
            matches!(public.deliver(uri, "t").await, Delivery::Refused(_)),
            "{uri}"
        );
    }
}

#[test]
fn a_sid_is_fresh_and_has_the_shape_of_128_bits() {
    let (a, b) = (new_sid(), new_sid());
    assert_ne!(a, b);
    assert_eq!(a.len(), 22);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
}

#[test]
fn a_record_debug_names_no_person() {
    let record = LogoutRecord {
        did: "did:key:z6MkSecretPerson".into(),
        client_id: "app-1".into(),
        sub: "pairwise-sub-value".into(),
        sid: "session-id-value".into(),
        expires_at: 1,
        ended_at: None,
        attempts: 0,
        next_attempt_at: 0,
    };
    let text = format!("{record:?}");
    for secret in ["did:key", "pairwise-sub-value", "session-id-value"] {
        assert!(!text.contains(secret), "{text}");
    }
    assert!(text.contains("app-1"));
}

fn record(sid: &str, client: &str) -> LogoutRecord {
    LogoutRecord {
        did: "did:key:z6MkAlice".into(),
        client_id: client.into(),
        sub: "sub".into(),
        sid: sid.into(),
        expires_at: 10_000,
        ended_at: None,
        attempts: 0,
        next_attempt_at: 0,
    }
}

#[tokio::test]
async fn a_refresh_that_lost_the_race_with_not_me_takes_back_the_record_it_wrote() {
    // A refresh in flight while "Not me" revoked the family: the old record was
    // delivered and removed, then the refresh wrote a new live one. The refresh
    // takes back only a record that is still live.
    let dir = tempfile::tempdir().unwrap();
    let raw = vti_common::store::test_fixture::open_with_keyspaces(dir.path(), crate::store::ALL)
        .unwrap();
    let store = ProviderStore::from_store(&raw).unwrap();

    store.note_logout_target(record("s1", "app")).await.unwrap();
    assert!(store.forget_live_logout_target("s1", "app").await.unwrap());
    assert!(store.logout_records().await.unwrap().is_empty());
    assert!(!store.forget_live_logout_target("s1", "app").await.unwrap());

    // A decided logout is not taken back: it is still to be delivered.
    store.note_logout_target(record("s2", "app")).await.unwrap();
    store.end_logout_session("s2", 50).await.unwrap();
    assert!(!store.forget_live_logout_target("s2", "app").await.unwrap());
    assert_eq!(store.logout_records().await.unwrap().len(), 1);
}
