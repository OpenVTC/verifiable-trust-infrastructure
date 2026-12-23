use std::collections::BTreeSet;

use super::*;

fn open() -> (tempfile::TempDir, ProviderStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = vti_common::store::test_fixture::open_with_keyspaces(dir.path(), ALL).unwrap();
    let ours = ProviderStore::from_store(&store).expect("every keyspace opens");
    (dir, ours)
}

#[tokio::test]
async fn store_opens_every_keyspace() {
    let (_dir, store) = open();
    // Each handle is its own keyspace: a row in one is in no other.
    let handles = [
        store.oob_records(),
        store.oob_accepted_ids(),
        store.authz_requests(),
        store.oob_bindings(),
        store.codes(),
        store.sessions(),
        store.access_tokens(),
        store.refresh_tokens(),
        store.vtc_subjects(),
        store.logout_sessions(),
    ];
    assert_eq!(handles.len(), ALL.len());
    for (i, ks) in handles.iter().enumerate() {
        ks.insert_raw(format!("row-{i}"), vec![i as u8])
            .await
            .unwrap();
    }
    for (i, ks) in handles.iter().enumerate() {
        for j in 0..handles.len() {
            let found = ks.get_raw(format!("row-{j}")).await.unwrap();
            assert_eq!(found.is_some(), i == j, "keyspace {i} holds row {j}?");
        }
    }
    let names: BTreeSet<_> = ALL.iter().collect();
    assert_eq!(names.len(), ALL.len(), "keyspace names are distinct");
}

#[tokio::test]
async fn the_store_opens_on_a_fresh_directory() {
    let dir = tempfile::tempdir().unwrap();
    let store = ProviderStore::open(dir.path()).expect("opens and creates every keyspace");
    store.codes().insert_raw("k", b"v".to_vec()).await.unwrap();
    assert_eq!(
        store.codes().get_raw("k").await.unwrap().as_deref(),
        Some(&b"v"[..])
    );
}

#[tokio::test]
async fn a_row_is_keyed_by_the_digest_of_the_secret_never_the_secret() {
    let (_dir, store) = open();
    let code = "the-code-the-app-holds";
    let record = CodeRecord {
        authz_request_id: "req-1".into(),
        issued_at: 1_000,
        used: false,
    };
    store
        .codes()
        .insert(digest_key(code), &record)
        .await
        .unwrap();

    let key = digest_key(code);
    assert_eq!(key.len(), 64, "lowercase hex of a SHA-256");
    assert!(!String::from_utf8(key.clone()).unwrap().contains(code));
    let back: CodeRecord = store
        .codes()
        .get(key)
        .await
        .unwrap()
        .expect("found by digest");
    assert!(!back.used);
    assert!(
        store
            .codes()
            .get_raw(code.as_bytes().to_vec())
            .await
            .unwrap()
            .is_none()
    );
    assert_ne!(digest_key("a"), digest_key("b"));
}

#[test]
fn records_refuse_unknown_fields_and_print_no_request_content() {
    let json = r#"{"authz_request_id":"r","issued_at":1,"extra":true}"#;
    assert!(serde_json::from_str::<CodeRecord>(json).is_err());

    let request = AuthzRequest {
        client_id: "app-1".into(),
        redirect_uri: "https://app.example.org/cb".into(),
        state: Some("state-value".into()),
        nonce: Some("nonce-value".into()),
        code_challenge: Some("challenge-value".into()),
        max_age: None,
        expires_at: 2_000,
    };
    let shown = format!("{request:?}");
    for hidden in [
        "state-value",
        "nonce-value",
        "challenge-value",
        "https://app",
    ] {
        assert!(!shown.contains(hidden), "{shown}");
    }
    let again: AuthzRequest =
        serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
    assert_eq!(again.client_id, "app-1");
}
