//! Step 2 (design note §3.5): grants kept across a restart.

use super::*;
use vta_sdk::session::{RecordStore, SealKey};

use crate::grants::GrantStore;

const SEAL: [u8; 32] = [42; 32];

/// A client identity that outlives one client, as a stored one does.
fn identity() -> (String, String) {
    did_key()
}

fn file_store(dir: &std::path::Path, vta: &FakeVta, sealed: bool) -> GrantStore {
    let mut records = RecordStore::file(dir.to_path_buf());
    if sealed {
        records = records.with_seal_key(SealKey::from_bytes(SEAL));
    }
    GrantStore::new(Arc::new(records), vta.did.clone())
}

fn client_over(
    vta: &Arc<FakeVta>,
    me: &(String, String),
    store: GrantStore,
) -> (Arc<HcpClient>, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let config = HcpConfig::new(ClientSecrets::did_key(&me.0, &me.1), vta.did.clone())
        .with_observer(recorder.clone())
        .with_grant_store(store);
    (HcpClient::with_wire(config, vta.clone()).unwrap(), recorder)
}

fn read_own_answer(vta: &str) -> Value {
    reply(
        vta,
        &format!("{GRANTS_READ_OWN}#response"),
        json!({ "grant": { "grantId": GRANT_ID }, "directives": [] }),
    )
}

fn sessions_file(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("sessions.json")).unwrap_or_default()
}

fn tmp(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("hcp-restore-{name}-"))
        .tempdir()
        .unwrap()
}

#[tokio::test]
async fn a_new_client_over_the_same_store_reads_under_the_same_grant() {
    let dir = tmp("same");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    // The second client has never seen the grant; the VTA is asked once
    // (read-own), then the query goes under the same token.
    vta.script([read_own_answer(&v), query_answer(&v)]);
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let restored = second.restore_grants().await.unwrap();
    assert_eq!(restored.len(), 1);
    assert!(matches!(&restored[0], GrantStatus::Granted(i) if i.handle == handle));
    let answer = second.query(&handle, query_args()).await.unwrap();
    assert!(!answer.payload.to_string().contains(TOKEN));

    let sent = vta.sent();
    assert_eq!(sent[1]["type"], GRANTS_READ_OWN, "checked before use");
    assert_eq!(sent[1]["payload"]["accessToken"], TOKEN);
    assert_eq!(sent[2]["type"], QUERY);
    assert_eq!(sent[2]["payload"]["accessToken"], TOKEN);
}

#[tokio::test]
async fn nothing_is_presented_under_a_restored_grant_until_the_vta_has_answered() {
    let dir = tmp("unchecked");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    // The VTA cannot be reached: restore fails, and a query is not sent under
    // the unchecked grant.
    vta.replies
        .lock()
        .unwrap()
        .push_back(Err(VtaError::DidcommTransport("down".into())));
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    assert!(second.restore_grants().await.is_err());
    vta.replies
        .lock()
        .unwrap()
        .push_back(Err(VtaError::DidcommTransport("down".into())));
    assert!(second.query(&handle, query_args()).await.is_err());
    assert!(
        vta.sent().iter().all(|d| d["type"] != QUERY),
        "no query went out under an unchecked grant"
    );
    // Back up: the next try checks it, then serves.
    vta.script([read_own_answer(&v), query_answer(&v)]);
    second.query(&handle, query_args()).await.unwrap();
}

#[tokio::test]
async fn a_temporary_grant_past_its_end_is_not_restored() {
    let dir = tmp("expired");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    let mut grant = granted(&v);
    grant["payload"]["tokenExpiresAt"] = json!("2000-01-01T00:00:00Z");
    grant["payload"]["grant"]["expiresAt"] = json!("2000-01-01T00:00:00Z");
    vta.script([grant]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let restored = second.restore_grants().await.unwrap();
    assert!(
        matches!(&restored[0], GrantStatus::Ended { handle: h, reason: EndReason::Expired, .. } if *h == handle),
        "{restored:?}"
    );
    assert_eq!(vta.sent().len(), 1, "the VTA was not asked about it");
    // And it is gone from the store.
    let (third, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    assert!(third.restore_grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_raw_read_of_the_file_shows_no_token_or_key_and_no_key_means_no_grant() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();

    // Sealed: the file holds the record, and neither the token, nor the
    // client's key (held here by the host, as handed in), nor the grant.
    let dir = tmp("raw");
    vta.script([granted(&v)]);
    let (c, events) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    granted_handle(&c).await;
    let raw = sessions_file(dir.path());
    assert!(raw.contains("record:hcp-grant:"), "{raw}");
    for secret in [TOKEN, me.1.as_str(), GRANT_ID] {
        assert!(!raw.contains(secret), "{secret} is in the clear");
    }
    assert!(
        !events
            .events()
            .iter()
            .any(|e| matches!(e, HcpEvent::NotKept { .. }))
    );

    // No seal key: nothing is written, the grant works until the client
    // stops, the host is told, and a restart finds nothing.
    let dir = tmp("nokey");
    vta.script([granted(&v), query_answer(&v)]);
    let (c, events) = client_over(&vta, &me, file_store(dir.path(), &vta, false));
    let handle = granted_handle(&c).await;
    assert!(
        events
            .events()
            .iter()
            .any(|e| matches!(e, HcpEvent::NotKept { .. }))
    );
    c.query(&handle, query_args()).await.unwrap();
    let raw = sessions_file(dir.path());
    assert!(!raw.contains(TOKEN) && !raw.contains("record:"), "{raw}");
    drop(c);
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, false));
    assert!(second.restore_grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn each_write_of_a_record_uses_a_new_nonce_and_a_moved_record_ends_its_handle() {
    let dir = tmp("nonce");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (c, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&c).await;

    let key = format!("record:hcp-grant:{v}:{handle}");
    let sealed = |dir: &std::path::Path| -> String {
        let map: Value = serde_json::from_str(&sessions_file(dir)).unwrap();
        map[&key]["sealed"].as_str().unwrap().to_string()
    };
    let mut seen = vec![sealed(dir.path())];
    for _ in 0..3 {
        // The host recording the visitor's confirmation rewrites the record.
        c.confirm_grant(&handle).await.unwrap();
        seen.push(sealed(dir.path()));
    }
    let nonce = |s: &String| s[..16].to_string(); // 12 bytes, base64url
    let mut nonces: Vec<_> = seen.iter().map(nonce).collect();
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), seen.len(), "a nonce was reused");
    drop(c);

    // Put the index's envelope where the grant's record was: it is sealed
    // under the same key but for another record, so it does not open.
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_str(&sessions_file(dir.path())).unwrap();
    let index = map[&format!("record:hcp-grants:{v}")].clone();
    map.insert(key, index);
    std::fs::write(
        dir.path().join("sessions.json"),
        Value::Object(map).to_string(),
    )
    .unwrap();
    let (second, events) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let restored = second.restore_grants().await.unwrap();
    assert!(
        matches!(
            &restored[0],
            GrantStatus::Ended {
                reason: EndReason::Unreadable,
                ..
            }
        ),
        "{restored:?}"
    );
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Ended {
            reason: EndReason::Unreadable,
            ..
        }
    )));
    assert_eq!(vta.sent().len(), 1, "nothing was sent under it");
}

#[tokio::test]
async fn a_revocation_made_while_the_client_was_down_ends_the_handle() {
    let dir = tmp("revoked");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    vta.script([refused(&v, "hcp:invalidToken", "the token is not honoured")]);
    let (second, events) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let restored = second.restore_grants().await.unwrap();
    assert!(
        matches!(
            &restored[0],
            GrantStatus::Ended {
                reason: EndReason::TokenRefused { .. },
                ..
            }
        ),
        "{restored:?}"
    );
    let err = second.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err}");
    assert!(
        vta.sent().iter().all(|d| d["type"] != QUERY),
        "no query went out"
    );
    assert!(
        events
            .events()
            .iter()
            .any(|e| matches!(e, HcpEvent::Ended { .. }))
    );
    // Forgotten for good: a third client finds nothing.
    let (third, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    assert!(third.restore_grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_revocation_notice_forgets_the_kept_record() {
    let dir = tmp("forget");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (c, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    granted_handle(&c).await;
    let n = notice(
        &vta,
        &c,
        "urn:uuid:4e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b",
        &vta.key,
    )
    .await;
    c.handle_inbound(n).await;
    let store = file_store(dir.path(), &vta, true);
    assert!(store.load_all().is_empty(), "a revoked grant is not kept");
}

#[tokio::test]
async fn a_persistent_grant_keeps_no_token_and_is_renewed_on_restore() {
    const RENEWED: &str = "hcp_at_renewed_00112233445566778899aabbccdd";
    let dir = tmp("persistent");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted_persistent(&v, "2099-01-01T00:00:00Z")]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    let records = file_store(dir.path(), &vta, true).load_all();
    let record = records[0].1.as_ref().unwrap();
    assert!(record.persistent && record.token.is_none(), "{record:?}");

    vta.script([
        reply(
            &v,
            &format!("{RENEW}#response"),
            json!({ "accessToken": RENEWED, "tokenExpiresAt": "2099-01-01T00:00:00Z" }),
        ),
        query_answer_echoing(&v, RENEWED),
    ]);
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    second.restore_grants().await.unwrap();
    second.query(&handle, query_args()).await.unwrap();
    let sent = vta.sent();
    assert_eq!(sent[1]["type"], RENEW);
    assert_eq!(sent[1]["payload"].get("accessToken"), None);
    assert_eq!(sent[2]["payload"]["accessToken"], RENEWED);
}

#[tokio::test]
async fn the_visitors_confirmation_is_kept_with_the_grant() {
    let dir = tmp("confirm");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    assert!(matches!(first.status(&handle).await, Some(GrantStatus::Granted(i)) if !i.confirmed));
    first.confirm_grant(&handle).await.unwrap();
    drop(first);

    vta.script([read_own_answer(&v)]);
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let restored = second.restore_grants().await.unwrap();
    assert!(matches!(&restored[0], GrantStatus::Granted(i) if i.confirmed));
}

/// The check of a restored temporary grant follows the renewal's rule: a
/// refusal only for now leaves it kept, unchecked and unserved, and the VTA is
/// asked again only after the wait.
#[tokio::test]
async fn a_check_refused_for_now_keeps_the_grant_unserved() {
    let dir = tmp("check-put-off");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = identity();
    vta.script([granted(&v)]);
    let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let handle = granted_handle(&first).await;
    drop(first);

    vta.script([refused(&v, "unavailable", &format!("busy {TOKEN}"))]);
    let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
    let err = second.restore_grants().await.unwrap_err();
    assert!(
        matches!(&err, HcpError::PutOff { operation: Operation::ReadGrant, retry_after, .. }
            if *retry_after <= Duration::from_secs(1)),
        "{err:?}"
    );
    assert!(!format!("{err} {err:?}").contains(TOKEN));
    // Within the wait nothing is sent, neither the check nor the query.
    let err = second.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::PutOff { .. }), "{err:?}");
    assert_eq!(vta.sent().len(), 2);
    assert_eq!(file_store(dir.path(), &vta, true).load_all().len(), 1);

    second.ready_now(&handle).await;
    vta.script([read_own_answer(&v), query_answer(&v)]);
    second.query(&handle, query_args()).await.unwrap();
}

#[tokio::test]
async fn a_check_refused_for_good_ends_the_handle() {
    for code in [
        "hcp:invalidToken",
        "hcp/grants/read-own:grantRevoked",
        "hcp/grants/read-own:grantExpired",
        "permissionDenied",
    ] {
        let dir = tmp("check-final");
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let me = identity();
        vta.script([granted(&v)]);
        let (first, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
        granted_handle(&first).await;
        drop(first);
        vta.script([refused(&v, code, "no")]);
        let (second, _) = client_over(&vta, &me, file_store(dir.path(), &vta, true));
        let restored = second.restore_grants().await.unwrap();
        assert!(
            matches!(&restored[0], GrantStatus::Ended { reason: EndReason::TokenRefused { code: c }, .. } if c == code),
            "{restored:?}"
        );
        assert!(file_store(dir.path(), &vta, true).load_all().is_empty());
    }
}
