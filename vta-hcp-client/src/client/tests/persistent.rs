//! Step 14 (design note §3.5): keeping a connection. A request asks for a
//! persistent grant; one the person elects is renewed by the client's key and
//! holds no token at rest; one not elected stays temporary; revocation and a
//! renewal past the VTA's horizon end it.

use super::*;
use vta_sdk::session::{RecordStore, SealKey};

use crate::grants::GrantStore;

const SEAL: [u8; 32] = [42; 32];
const RENEWED: &str = "hcp_at_renewed_00112233445566778899aabbccdd";
const RENEWED_AGAIN: &str = "hcp_at_renewed_ffeeddccbbaa99887766554433221100";
const FAR: &str = "2099-01-01T00:00:00Z";

fn tmp(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("hcp-persistent-{name}-"))
        .tempdir()
        .unwrap()
}

fn store(dir: &std::path::Path, vta: &FakeVta) -> GrantStore {
    let records = RecordStore::file(dir.to_path_buf()).with_seal_key(SealKey::from_bytes(SEAL));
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

fn renewed(vta: &str, token: &str, token_expires_at: &str) -> Value {
    reply(
        vta,
        &format!("{RENEW}#response"),
        json!({ "accessToken": token, "tokenExpiresAt": token_expires_at }),
    )
}

/// A grant the person asked to keep but did not elect, as the VTA answers it.
fn granted_not_elected(vta: &str, token_expires_at: &str) -> Value {
    reply(
        vta,
        &format!("{REQUEST}#response"),
        json!({
            "accessToken": TOKEN,
            "election": "temporary",
            "grant": {
                "grantId": GRANT_ID,
                "grantType": "temporary",
                "expiresAt": "2099-01-01T00:00:00Z",
            },
            "tokenExpiresAt": token_expires_at,
        }),
    )
}

/// Every byte under `dir`, to search for a token.
fn everything_under(dir: &std::path::Path) -> String {
    let mut all = String::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all.push_str(&everything_under(&path));
        } else {
            all.push_str(&String::from_utf8_lossy(&std::fs::read(&path).unwrap()));
        }
    }
    all
}

async fn persistent_handle(c: &Arc<HcpClient>) -> String {
    c.request_access_persistent(request())
        .await
        .unwrap()
        .handle()
        .to_string()
}

/// The library asks with `grantType: persistent`, whether the payload had it
/// or not, and never with another type.
#[tokio::test]
async fn the_library_asks_for_a_persistent_grant() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted_persistent(&v, FAR), granted_persistent(&v, FAR)]);
    let c = client(&vta);
    persistent_handle(&c).await;
    let mut named = request();
    named["grantType"] = json!("persistent");
    c.request_access_persistent_on(named, "urn:uuid:5b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d")
        .await
        .unwrap();
    for sent in vta.sent() {
        assert_eq!(sent["type"], REQUEST);
        assert_eq!(sent["payload"]["grantType"], "persistent", "{sent}");
    }

    // Another type is the host's mistake, caught before anything is sent.
    let mut temporary = request();
    temporary["grantType"] = json!("temporary");
    let err = c.request_access_persistent(temporary).await.unwrap_err();
    assert!(matches!(err, HcpError::InvalidArguments(_)), "{err}");
    assert!(crate::asking_persistence(json!("access")).is_err());
    assert_eq!(vta.sent().len(), 2, "nothing more went out");
}

/// A kept connection works after the token's 24 hours and after a restart,
/// and no token is stored: the client's key renews it each time.
#[tokio::test]
async fn a_kept_connection_works_after_24_hours_and_after_a_restart() {
    let dir = tmp("kept");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = did_key();

    // Granted with a 24-hour token that has since run out (a day on): the
    // key renews it before the query, and the store keeps the grant, not
    // either token.
    vta.script([
        granted_persistent(&v, "2000-01-01T00:00:00Z"),
        renewed(&v, RENEWED_AGAIN, FAR),
        query_answer_echoing(&v, RENEWED_AGAIN),
    ]);
    let (first, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let handle = persistent_handle(&first).await;
    first.query(&handle, query_args()).await.unwrap();
    let before = store(dir.path(), &vta).load_all();
    let record = before[0].1.as_ref().unwrap();
    assert!(record.persistent && record.token.is_none(), "{record:?}");
    let at_rest = everything_under(dir.path());
    assert!(!at_rest.contains(TOKEN) && !at_rest.contains(RENEWED_AGAIN));

    // The process stops; a new client over the same store takes it back. The
    // record has no token, so the key renews before anything is presented.
    drop(first);
    vta.script([renewed(&v, RENEWED, FAR), query_answer_echoing(&v, RENEWED)]);
    let (second, events) = client_over(&vta, &me, store(dir.path(), &vta));
    let restored = second.restore_grants().await.unwrap();
    assert!(
        matches!(&restored[0], GrantStatus::Granted(info) if info.persistent && !info.token_expired()),
        "{restored:?}"
    );
    let answer = second.query(&handle, query_args()).await.unwrap();
    assert_eq!(answer.payload["entries"][0]["content"], "aisle seat");

    let sent = vta.sent();
    let types: Vec<_> = sent.iter().map(|d| d["type"].clone()).collect();
    assert_eq!(
        types,
        [REQUEST, RENEW, QUERY, RENEW, QUERY].map(|t| json!(t))
    );
    for renew in sent.iter().filter(|d| d["type"] == RENEW) {
        assert_eq!(renew["payload"], json!({ "grantId": GRANT_ID }));
        assert!(renew.get("proof").is_some(), "signed by the client's key");
    }
    assert_eq!(sent[2]["payload"]["accessToken"], RENEWED_AGAIN);
    assert_eq!(sent[4]["payload"]["accessToken"], RENEWED);

    // No token reaches the store, an event or the caller's view of the grant.
    let at_rest = everything_under(dir.path());
    let shown = format!("{:?}{:?}", second.grants().await, events.events());
    for token in [TOKEN, RENEWED, RENEWED_AGAIN] {
        assert!(!at_rest.contains(token) && !shown.contains(token));
    }
    let after = store(dir.path(), &vta).load_all();
    assert!(after[0].1.as_ref().unwrap().token.is_none());
}

/// A request that asked for persistence and was not elected is a temporary
/// grant: its token is kept (and sealed), it is not renewed, and a restart
/// past the token's end finds it gone.
#[tokio::test]
async fn a_connection_not_elected_stays_temporary() {
    let dir = tmp("temporary");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = did_key();

    vta.script([granted_not_elected(&v, "2000-01-01T00:00:00Z")]);
    let (first, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let status = first.request_access_persistent(request()).await.unwrap();
    let GrantStatus::Granted(info) = &status else {
        panic!("granted: {status:?}")
    };
    assert!(!info.persistent, "not elected is temporary");
    assert!(info.token_expired(), "and it is not renewed");
    let handle = info.handle.clone();
    let err = first.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err}");
    assert!(
        vta.sent().iter().all(|d| d["type"] != RENEW),
        "a temporary grant is never renewed"
    );

    // Kept before its token ran out (a fresh one), it holds the token and a
    // restart past the end does not bring it back.
    let dir = tmp("temporary-kept");
    vta.script([granted_not_elected(&v, FAR)]);
    let (kept, _) = client_over(&vta, &me, store(dir.path(), &vta));
    persistent_handle(&kept).await;
    let record = store(dir.path(), &vta).load_all().remove(0).1.unwrap();
    assert!(!record.persistent && record.token.is_some(), "{record:?}");
    assert!(!everything_under(dir.path()).contains(TOKEN));
}

/// Revocation ends a kept connection: while the client was down (the key's
/// renewal is refused), and by a notice while it runs.
#[tokio::test]
async fn revocation_ends_a_kept_connection() {
    let dir = tmp("revoked");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = did_key();
    vta.script([granted_persistent(&v, FAR)]);
    let (first, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let handle = persistent_handle(&first).await;
    drop(first);

    vta.script([refused(&v, "hcp/grants/renew:grantRevoked", "revoked")]);
    let (second, events) = client_over(&vta, &me, store(dir.path(), &vta));
    let err = second.restore_grants().await;
    let restored = err.unwrap();
    assert!(
        matches!(
            &restored[0],
            GrantStatus::Ended { reason: EndReason::RenewalRefused { code }, .. } if code.contains("grantRevoked")
        ),
        "{restored:?}"
    );
    let err = second.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err}");
    assert!(vta.sent().iter().all(|d| d["type"] != QUERY));
    assert!(
        events
            .events()
            .iter()
            .any(|e| matches!(e, HcpEvent::Ended { .. }))
    );
    assert!(store(dir.path(), &vta).load_all().is_empty());

    // The same by a notice, while the client runs.
    let dir = tmp("revoked-notice");
    vta.script([granted_persistent(&v, FAR)]);
    let (live, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let handle = persistent_handle(&live).await;
    assert_eq!(store(dir.path(), &vta).load_all().len(), 1);
    let n = notice(
        &vta,
        &live,
        "urn:uuid:7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d",
        &vta.key,
    )
    .await;
    live.handle_inbound(n).await;
    assert!(matches!(
        live.status(&handle).await,
        Some(GrantStatus::Ended {
            reason: EndReason::Revoked,
            ..
        })
    ));
    assert!(store(dir.path(), &vta).load_all().is_empty());
}

/// A grant past the VTA's renewal horizon (`renewalLapsed`) reads as ended:
/// the status says so, nothing more is presented, and it is not kept.
#[tokio::test]
async fn a_grant_past_the_renewal_horizon_reads_as_ended() {
    let dir = tmp("lapsed");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = did_key();
    vta.script([granted_persistent(&v, FAR)]);
    let (first, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let handle = persistent_handle(&first).await;
    drop(first);

    // Down for longer than the horizon: the renewal is refused, once.
    vta.script([refused(&v, "hcp/grants/renew:renewalLapsed", "lapsed")]);
    let (second, events) = client_over(&vta, &me, store(dir.path(), &vta));
    let restored = second.restore_grants().await.unwrap();
    assert!(
        matches!(
            &restored[0],
            GrantStatus::Ended { reason: EndReason::RenewalRefused { code }, .. } if code.contains("renewalLapsed")
        ),
        "{restored:?}"
    );
    let status = second.status(&handle).await.unwrap();
    assert!(matches!(status, GrantStatus::Ended { .. }), "{status:?}");
    assert!(matches!(
        second.query(&handle, query_args()).await.unwrap_err(),
        HcpError::GrantEnded { .. }
    ));
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Ended {
            reason: EndReason::RenewalRefused { .. },
            ..
        }
    )));
    assert!(store(dir.path(), &vta).load_all().is_empty());
    let sent = vta.sent();
    assert_eq!(sent.len(), 2, "one renewal, then nothing: {sent:?}");

    // The same while running: a use past the horizon ends the handle.
    let live_dir = tmp("lapsed-live");
    vta.script([
        granted_persistent(&v, "2000-01-01T00:00:00Z"),
        refused(&v, "hcp/grants/renew:renewalLapsed", "lapsed"),
    ]);
    let (live, _) = client_over(&vta, &me, store(live_dir.path(), &vta));
    let handle = persistent_handle(&live).await;
    assert!(live.query(&handle, query_args()).await.is_err());
    assert!(matches!(
        live.access_status(&handle).await.unwrap(),
        GrantStatus::Ended {
            reason: EndReason::RenewalRefused { .. },
            ..
        }
    ));
}

/// The wait a `PutOff` names, rounded up to seconds; anything else fails.
fn wait_of(err: &HcpError) -> u64 {
    match err {
        HcpError::PutOff { retry_after, .. } => retry_after.as_secs_f64().ceil() as u64,
        other => panic!("put off: {other:?}"),
    }
}

fn renewals(vta: &FakeVta) -> usize {
    vta.sent().iter().filter(|d| d["type"] == RENEW).count()
}

/// A renewal refused only for now fails the call and nothing else: the handle
/// and its record stay, nothing is served, and the next call after the wait
/// renews and reads.
#[tokio::test]
async fn a_renewal_refused_for_now_keeps_the_connection() {
    let next_step = |v: &str| {
        reply(
            v,
            "https://trusttasks.org/spec/trust-task-next-step/0.1",
            json!({ "continuation": "resubmit", "expects": [{ "typeUri": format!("{RENEW}#request") }] }),
        )
    };
    let retryable = |v: &str, code: &str| {
        let mut doc = refused(v, code, "not now");
        doc["payload"]["retryable"] = json!(true);
        doc
    };
    let answers: [fn(&str) -> Value; 5] = [
        |v| refused(v, "unavailable", "busy"),
        |v| refused(v, "internalError", "oops"),
        |v| refused(v, "malformedRequest", "what?"),
        |v| {
            refused(
                v,
                "hcp/grants/renew:somethingNew",
                "a code of a later version",
            )
        },
        |v| refused(v, "unsupportedVersion", "not here"),
    ];
    let mut cases: Vec<Box<dyn Fn(&str) -> Value>> = Vec::new();
    for answer in answers {
        cases.push(Box::new(answer));
    }
    cases.push(Box::new(move |v| retryable(v, "permissionDenied")));
    cases.push(Box::new(next_step));

    for case in cases {
        let dir = tmp("put-off");
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let me = did_key();
        let answer = case(&v);
        let shown = answer.to_string();
        vta.script([granted_persistent(&v, "2000-01-01T00:00:00Z"), answer]);
        let (c, events) = client_over(&vta, &me, store(dir.path(), &vta));
        let handle = persistent_handle(&c).await;

        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert!(
            matches!(&err, HcpError::PutOff { handle: h, operation: Operation::Renew, .. } if *h == handle),
            "{shown}: {err:?}"
        );
        assert!(vta.sent().iter().all(|d| d["type"] != QUERY), "{shown}");
        assert!(
            matches!(c.status(&handle).await, Some(GrantStatus::Granted(_))),
            "{shown}"
        );
        assert_eq!(store(dir.path(), &vta).load_all().len(), 1, "{shown}");
        assert!(
            !events
                .events()
                .iter()
                .any(|e| matches!(e, HcpEvent::Ended { .. })),
            "{shown}"
        );

        c.ready_now(&handle).await;
        vta.script([renewed(&v, RENEWED, FAR), query_answer_echoing(&v, RENEWED)]);
        c.query(&handle, query_args()).await.unwrap();
        assert_eq!(renewals(&vta), 2, "{shown}");
    }
}

/// The refusals that say the grant is gone end it, whatever task or profile
/// declares the code.
#[tokio::test]
async fn a_final_renewal_refusal_ends_the_connection() {
    for code in [
        "hcp/grants/renew:grantRevoked",
        "hcp/grants/renew:grantExpired",
        "hcp/grants/renew:renewalLapsed",
        "hcp:invalidToken",
        "permissionDenied",
    ] {
        let dir = tmp("final");
        let vta = FakeVta::new();
        let v = vta.did.clone();
        vta.script([
            granted_persistent(&v, "2000-01-01T00:00:00Z"),
            refused(&v, code, "no"),
        ]);
        let (c, _) = client_over(&vta, &did_key(), store(dir.path(), &vta));
        let handle = persistent_handle(&c).await;
        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert!(
            matches!(&err, HcpError::Refused { operation: Operation::Renew, code: c, .. } if c == code),
            "{err:?}"
        );
        assert!(
            matches!(
                c.status(&handle).await,
                Some(GrantStatus::Ended { reason: EndReason::RenewalRefused { code: c }, .. }) if c == code
            ),
            "{code}"
        );
        assert!(store(dir.path(), &vta).load_all().is_empty(), "{code}");
    }
}

/// The VTA is not asked again before the wait is over. The wait doubles with
/// each refusal in a row, to five minutes, and a renewal starts it over.
#[tokio::test]
async fn a_put_off_renewal_waits_before_the_vta_is_asked_again() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted_persistent(&v, "2000-01-01T00:00:00Z")]);
    let c = client(&vta);
    let handle = persistent_handle(&c).await;

    let mut waits = Vec::new();
    for asked in 1..=11 {
        vta.script([refused(&v, "unavailable", "busy")]);
        let err = c.query(&handle, query_args()).await.unwrap_err();
        waits.push(wait_of(&err));
        // Asked within the wait: the same failure, and nothing is sent.
        let again = c.query(&handle, query_args()).await.unwrap_err();
        assert!(
            matches!(&again, HcpError::PutOff { code, .. } if code == "unavailable"),
            "{again:?}"
        );
        assert_eq!(renewals(&vta), asked);
        c.ready_now(&handle).await;
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);

    // Renewed, with a token that has run out again by the next use.
    vta.script([
        renewed(&v, RENEWED, "2000-01-01T00:00:00Z"),
        query_answer_echoing(&v, RENEWED),
        refused(&v, "unavailable", "busy"),
    ]);
    c.query(&handle, query_args()).await.unwrap();
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert_eq!(wait_of(&err), 1, "a success starts the count over");
}

/// `retryAfter` is honoured, an hour at most; one that is past or does not
/// read, or that comes with another code, leaves the client's own wait.
#[tokio::test]
async fn a_put_off_renewal_waits_for_the_vtas_retry_after() {
    let within = |secs: u64| {
        affinidi_time::format_rfc3339(affinidi_time::now() + Duration::from_secs(secs)).unwrap()
    };
    for (code, retry_after, waits) in [
        ("unavailable", within(30), 29..=30),
        ("unavailable", within(7 * 24 * 3600), 3600..=3600),
        ("unavailable", "2000-01-01T00:00:00Z".to_string(), 1..=1),
        ("unavailable", "soon".to_string(), 1..=1),
        ("internalError", within(30), 1..=1),
    ] {
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let mut busy = refused(&v, code, "busy");
        busy["payload"]["retryAfter"] = json!(retry_after);
        vta.script([granted_persistent(&v, "2000-01-01T00:00:00Z"), busy]);
        let c = client(&vta);
        let handle = persistent_handle(&c).await;
        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert!(
            waits.contains(&wait_of(&err)),
            "{code} {retry_after}: {err}"
        );
        assert_eq!(renewals(&vta), 1);
    }
}

/// A restart while the VTA is busy: the kept connection is reported as not
/// checked, stays in the store, and is renewed by a later call.
#[tokio::test]
async fn a_restart_while_the_vta_is_busy_keeps_the_connection() {
    let dir = tmp("busy-restart");
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let me = did_key();
    vta.script([granted_persistent(&v, FAR)]);
    let (first, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let handle = persistent_handle(&first).await;
    drop(first);

    vta.script([refused(&v, "unavailable", "busy")]);
    let (second, _) = client_over(&vta, &me, store(dir.path(), &vta));
    let err = second.restore_grants().await.unwrap_err();
    assert!(matches!(err, HcpError::PutOff { .. }), "{err:?}");
    assert_eq!(store(dir.path(), &vta).load_all().len(), 1);

    second.ready_now(&handle).await;
    vta.script([renewed(&v, RENEWED, FAR), query_answer_echoing(&v, RENEWED)]);
    second.restore_grants().await.unwrap();
    second.query(&handle, query_args()).await.unwrap();
}

/// A revocation that arrives while a renewal is out wins over a refusal that
/// is only for now.
#[tokio::test]
async fn a_handle_that_ended_meanwhile_is_not_put_off() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted_persistent(&v, FAR)]);
    let c = client(&vta);
    let handle = persistent_handle(&c).await;
    c.forget(&handle, EndReason::Revoked).await;
    vta.script([refused(&v, "unavailable", "busy")]);
    let err = c.renew(&handle, GRANT_ID).await.err().unwrap();
    assert!(
        matches!(
            &err,
            HcpError::GrantEnded {
                reason: EndReason::Revoked,
                ..
            }
        ),
        "{err:?}"
    );
}
