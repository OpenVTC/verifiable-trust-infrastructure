use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn reply(type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": "urn:uuid:7f0e1a52-3c4b-4d5e-8f60-718293a4b5c6",
        "type": type_uri,
        "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": "did:example:vta",
        "recipient": "did:example:vtc",
        "issuedAt": "2026-12-21T09:00:00Z",
        "payload": payload,
    }))
    .unwrap()
}

fn health() -> VtaLinkHealth {
    VtaLinkHealth::new(Some("did:example:vta".into()))
}

fn down(h: &VtaLinkHealth, at: Instant) {
    h.record(
        Reading::Unreachable("no answer".into()),
        false,
        None,
        at,
        SystemTime::now(),
    );
}

fn up(h: &VtaLinkHealth, probe: bool, at: Instant) {
    h.record(Reading::Reachable, probe, None, at, SystemTime::now());
}

/// What one exchange reads as: any answer is reachable, a grant refusal is
/// refusing, no answer is unreachable.
#[test]
fn an_exchange_reads_as_its_outcome() {
    let ok = reply(
        "https://trusttasks.org/spec/trust-task-discovery/0.3#response",
        json!({ "supportedTypes": [] }),
    );
    assert_eq!(Reading::of(&Ok(ok)), Reading::Reachable);
    let other = reply(
        "https://trusttasks.org/spec/trust-task-error/0.6",
        json!({ "code": "keys:notFound", "message": "no such key" }),
    );
    assert_eq!(
        Reading::of(&Ok(other)),
        Reading::Reachable,
        "a refusal about the request is still an answer"
    );
    let denied = reply(
        "https://trusttasks.org/spec/trust-task-error/0.6",
        json!({ "code": "permissionDenied", "message": "no entry" }),
    );
    assert!(matches!(
        Reading::of(&Ok(denied)),
        Reading::Refusing { code, .. } if code == "permissionDenied"
    ));
    assert!(matches!(
        Reading::of(&Err(PeerError::Transient("timed out".into()))),
        Reading::Unreachable(_)
    ));
}

/// R6.2, VTI-TRN-052: a reading is reported only while it is fresh; once it
/// is older than the decay it is `unknown`, whether it said up or down.
#[test]
fn a_reading_decays_to_unknown() {
    let h = health();
    let t0 = Instant::now();
    assert_eq!(h.report_at(t0).state, LinkState::Unknown, "no reading yet");

    up(&h, false, t0);
    assert_eq!(h.report_at(t0).state, LinkState::Reachable);
    let later = t0 + DECAY + Duration::from_secs(1);
    let r = h.report_at(later);
    assert_eq!(
        r.state,
        LinkState::Unknown,
        "never shown up on old evidence"
    );
    assert_eq!((r.since, r.observed_at), (None, None));

    down(&h, later);
    assert_eq!(h.report_at(later).state, LinkState::Unreachable);
    assert_eq!(
        h.report_at(later + DECAY + Duration::from_secs(1)).state,
        LinkState::Unknown,
        "never shown down on old evidence either"
    );
}

/// R6.2, VTI-TRN-053: nothing latches. Down, then up, then down again, each
/// reported as it is; failures count while down and reset on an answer; and
/// the recovery hooks run once per recovery — even when the down reading had
/// decayed before the link came back.
#[test]
fn the_link_recovers_and_fails_again_without_latching() {
    let h = health();
    let woken = Arc::new(AtomicUsize::new(0));
    let w = woken.clone();
    h.on_recovery(move || {
        w.fetch_add(1, Ordering::SeqCst);
    });
    let t0 = Instant::now();

    up(&h, false, t0);
    assert_eq!(
        woken.load(Ordering::SeqCst),
        0,
        "first contact is no recovery"
    );
    down(&h, t0);
    down(&h, t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Unreachable);
    assert_eq!(r.consecutive_failures, 2);
    assert_eq!(r.last_error.as_deref(), Some("no answer"));

    up(&h, true, t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Reachable);
    assert_eq!(r.consecutive_failures, 0);
    assert_eq!(r.last_error, None);
    assert_eq!(woken.load(Ordering::SeqCst), 1, "the work owners are woken");
    up(&h, false, t0);
    assert_eq!(woken.load(Ordering::SeqCst), 1, "once per recovery");

    down(&h, t0);
    assert_eq!(
        h.report_at(t0).state,
        LinkState::Unreachable,
        "and down again"
    );
    let after_decay = t0 + DECAY * 2;
    assert_eq!(h.report_at(after_decay).state, LinkState::Unknown);
    up(&h, true, after_decay);
    assert_eq!(
        woken.load(Ordering::SeqCst),
        2,
        "a recovery after the down reading decayed still wakes them"
    );
}

/// A refusal names the grant that fixes it; a probe (discovery needs no
/// grant) does not clear a fresh refusal, but work the VTA accepts does, and
/// so does a probe once the refusal has aged past the decay.
#[test]
fn a_refusal_stands_until_work_is_accepted_or_it_ages() {
    let h = health();
    let t0 = Instant::now();
    let refuse = |at| {
        h.record(
            Reading::Refusing {
                code: "permissionDenied".into(),
                message: "no attestation grant".into(),
            },
            false,
            None,
            at,
            SystemTime::now(),
        )
    };
    refuse(t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Refusing);
    assert_eq!(r.refusal_code.as_deref(), Some("permissionDenied"));
    assert!(r.fix.unwrap().contains("--attestation-grant"));

    up(&h, true, t0 + Duration::from_secs(60));
    assert_eq!(
        h.report_at(t0 + Duration::from_secs(60)).state,
        LinkState::Refusing,
        "a probe's answer does not clear a fresh refusal"
    );
    up(&h, false, t0 + Duration::from_secs(61));
    assert_eq!(
        h.report_at(t0 + Duration::from_secs(61)).state,
        LinkState::Reachable,
        "accepted work does"
    );

    refuse(t0);
    let aged = t0 + DECAY + Duration::from_secs(1);
    up(&h, true, aged);
    assert_eq!(h.report_at(aged).state, LinkState::Reachable);
}

/// The prober's cadence: at once with no reading, every five minutes from the
/// last reading while the link works, 5 s doubling to 60 s while it does not.
#[test]
fn the_prober_backs_off_while_down_and_idles_while_up() {
    let h = health();
    let t0 = Instant::now();
    assert_eq!(h.next_probe_in(t0, 0), Duration::ZERO);
    up(&h, false, t0);
    assert_eq!(h.next_probe_in(t0, 0), HEALTHY_INTERVAL);
    assert_eq!(
        h.next_probe_in(t0 + Duration::from_secs(60), 0),
        HEALTHY_INTERVAL - Duration::from_secs(60),
        "work keeps the reading fresh, so the probe waits from it"
    );
    down(&h, t0);
    let waits: Vec<_> = (1..=6).map(|n| h.next_probe_in(t0, n).as_secs()).collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 60, 60]);
}

/// A discovery answer says whether the VTA serves `vta/dids/attest/0.1`; one
/// that does not gives the upgrade as the fix.
#[test]
fn discovery_says_whether_attest_is_served() {
    let h = health();
    let without = reply(
        "https://trusttasks.org/spec/trust-task-discovery/0.3#response",
        json!({ "supportedTypes": ["https://trusttasks.org/spec/keys/sign-document/0.1"] }),
    );
    h.observe(DISCOVERY, &Ok(without));
    let r = h.report();
    assert_eq!(r.attest_served, Some(false));
    assert!(r.fix.unwrap().contains("upgrade the VTA"));

    let with = reply(
        "https://trusttasks.org/spec/trust-task-discovery/0.3#response",
        json!({ "supportedTypes": [ATTEST] }),
    );
    h.observe(DISCOVERY, &Ok(with));
    let r = h.report();
    assert_eq!(r.attest_served, Some(true));
    assert_eq!(r.fix, None);
}

/// A stand-in VTA that answers discovery, or not.
struct Stand {
    up: AtomicBool,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl crate::rooms::vta_storage::VtaChannel for Stand {
    async fn exchange(
        &self,
        type_uri: &str,
        _payload: &Value,
        _timeout: Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.up.load(Ordering::SeqCst) {
            return Err(PeerError::Transient("no answer within the timeout".into()));
        }
        Ok(reply(
            &format!("{type_uri}#response"),
            json!({ "supportedTypes": [ATTEST] }),
        ))
    }
}

/// VTI-TRN-050: a channel that never answers is cut off at the deadline and
/// reads as unreachable.
#[tokio::test(start_paused = true)]
async fn an_exchange_is_cut_off_at_its_deadline() {
    struct Hang;
    #[async_trait::async_trait]
    impl crate::rooms::vta_storage::VtaChannel for Hang {
        async fn exchange(
            &self,
            _: &str,
            _: &Value,
            _: Duration,
        ) -> Result<TrustTask<Value>, PeerError> {
            std::future::pending().await
        }
    }
    let health = Arc::new(health());
    let link = Monitored {
        inner: Hang,
        health: health.clone(),
    };
    let outcome = crate::rooms::vta_storage::VtaChannel::exchange(
        &link,
        DISCOVERY,
        &json!({}),
        Duration::from_secs(3),
    )
    .await;
    assert!(matches!(outcome, Err(PeerError::Transient(_))));
    assert_eq!(health.report().state, LinkState::Unreachable);
}

/// The prober over a stand-in VTA taken away and brought back: it finds the
/// link down, keeps probing on its backoff, and finds it up again, waking the
/// work owners once.
#[tokio::test(start_paused = true)]
async fn the_prober_follows_the_vta_down_and_back() {
    let health = Arc::new(health());
    let woken = Arc::new(AtomicUsize::new(0));
    let w = woken.clone();
    health.on_recovery(move || {
        w.fetch_add(1, Ordering::SeqCst);
    });
    let stand = Arc::new(Stand {
        up: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    struct Shared(Arc<Stand>);
    #[async_trait::async_trait]
    impl crate::rooms::vta_storage::VtaChannel for Shared {
        async fn exchange(
            &self,
            t: &str,
            p: &Value,
            d: Duration,
        ) -> Result<TrustTask<Value>, PeerError> {
            self.0.exchange(t, p, d).await
        }
    }
    let link = Arc::new(Monitored {
        inner: Shared(stand.clone()),
        health: health.clone(),
    });
    let (tx, rx) = tokio::sync::watch::channel(false);
    spawn_prober(link, health.clone(), rx);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(health.report().state, LinkState::Reachable);
    assert_eq!(health.report().attest_served, Some(true));

    stand.up.store(false, Ordering::SeqCst);
    // The next probe is due five minutes after the last reading.
    tokio::time::sleep(HEALTHY_INTERVAL + Duration::from_secs(1)).await;
    assert_eq!(health.report().state, LinkState::Unreachable);
    let before = stand.calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(5 + 10 + 20 + 1)).await;
    assert!(
        stand.calls.load(Ordering::SeqCst) >= before + 3,
        "it keeps probing while down"
    );
    assert_eq!(woken.load(Ordering::SeqCst), 0);

    stand.up.store(true, Ordering::SeqCst);
    tokio::time::sleep(DOWN_CAP + Duration::from_secs(1)).await;
    assert_eq!(health.report().state, LinkState::Reachable);
    assert_eq!(
        woken.load(Ordering::SeqCst),
        1,
        "recovery wakes the work owners"
    );
    tx.send(true).unwrap();
}
