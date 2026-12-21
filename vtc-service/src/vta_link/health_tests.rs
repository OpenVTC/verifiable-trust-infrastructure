use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const ERROR: &str = "https://trusttasks.org/spec/trust-task-error/0.6";
const SIGN_JWS: &str = "https://trusttasks.org/spec/keys/sign-jws/0.1";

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

fn denied() -> Result<TrustTask<Value>, PeerError> {
    Ok(reply(
        ERROR,
        json!({ "code": "permissionDenied", "message": "no grant" }),
    ))
}

fn answered(type_uri: &str) -> Result<TrustTask<Value>, PeerError> {
    Ok(reply(&format!("{type_uri}#response"), json!({})))
}

fn discovery(serves: bool) -> Result<TrustTask<Value>, PeerError> {
    let types = if serves { vec![ATTEST] } else { vec![] };
    Ok(reply(
        &format!("{DISCOVERY}#response"),
        json!({ "supportedTypes": types }),
    ))
}

fn health() -> VtaLinkHealth {
    VtaLinkHealth::new(Some("did:example:vta".into()))
}

fn at(h: &VtaLinkHealth, type_uri: &str, outcome: Result<TrustTask<Value>, PeerError>, t: Instant) {
    h.record(Reading::of(type_uri, &outcome), t, SystemTime::now());
}

fn down(h: &VtaLinkHealth, t: Instant) {
    at(
        h,
        SIGN_JWS,
        Err(PeerError::Transient("no answer".into())),
        t,
    );
}

fn up(h: &VtaLinkHealth, t: Instant) {
    at(h, SIGN_JWS, answered(SIGN_JWS), t);
}

fn counter(h: &VtaLinkHealth) -> Arc<AtomicUsize> {
    let woken = Arc::new(AtomicUsize::new(0));
    let w = woken.clone();
    h.on_recovery(move || {
        w.fetch_add(1, Ordering::SeqCst);
    });
    woken
}

/// What one exchange reads as: any answer is reachable, no answer is
/// unreachable, and a refusal of authority is refusing only for
/// `vta/dids/attest` or the probe — another task's refusal is that task's
/// trouble (an OpenID4VP identity missing `sign-jws`), not the link's.
#[test]
fn an_exchange_reads_as_its_outcome() {
    assert_eq!(
        Reading::of(DISCOVERY, &discovery(true)).kind,
        ReadingKind::Reachable
    );
    let other = Ok(reply(
        ERROR,
        json!({ "code": "keys:notFound", "message": "no such key" }),
    ));
    assert_eq!(
        Reading::of(SIGN_JWS, &other).kind,
        ReadingKind::Reachable,
        "a refusal about the request is still an answer"
    );
    assert_eq!(
        Reading::of(SIGN_JWS, &denied()).kind,
        ReadingKind::Reachable,
        "another task's missing grant is not the link refusing"
    );
    assert_eq!(
        Reading::of(ATTEST, &denied()).kind,
        ReadingKind::Refusing {
            code: "permissionDenied".into(),
            of_attest: true
        }
    );
    assert_eq!(
        Reading::of(DISCOVERY, &denied()).kind,
        ReadingKind::Refusing {
            code: "permissionDenied".into(),
            of_attest: false
        }
    );
    assert!(matches!(
        Reading::of(SIGN_JWS, &Err(PeerError::Transient("timed out".into()))).kind,
        ReadingKind::Unreachable(_)
    ));
    assert!(Reading::of(ATTEST, &answered(ATTEST)).attested);
    assert!(!Reading::of(SIGN_JWS, &answered(SIGN_JWS)).attested);
}

/// R6.2, VTI-TRN-052: a reading is reported only while it is fresh; once it
/// is older than the decay it is `unknown`, whether it said up or down.
#[test]
fn a_reading_decays_to_unknown() {
    let h = health();
    let t0 = Instant::now();
    assert_eq!(h.report_at(t0).state, LinkState::Unknown, "no reading yet");

    up(&h, t0);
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
/// decayed before the link came back — and never on first contact.
#[test]
fn the_link_recovers_and_fails_again_without_latching() {
    let h = health();
    let woken = counter(&h);
    let t0 = Instant::now();

    up(&h, t0);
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

    up(&h, t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Reachable);
    assert_eq!(r.consecutive_failures, 0);
    assert_eq!(r.last_error, None);
    assert_eq!(woken.load(Ordering::SeqCst), 1, "the work owners are woken");
    up(&h, t0);
    assert_eq!(woken.load(Ordering::SeqCst), 1, "once per recovery");

    down(&h, t0);
    assert_eq!(
        h.report_at(t0).state,
        LinkState::Unreachable,
        "and down again"
    );
    let after_decay = t0 + DECAY * 2;
    assert_eq!(h.report_at(after_decay).state, LinkState::Unknown);
    up(&h, after_decay);
    assert_eq!(
        woken.load(Ordering::SeqCst),
        2,
        "a recovery after the down reading decayed still wakes them"
    );
}

/// A refusal of `vta/dids/attest` names the attestation grant, and ends only
/// on an attestation the VTA accepts: not on a probe's answer (discovery
/// lists the task to any entry holder), not on another task's answer, and
/// not by ageing. It is reported only on fresh evidence (R6.2, #3450
/// re-review SHOULD 2): with no new refusal for `DECAY` it reads `unknown`,
/// and that decay raises no recovery.
#[test]
fn an_attest_refusal_ends_only_on_an_accepted_attestation() {
    let h = health();
    let woken = counter(&h);
    let t0 = Instant::now();
    up(&h, t0);
    at(&h, ATTEST, denied(), t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Refusing);
    assert_eq!(r.refusal_code.as_deref(), Some("permissionDenied"));
    assert!(r.fix.unwrap().contains("attestation grant"));

    let t1 = t0 + Duration::from_secs(60);
    at(&h, DISCOVERY, discovery(true), t1);
    assert_eq!(
        h.report_at(t1).state,
        LinkState::Refusing,
        "a probe does not end it"
    );
    up(&h, t1);
    assert_eq!(h.report_at(t1).state, LinkState::Refusing, "nor other work");

    let aged = t0 + DECAY + Duration::from_secs(1);
    up(&h, aged);
    at(&h, DISCOVERY, discovery(true), aged);
    let r = h.report_at(aged);
    assert_eq!(
        r.state,
        LinkState::Unknown,
        "answers are no evidence of the refusal: unconfirmed, never a stale refusing"
    );
    assert_eq!((r.refusal_code, r.observed_at), (None, None));
    assert_eq!(
        woken.load(Ordering::SeqCst),
        0,
        "and no recovery: no evidence of the grant"
    );

    at(&h, ATTEST, denied(), aged);
    assert_eq!(
        h.report_at(aged).state,
        LinkState::Refusing,
        "a fresh refusal is evidence again"
    );

    at(&h, ATTEST, answered(ATTEST), aged);
    assert_eq!(h.report_at(aged).state, LinkState::Reachable);
    assert_eq!(
        woken.load(Ordering::SeqCst),
        1,
        "an accepted attestation does"
    );
}

/// Alerts follow the reported state, freshness included (#3450 third
/// review). Case A: once a refusal has decayed to `unknown`, a timeout and
/// then an answer raise `unreachable` and nothing else — never a `refusing`
/// alert for a refusal over `DECAY` old, with no code and no fix.
#[test]
fn a_decayed_refusal_raises_no_refusing_alert_on_an_answer() {
    let h = health();
    let t0 = Instant::now();
    up(&h, t0);
    at(&h, ATTEST, denied(), t0);
    assert_eq!(
        h.alerts().iter().map(|a| a.0).collect::<Vec<_>>(),
        ["vta_link_refusing"]
    );

    let aged = t0 + DECAY + Duration::from_secs(1);
    down(&h, aged);
    at(
        &h,
        DISCOVERY,
        discovery(true),
        aged + Duration::from_secs(5),
    );
    assert_eq!(
        h.report_at(aged + Duration::from_secs(5)).state,
        LinkState::Unknown
    );
    let alerts = h.alerts();
    assert_eq!(
        alerts.iter().map(|a| a.0).collect::<Vec<_>>(),
        ["vta_link_refusing", "vta_link_unreachable"],
        "no stale refusing alert: {alerts:?}"
    );
}

/// Case B: after the decay, a fresh refusal is reported `refusing` again,
/// and raises exactly one `refusing` alert, with its code and fix.
#[test]
fn a_fresh_refusal_after_the_decay_alerts_once() {
    let h = health();
    let t0 = Instant::now();
    up(&h, t0);
    at(&h, ATTEST, denied(), t0);
    let aged = t0 + DECAY + Duration::from_secs(1);
    up(&h, aged);
    assert_eq!(h.report_at(aged).state, LinkState::Unknown);
    assert_eq!(h.alerts().len(), 1);

    at(&h, ATTEST, denied(), aged);
    at(&h, ATTEST, denied(), aged + Duration::from_secs(1));
    let alerts = h.alerts();
    assert_eq!(alerts.len(), 2, "exactly one more: {alerts:?}");
    let (event, code, fix) = &alerts[1];
    assert_eq!(*event, "vta_link_refusing");
    assert_eq!(code, "permissionDenied");
    assert!(fix.contains("attestation grant"), "{fix}");

    at(&h, ATTEST, answered(ATTEST), aged + Duration::from_secs(2));
    assert_eq!(h.alerts()[2].0, "vta_link_recovered");
}

/// A refusal of the probe itself (no entry at the VTA) also ends when
/// discovery lists `vta/dids/attest/0.1`, which a VTA lists only to a caller
/// it holds an entry for; one that does not list it leaves the refusal.
#[test]
fn a_probe_refusal_ends_when_discovery_lists_attest() {
    let h = health();
    let woken = counter(&h);
    let t0 = Instant::now();
    at(&h, DISCOVERY, denied(), t0);
    let r = h.report_at(t0);
    assert_eq!(r.state, LinkState::Refusing);
    assert!(r.fix.unwrap().contains("no entry"));
    at(&h, DISCOVERY, discovery(false), t0);
    assert_eq!(h.report_at(t0).state, LinkState::Refusing);
    at(&h, DISCOVERY, discovery(true), t0);
    assert_eq!(h.report_at(t0).state, LinkState::Reachable);
    assert_eq!(woken.load(Ordering::SeqCst), 1);
}

/// The prober's cadence: at once with no reading, every five minutes from the
/// last reading while the link works, 5 s doubling to 60 s while it is down
/// or refusing.
#[test]
fn the_prober_backs_off_while_down_or_refusing_and_idles_while_up() {
    let h = health();
    let t0 = Instant::now();
    assert_eq!(h.next_probe_in(t0, 0), Duration::ZERO);
    up(&h, t0);
    assert_eq!(h.next_probe_in(t0, 0), HEALTHY_INTERVAL);
    assert_eq!(
        h.next_probe_in(t0 + Duration::from_secs(60), 0),
        HEALTHY_INTERVAL - Duration::from_secs(60),
        "work keeps the reading fresh, so the probe waits from it"
    );
    down(&h, t0);
    let waits: Vec<_> = (1..=6).map(|n| h.next_probe_in(t0, n).as_secs()).collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 60, 60]);
    at(&h, ATTEST, denied(), t0);
    let waits: Vec<_> = (1..=6).map(|n| h.next_probe_in(t0, n).as_secs()).collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 60, 60], "refusing backs off too");
}

/// A discovery answer says whether the VTA lists `vta/dids/attest/0.1`; one
/// that does not names both causes: a VTA that predates it, or no entry.
#[test]
fn discovery_says_whether_attest_is_served() {
    let h = health();
    h.observe(DISCOVERY, &discovery(false));
    let r = h.report();
    assert_eq!(r.attest_served, Some(false));
    let fix = r.fix.unwrap();
    assert!(fix.contains("upgrade the VTA"), "{fix}");
    assert!(fix.contains("no entry"), "{fix}");

    h.observe(DISCOVERY, &discovery(true));
    let r = h.report();
    assert_eq!(r.attest_served, Some(true));
    assert_eq!(r.fix, None);
}

/// A recovery hook that panics does not take the caller's exchange down, and
/// the other hooks still run.
#[test]
fn a_panicking_recovery_hook_is_contained() {
    let h = health();
    h.on_recovery(|| panic!("hook fault"));
    let woken = counter(&h);
    let t0 = Instant::now();
    down(&h, t0);
    up(&h, t0);
    assert_eq!(woken.load(Ordering::SeqCst), 1);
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

/// The prober over a stand-in VTA taken away and brought back: it finds the
/// link down, keeps probing on its backoff, and finds it up again, waking the
/// work owners once.
#[tokio::test(start_paused = true)]
async fn the_prober_follows_the_vta_down_and_back() {
    let health = Arc::new(health());
    let woken = counter(&health);
    let stand = Arc::new(Stand {
        up: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let link = Arc::new(Monitored {
        inner: Shared(stand.clone()),
        health: health.clone(),
    });
    let (tx, rx) = tokio::sync::watch::channel(false);
    spawn_prober(link, health.clone(), rx);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(health.report().state, LinkState::Reachable);
    assert_eq!(health.report().attest_served, Some(true));
    assert_eq!(health.report().prober, ProberState::Running);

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
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(health.report().prober, ProberState::Stopped);
}

/// SHOULD 4 of the #3450 review: while a refusal stands the probe's own
/// answer is good, yet the prober backs off as while down — about one probe a
/// minute, never one every five seconds.
#[tokio::test(start_paused = true)]
async fn the_prober_backs_off_while_a_refusal_stands() {
    let health = Arc::new(health());
    let stand = Arc::new(Stand {
        up: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    health.observe(ATTEST, &denied());
    let link = Arc::new(Monitored {
        inner: Shared(stand.clone()),
        health: health.clone(),
    });
    let (_tx, rx) = tokio::sync::watch::channel(false);
    spawn_prober(link, health.clone(), rx);
    tokio::time::sleep(Duration::from_secs(10 * 60)).await;
    let calls = stand.calls.load(Ordering::SeqCst);
    assert!(calls <= 15, "{calls} probes in ten minutes");
    assert_ne!(
        health.report().state,
        LinkState::Reachable,
        "the probe's answers end nothing"
    );
}

/// A shutdown sender dropped without saying "stop" ends the prober rather
/// than waking it in a loop, and the report says it stopped.
#[tokio::test(start_paused = true)]
async fn a_dropped_shutdown_sender_stops_the_prober() {
    let health = Arc::new(health());
    let stand = Arc::new(Stand {
        up: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let link = Arc::new(Monitored {
        inner: Shared(stand.clone()),
        health: health.clone(),
    });
    let (tx, rx) = tokio::sync::watch::channel(false);
    spawn_prober(link, health.clone(), rx);
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(tx);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(health.report().prober, ProberState::Stopped);
    let calls = stand.calls.load(Ordering::SeqCst);
    tokio::time::sleep(HEALTHY_INTERVAL * 2).await;
    assert_eq!(
        stand.calls.load(Ordering::SeqCst),
        calls,
        "no probe after it"
    );
    let r = health.report_at(Instant::now() + DECAY * 2);
    assert!(r.fix.unwrap().contains("prober has stopped"));
}
