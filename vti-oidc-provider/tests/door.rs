//! Task 1b: the `auth/oob` host and the `/v1/trust-tasks` door, in-process,
//! with a fake wallet that signs real documents (plan §4, task 1b).

mod support;

use std::net::IpAddr;
use std::sync::Arc;

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::http::StatusCode;
use serde_json::json;
use support::*;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::cookie::{AUTHZ_COOKIE, SESSION_COOKIE};
use vti_oidc_provider::http::Door;
use vti_oidc_provider::oob_host::NOT_ADMITTED;
use vti_oidc_provider::store::{AuthzApproval, SessionRecord};
use vti_oob_server::{Eligibility, Gate, OobHost};
use vti_oob_server::{HttpContext, record_key};

const BROWSER_IP: &str = "192.0.2.10";

/// A started sign-in: the authorization id, the browser's key and the request.
struct Started {
    authz: String,
    k_b: Party,
    id: String,
}

async fn started(h: &Harness, seed: u8, ip: &str) -> Started {
    let authz = h.new_authz().await;
    let k_b = party(seed);
    let (reply, id) = request(h, &k_b, &Conn::browser(ip, Some(&authz))).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Started {
        authz,
        k_b,
        id: id.expect("a request id"),
    }
}

async fn request_rows(h: &Harness) -> usize {
    h.host
        .records()
        .prefix_iter_raw(record_key(""))
        .await
        .unwrap()
        .len()
}

async fn oob_binding_rows(h: &Harness) -> usize {
    h.store
        .oob_bindings()
        .prefix_iter_raw(Vec::<u8>::new())
        .await
        .unwrap()
        .len()
}

// ── the door: origin, cookie, limits, signing ───────────────────────────────

#[tokio::test]
async fn a_request_from_another_origin_is_refused() {
    let h = harness();
    let authz = h.new_authz().await;
    let mut conn = Conn::browser(BROWSER_IP, Some(&authz));
    conn.origin = Some("https://evil.example.org");
    let (reply, id) = request(&h, &party(1), &conn).await;
    assert!(id.is_none(), "{}", reply.body);
    assert_ne!(reply.status, StatusCode::OK);
    assert!(reply.body["payload"]["code"].is_string(), "{}", reply.body);
    assert_eq!(request_rows(&h).await, 0, "no request was created");
    assert!(h.store.authz_binding(&authz).await.unwrap().is_none());
}

#[tokio::test]
async fn a_request_without_a_live_authorization_cookie_is_refused() {
    let h = harness();
    let k_b = party(1);
    let expired = h.new_authz_ending(now_epoch() - 1).await;
    let unknown = vti_oidc_provider::cookie::new_authz_id();
    let cases = [
        Conn::browser(BROWSER_IP, None),
        Conn::browser(BROWSER_IP, Some(&expired)),
        Conn::browser(BROWSER_IP, Some(&unknown)),
        Conn::browser(BROWSER_IP, Some("not-an-authorization-id")),
    ];
    for conn in &cases {
        let (reply, id) = request(&h, &k_b, conn).await;
        assert!(id.is_none(), "{}", reply.body);
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
        assert!(reply.body["proof"].is_object(), "refusals are signed too");
    }
    assert_eq!(request_rows(&h).await, 0, "no request reached the library");
}

#[tokio::test]
async fn every_response_is_signed_and_uncached() {
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let (ok, _) = request(&h, &party(2), &Conn::browser(BROWSER_IP, Some(&s.authz))).await;
    // The second request is a refusal; the first reply was a success.
    assert_eq!(ok.status, StatusCode::FORBIDDEN);
    assert!(ok.body["proof"].is_object() && ok.no_store);
    let fresh = h.new_authz().await;
    let (first, _) = request(&h, &party(3), &Conn::browser("192.0.2.11", Some(&fresh))).await;
    assert_eq!(first.status, StatusCode::OK);
    assert!(first.body["proof"].is_object(), "{}", first.body);
    assert_eq!(first.body["issuer"], SERVICE_DID);
    assert!(first.no_store);
}

#[tokio::test]
async fn two_cookies_of_one_name_are_refused() {
    let h = harness();
    let authz = h.new_authz().await;
    let conn = Conn::browser(BROWSER_IP, Some(&authz)).with_cookie(AUTHZ_COOKIE, &authz);
    let (reply, id) = request(&h, &party(1), &conn).await;
    assert!(id.is_none());
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
}

#[tokio::test]
async fn a_body_over_one_megabyte_is_refused() {
    let h = harness();
    let conn = Conn::browser(BROWSER_IP, None);
    let reply = post(&h.app, &conn, vec![b' '; 1024 * 1024 + 1]).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn rate_limit_applies_per_ip() {
    fn limited(host: vti_oidc_provider::oob_host::ProviderOobHost) -> Door {
        Door::with_limits(
            host,
            Vec::new(),
            KeyedRateLimiterState::<IpAddr>::per_period(std::time::Duration::from_secs(3600), 2),
            KeyedRateLimiterState::<IpAddr>::per_period(std::time::Duration::from_secs(3600), 2),
            1_000,
        )
        .unwrap()
    }
    let h = harness_with(3600, Some(limited));
    let conn = Conn::browser(BROWSER_IP, None);
    for _ in 0..2 {
        let reply = post(&h.app, &conn, b"{}".to_vec()).await;
        assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let reply = post(&h.app, &conn, b"{}".to_vec()).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    // Another address has its own bucket.
    let other = post(&h.app, &Conn::browser("192.0.2.99", None), b"{}".to_vec()).await;
    assert_ne!(other.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn pending_requests_are_capped() {
    fn capped(host: vti_oidc_provider::oob_host::ProviderOobHost) -> Door {
        Door::with_limits(
            host,
            Vec::new(),
            KeyedRateLimiterState::<IpAddr>::new(0, 0),
            KeyedRateLimiterState::<IpAddr>::new(0, 0),
            2,
        )
        .unwrap()
    }
    let h = harness_with(3600, Some(capped));
    for (i, ip) in ["192.0.2.1", "192.0.2.2"].into_iter().enumerate() {
        started(&h, 1 + i as u8, ip).await;
    }
    let authz = h.new_authz().await;
    let (reply, id) = request(&h, &party(9), &Conn::browser("192.0.2.3", Some(&authz))).await;
    assert!(id.is_none());
    assert_eq!(reply.code(), "unavailable", "{}", reply.body);
}

// ── the gates ───────────────────────────────────────────────────────────────

const STRANGER: &str = "did:key:z6MkStrangerNotOnTheList";

#[tokio::test]
async fn gate_known_refuses_a_did_not_on_the_allow_list() {
    let h = harness();
    let aud = Default::default();
    let alice = h.host.gate(Gate::Known, aud, &h.alice.did).await.unwrap();
    assert_eq!(alice, Eligibility::Eligible);
    let stranger = h.host.gate(Gate::Known, aud, STRANGER).await.unwrap();
    assert!(
        matches!(stranger, Eligibility::Refused { .. }),
        "{stranger:?}"
    );
}

#[tokio::test]
async fn gate_proved_tells_a_proven_did_it_is_not_admitted() {
    let h = harness();
    let got = h
        .host
        .gate(Gate::Proved, Default::default(), STRANGER)
        .await
        .unwrap();
    match got {
        Eligibility::RefusedTelling { told, message, .. } => {
            assert_eq!(told, NOT_ADMITTED);
            assert_eq!(h.host.told_message(&told), Some(message));
        }
        other => panic!("expected RefusedTelling, got {other:?}"),
    }
}

#[tokio::test]
async fn gate_decided_refuses_a_did_removed_meanwhile() {
    let h = harness();
    let aud = Default::default();
    assert_eq!(
        h.host.gate(Gate::Decided, aud, &h.alice.did).await.unwrap(),
        Eligibility::Eligible
    );
    h.admission.remove(&h.alice.did);
    let after = h.host.gate(Gate::Decided, aud, &h.alice.did).await.unwrap();
    assert!(
        matches!(after, Eligibility::RefusedTelling { .. }),
        "{after:?}"
    );
}

/// The provider arms no delegate keys, so `acts_for_approver` answers `false`
/// for every signer. That must not let a delegate act as the approver: a key
/// that is not the approver's own admitted identity is refused at the gate
/// (fail closed), both before and after its proof is read.
#[tokio::test]
async fn a_delegate_that_is_not_the_approver_is_refused() {
    let h = harness();
    let aud = Default::default();
    let delegate = party(99);
    assert_ne!(delegate.did, h.alice.did);
    // No delegation record exists to consult, for the approver or for anyone.
    assert!(!h.host.acts_for_approver(&h.alice.did).await.unwrap());
    assert!(!h.host.acts_for_approver(&delegate.did).await.unwrap());
    // The delegate is not admitted, so every gate refuses it.
    for gate in [Gate::Known, Gate::Proved, Gate::Decided] {
        let got = h.host.gate(gate, aud, &delegate.did).await.unwrap();
        assert!(
            matches!(
                got,
                Eligibility::Refused { .. } | Eligibility::RefusedTelling { .. }
            ),
            "{gate:?}: {got:?}"
        );
    }
    // The approver themselves is admitted.
    assert_eq!(
        h.host.gate(Gate::Decided, aud, &h.alice.did).await.unwrap(),
        Eligibility::Eligible
    );
}

#[tokio::test]
async fn an_unavailable_allow_list_refuses() {
    let h = harness();
    h.admission.set_down(true);
    for gate in [Gate::Proved, Gate::Decided] {
        let got = h
            .host
            .gate(gate, Default::default(), &h.alice.did)
            .await
            .unwrap();
        // Refused without saying why: nothing is told when admission is down.
        assert!(matches!(got, Eligibility::Refused { .. }), "{got:?}");
    }
    // And a sign-in whose approval is already in is not completed.
    h.admission.set_down(false);
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let approved = wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    h.admission.set_down(true);
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_ne!(done.status, StatusCode::OK, "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
}

// ── the exchange ────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_binding_is_written_at_requested_and_read_at_complete() {
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    // Written at `requested`, both ways.
    assert_eq!(
        h.store.authz_binding(&s.authz).await.unwrap().as_deref(),
        Some(s.id.as_str())
    );
    assert_eq!(
        h.store.oob_request_binding(&s.id).await.unwrap().as_deref(),
        Some(s.authz.as_str())
    );
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let not_after = now_epoch() + 600;
    let approved = wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, not_after).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    // The approved authorization request exists only once `complete` has run.
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["payload"]["subject"], h.alice.did);
    assert_eq!(done.body["payload"]["displayName"], "Example sign-in");
    let approval = h.store.authz_approval(&s.authz).await.unwrap().unwrap();
    assert_eq!(approval.did, h.alice.did);
    assert_eq!(approval.not_after, not_after);
}

#[tokio::test]
async fn complete_refuses_when_the_authorization_request_records_another_request() {
    // Found by cargo-mutants: `bound_authorization` also requires the
    // authorization request's own record to name this request (the two writes
    // of `bind` must agree). The cookie, the live request and the first row
    // all match here; only the second row differs.
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let conn = Conn::browser(BROWSER_IP, Some(&s.authz));
    let a = wallet_approves(&h, &conn, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    h.store
        .authz_requests()
        .insert(
            format!("{}:bind", s.authz),
            &serde_json::json!({ "request_id": "another-request-id" }),
        )
        .await
        .unwrap();
    let done = redeem(&h, &conn, &s.k_b, &s.id).await;
    assert_ne!(done.status, StatusCode::OK, "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
}

#[tokio::test]
async fn complete_requires_the_authorization_cookie() {
    // No cookie on the `redeem`.
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let with = Conn::browser(BROWSER_IP, Some(&s.authz));
    let a = wallet_approves(&h, &with, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let done = redeem(&h, &Conn::browser(BROWSER_IP, None), &s.k_b, &s.id).await;
    assert_ne!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.code(), "auth/oob:notAuthorized", "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());

    // Another live request's cookie.
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let other = h.new_authz().await;
    let with = Conn::browser(BROWSER_IP, Some(&s.authz));
    let a = wallet_approves(&h, &with, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let done = redeem(&h, &Conn::browser(BROWSER_IP, Some(&other)), &s.k_b, &s.id).await;
    assert_eq!(done.code(), "auth/oob:notAuthorized", "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
    assert!(h.store.authz_approval(&other).await.unwrap().is_none());
}

#[tokio::test]
async fn issued_ends_at_is_never_past_not_after() {
    // The grant ends before the session limit: the grant wins.
    let h = harness_with(3600, None);
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let not_after = now_epoch() + 600;
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, not_after).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(
        done.body["payload"]["sessionEndsAt"],
        vti_oob_server::rfc3339(not_after),
        "{}",
        done.body
    );
    // The session limit is shorter than the grant: the limit wins, still not past it.
    let h = harness_with(120, None);
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let not_after = now_epoch() + 600;
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, not_after).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    let ends = done.body["payload"]["sessionEndsAt"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ends.as_str() < vti_oob_server::rfc3339(not_after).as_str(),
        "{ends}"
    );
}

#[tokio::test]
async fn a_second_request_for_one_authorization_is_refused() {
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let (reply, id) = request(&h, &party(2), &Conn::browser("192.0.2.12", Some(&s.authz))).await;
    assert!(id.is_none());
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
    assert_eq!(request_rows(&h).await, 1, "only the first request exists");
    assert_eq!(
        h.store.authz_binding(&s.authz).await.unwrap().as_deref(),
        Some(s.id.as_str()),
        "the binding is still the first request's"
    );
}

#[tokio::test]
async fn concurrent_requests_for_one_authorization_bind_only_once() {
    let h = harness();
    let authz = h.new_authz().await;
    let mut tasks = Vec::new();
    for n in 0..8u8 {
        let app = h.app.clone();
        let authz = authz.clone();
        // One browser key and one address each: nothing but the cookie is shared.
        let (d, ip) = {
            let k_b = party(100 + n);
            (
                doc(&k_b, "request", request_payload(), None).await,
                format!("192.0.2.{}", 100 + n),
            )
        };
        tasks.push(tokio::spawn(async move {
            let conn = Conn::browser(&ip, Some(&authz));
            let reply = send(&app, &conn, &d).await;
            reply.body["payload"]["requestId"]
                .as_str()
                .map(str::to_string)
        }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        if let Some(id) = t.await.unwrap() {
            ids.push(id);
        }
    }
    assert!(!ids.is_empty(), "at least one request was accepted");
    // Exactly one binding; every other accepted request can never complete.
    assert_eq!(oob_binding_rows(&h).await, 1);
    let bound = h
        .store
        .authz_binding(&authz)
        .await
        .unwrap()
        .expect("one binding");
    let mut winners = 0;
    for id in &ids {
        let has = h.store.oob_request_binding(id).await.unwrap();
        if id == &bound {
            assert_eq!(has.as_deref(), Some(authz.as_str()));
            winners += 1;
        } else {
            assert!(has.is_none(), "{id} must not be bound");
        }
    }
    assert_eq!(winners, 1);
}

#[tokio::test]
async fn a_second_approval_for_one_authorization_is_refused() {
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let a = wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    // Another approval lands first (a session, in task 1d).
    let first = AuthzApproval {
        did: "did:key:z6MkFirst".into(),
        not_after: now_epoch() + 100,
        auth_time: now_epoch(),
        sid: String::new(),
    };
    assert!(h.store.approve_authz(&s.authz, &first).await.unwrap());
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.code(), "auth/oob:notAuthorized", "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert_eq!(
        h.store.authz_approval(&s.authz).await.unwrap(),
        Some(first.clone())
    );
    // At the store, too: a second write never replaces the first.
    let second = AuthzApproval {
        did: "did:key:z6MkSecond".into(),
        ..first.clone()
    };
    assert!(!h.store.approve_authz(&s.authz, &second).await.unwrap());
    assert_eq!(h.store.authz_approval(&s.authz).await.unwrap(), Some(first));
}

#[tokio::test]
async fn complete_sets_a_secure_httponly_lax_session_cookie_ending_by_not_after() {
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let before = now_epoch();
    let not_after = before + 600;
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, not_after).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let cookie = session_cookie(&done).expect("a session cookie");
    assert!(
        cookie.starts_with(&format!("{SESSION_COOKIE}=")),
        "{cookie}"
    );
    for part in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(cookie.contains(part), "{cookie}");
    }
    assert!(!cookie.contains("Domain"), "{cookie}");
    let max_age: u64 = cookie
        .split("Max-Age=")
        .nth(1)
        .and_then(|r| r.split(';').next())
        .and_then(|n| n.parse().ok())
        .expect("Max-Age");
    assert!(
        max_age >= 1 && before + max_age <= not_after + 1,
        "{cookie}"
    );
    // The row: keyed by the digest of the value, ending by `not_after`.
    let value = cookie_value(cookie);
    let row = h
        .store
        .live_session(value, now_epoch())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.did, h.alice.did);
    assert!(row.ends_at <= not_after);
    assert!(row.confirmed_client_ids.is_empty());
    assert!(!format!("{:?}", h.store.sessions().get_raw(value).await.unwrap()).contains(value));
}

#[tokio::test]
async fn complete_mints_a_fresh_session_id_and_deletes_the_old_row() {
    let h = harness();
    let old = "an-earlier-session-id-the-provider-issued";
    h.store
        .put_session(
            old,
            &SessionRecord {
                did: h.alice.did.clone(),
                confirmed_client_ids: vec!["app-1".into()],
                auth_time: now_epoch(),
                ends_at: now_epoch() + 600,
                sid: String::new(),
            },
        )
        .await
        .unwrap();
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz)).with_cookie(SESSION_COOKIE, old);
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let fresh = cookie_value(session_cookie(&done).unwrap()).to_string();
    assert_ne!(fresh, old);
    assert!(
        h.store
            .live_session(old, now_epoch())
            .await
            .unwrap()
            .is_none(),
        "old row deleted"
    );
    let row = h
        .store
        .live_session(&fresh, now_epoch())
        .await
        .unwrap()
        .unwrap();
    assert!(row.confirmed_client_ids.is_empty(), "nothing carries over");
}

#[tokio::test]
async fn a_session_id_the_provider_did_not_issue_is_ignored() {
    let h = harness();
    let planted = "attacker-chosen-session-id";
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz)).with_cookie(SESSION_COOKIE, planted);
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let fresh = cookie_value(session_cookie(&done).unwrap());
    assert_ne!(fresh, planted);
    assert!(
        h.store
            .live_session(planted, now_epoch())
            .await
            .unwrap()
            .is_none(),
        "never accepted"
    );
    assert_eq!(
        h.store
            .sessions()
            .prefix_iter_raw(Vec::<u8>::new())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn session_max_secs_0_issues_no_session_cookie() {
    let h = harness_with(0, None);
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(
        h.store.authz_approval(&s.authz).await.unwrap().is_some(),
        "the approval is still recorded"
    );
}

#[tokio::test]
async fn a_request_for_an_authorization_already_approved_from_a_session_is_refused() {
    let h = harness();
    let authz = h.new_authz().await;
    // The session path (task 1d) recorded an approval against this request.
    h.store
        .approve_authz(
            &authz,
            &AuthzApproval {
                did: h.alice.did.clone(),
                not_after: now_epoch() + 600,
                auth_time: now_epoch(),
                sid: String::new(),
            },
        )
        .await
        .unwrap();
    let (reply, id) = request(&h, &party(1), &Conn::browser(BROWSER_IP, Some(&authz))).await;
    assert!(id.is_none());
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.body);
    assert_eq!(request_rows(&h).await, 0);
    assert!(h.store.authz_binding(&authz).await.unwrap().is_none());
}

#[tokio::test]
async fn a_refused_wallet_leaves_no_approved_authorization() {
    // A DID that is not on the list gets nothing, at the gate.
    let h = harness();
    let s = started(&h, 1, BROWSER_IP).await;
    let browser = Conn::browser(BROWSER_IP, Some(&s.authz));
    let stranger = party(77);
    let reply = wallet_approves(&h, &browser, &s.k_b, &s.id, &stranger, now_epoch() + 600).await;
    assert_ne!(reply.status, StatusCode::OK, "{}", reply.body);
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_ne!(done.status, StatusCode::OK, "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
    // And an allow-list removal between `respond` and `redeem` is declined.
    let s = started(&h, 2, "192.0.2.50").await;
    let browser = Conn::browser("192.0.2.50", Some(&s.authz));
    wallet_approves(&h, &browser, &s.k_b, &s.id, &h.alice, now_epoch() + 600).await;
    h.admission.remove(&h.alice.did);
    let done = redeem(&h, &browser, &s.k_b, &s.id).await;
    assert_ne!(done.status, StatusCode::OK, "{}", done.body);
    assert!(session_cookie(&done).is_none());
    assert!(h.store.authz_approval(&s.authz).await.unwrap().is_none());
}

#[tokio::test]
async fn the_http_context_the_door_builds_carries_the_cookies_it_was_sent() {
    // The door's own contract with step 0a, as the host reads it.
    let ctx = HttpContext::with_cookies(
        "192.0.2.1".parse().unwrap(),
        None,
        None,
        None,
        [format!("{AUTHZ_COOKIE}=abc").as_str()],
    )
    .unwrap();
    assert_eq!(vti_oidc_provider::binding::authz_cookie(&ctx), Some("abc"));
    let _ = (json!(null), Arc::new(()));
}
