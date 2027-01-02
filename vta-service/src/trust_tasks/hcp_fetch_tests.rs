//! `hcp/grants/fetch-request/0.1` and `hcp/grants/issued/0.1` through the
//! spine: the Management Client's ask (leg A), the site's answer (leg B, a
//! stand-in per site DID), the hold, and the grant's push.

use super::*;
use crate::trust_tasks::hcp::fetch::{self, test_seam};

/// What the site's code carries.
const REQUEST_ID: &str = "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3cE";
const ERROR_TYPE: &str = "https://trusttasks.org/spec/trust-task-error/0.5";

/// Leg A from `seed`, naming `site` (or no site).
fn fetch_doc(vta: &Vta, seed: u8, site: Option<&str>) -> TrustTask<Value> {
    let mut payload = json!({ "requestId": REQUEST_ID });
    if let Some(s) = site {
        payload["sitePeerDid"] = json!(s);
    }
    document(
        vta,
        seed,
        uris::TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
        payload,
        None,
    )
}

/// The Management Client (the sole unrestricted admin) asks for `site`'s
/// request, over DIDComm.
async fn ask(vta: &Vta, site: u8) -> Value {
    didcomm(vta, ADMIN, &fetch_doc(vta, ADMIN, Some(&did(site)))).await
}

/// The site's `hcp/grants/request/0.1` on `thread`, as `edit` leaves it, then
/// signed by `signer`.
fn site_request(
    vta: &Vta,
    site: u8,
    signer: u8,
    thread: &str,
    edit: impl FnOnce(&mut TrustTask<Value>),
) -> Value {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uris::TASK_HCP_GRANTS_REQUEST_0_1.parse().unwrap(),
        grant_request(),
    );
    doc.issuer = Some(did(site));
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    doc.thread_id = Some(thread.to_owned());
    edit(&mut doc);
    sign_as_for(signer, "authentication", &mut doc);
    serde_json::to_value(doc).unwrap()
}

/// The site's answer to `leg_b`, carrying `payload`, signed by `signer`.
fn site_answer(leg_b: &Value, signer: u8, payload: Value) -> Value {
    let asked: TrustTask<Value> = serde_json::from_value(leg_b.clone()).unwrap();
    let mut answer = asked.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
    answer.issued_at = Some(trust_tasks_rs::issued_at_now());
    sign_as_for(signer, "authentication", &mut answer);
    serde_json::to_value(answer).unwrap()
}

/// `site` hands over `request` whenever it is asked, checking leg B as sent.
fn serve(vta: &Vta, site: u8, request: Value) {
    let vta_did = vta.vta_did.clone();
    test_seam::stand_in(&did(site), move |leg_b| {
        assert_eq!(leg_b["issuer"], json!(vta_did));
        assert_eq!(leg_b["recipient"], json!(did(site)));
        assert_eq!(leg_b["payload"], json!({ "requestId": REQUEST_ID }));
        assert!(leg_b.get("proof").is_some(), "leg B is signed");
        Ok(site_answer(leg_b, site, json!({ "request": request })))
    });
}

/// Nothing is held and the person is not asked about `thread`.
async fn nothing_held(vta: &Vta, thread: &str) {
    assert!(
        consent_requests(vta, thread).is_empty(),
        "the person is not asked"
    );
    let stores = &vta.state.hcp.stores;
    assert!(stores.holds_on_thread(thread).await.unwrap().is_empty());
    assert!(stores.fetched_requests().await.unwrap().is_empty());
}

/// The `hcp/grants/issued` pushes since the last look.
fn pushed_grants(vta: &Vta) -> Vec<Value> {
    crate::messaging::push::take_pushes(&vta.state)
        .into_iter()
        .filter(|p| p.body["type"] == uris::TASK_HCP_GRANTS_ISSUED_0_1)
        .map(|p| p.body)
        .collect()
}

/// Fetch `site`'s request on `thread` and have the person decide it: the
/// pushed consent request and the decision's reply.
async fn fetch_and_decide(vta: &Vta, site: u8, thread: &str, decision: &str) -> (Value, Value) {
    serve(vta, site, site_request(vta, site, site, thread, |_| {}));
    let reply = ask(vta, site).await;
    assert_eq!(
        reply.pointer("/payload/requestThreadId"),
        Some(&json!(thread)),
        "{reply}"
    );
    let mut asked = consent_requests(vta, thread);
    assert_eq!(asked.len(), 1, "the person is asked once");
    let (to, request) = asked.remove(0);
    assert_eq!(to, did(ADMIN), "through the Management Client");
    let decided = decide(vta, &request, decision).await;
    (request, decided)
}

/// Question 77/78, the whole path: the fetched request is held and put to the
/// person (its `threadId` the consent request's `parentThreadId`); the
/// approval pushes one signed `hcp/grants/issued` carrying the signed
/// response the site would have collected; a retry carries a fresh token for
/// the same grant; the site's acknowledgement ends it, and a finished push
/// keeps no token.
#[tokio::test]
async fn hcp_question_77_78_a_fetched_request_is_held_approved_and_pushed() {
    const SITE: u8 = 0xD1;
    let vta = vta().await;
    let thread = "urn:uuid:thread-fetch-happy";
    let (_, decided) = fetch_and_decide(&vta, SITE, thread, "approve").await;
    assert_eq!(
        decided.pointer("/payload/status").and_then(Value::as_str),
        Some("granted"),
        "{decided}"
    );

    let mut pushed = pushed_grants(&vta);
    assert_eq!(pushed.len(), 1, "one push per approval");
    let push = pushed.remove(0);
    assert_eq!(push["issuer"], json!(vta.vta_did));
    assert_eq!(push["recipient"], json!(did(SITE)));
    assert!(push.get("proof").is_some(), "the push is signed");
    <vti_specs::hcp::grants::issued::v0_1::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(
        &push["payload"],
    )
    .expect("a valid push");
    let response = &push["payload"]["response"];
    assert_eq!(
        response["type"],
        json!(format!("{}#response", uris::TASK_HCP_GRANTS_REQUEST_0_1))
    );
    assert_eq!(response["threadId"], json!(thread));
    assert_eq!(response["recipient"], json!(did(SITE)));
    assert_eq!(response["issuer"], json!(vta.vta_did));
    assert!(response.get("proof").is_some(), "the response is signed");
    let token = response["payload"]["accessToken"]
        .as_str()
        .unwrap()
        .to_owned();
    let grant_id = response["payload"]["grant"]["grantId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(fetch::still_owed(&vta.state, &push).await, Some(true));

    // A retry mints a fresh token under the same grant.
    let mut next = push.clone();
    fetch::reissue(&vta.state, &mut next).await.unwrap();
    let again = &next["payload"]["response"]["payload"];
    assert_ne!(again["accessToken"].as_str(), Some(token.as_str()));
    assert_eq!(again["grant"]["grantId"].as_str(), Some(grant_id.as_str()));

    // This VTA has no messaging session, so the first attempt was never
    // queued. The sweep leaves it while it may still be queueing, then pushes
    // it again on the same thread, with a fresh token for the same grant.
    fetch::deliver_due(&vta.state).await;
    assert!(pushed_grants(&vta).is_empty(), "not doubled while queueing");
    first_push_ago(&vta, std::time::Duration::from_mins(5)).await;
    fetch::deliver_due(&vta.state).await;
    let again = pushed_grants(&vta);
    assert_eq!(again.len(), 1, "pushed again");
    assert_eq!(again[0]["threadId"], push["threadId"]);
    let resent = &again[0]["payload"]["response"]["payload"];
    assert_ne!(resent["accessToken"].as_str(), Some(token.as_str()));
    assert_eq!(resent["grant"]["grantId"].as_str(), Some(grant_id.as_str()));

    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_ISSUED_0_1);
    // Another VID's, and one naming another grant, count for nothing.
    answer_notice(
        &vta,
        OTHER_AGENT,
        &push,
        &ack,
        json!({ "grantId": grant_id }),
    )
    .await;
    let other_grant = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    answer_notice(&vta, SITE, &push, &ack, json!({ "grantId": other_grant })).await;
    assert_eq!(fetch::still_owed(&vta.state, &push).await, Some(true));

    let body = answer_notice(&vta, SITE, &push, &ack, json!({ "grantId": grant_id })).await;
    assert!(body.is_empty(), "{}", String::from_utf8_lossy(&body));
    assert_eq!(fetch::still_owed(&vta.state, &push).await, Some(false));
    let rows = vta.audit.0.lock().unwrap().clone();
    assert!(
        rows.iter()
            .any(|r| r.action == "hcp_grant_push.acknowledged" && r.actor == did(SITE)),
        "the acknowledgement is recorded"
    );
    fetch::deliver_due(&vta.state).await;
    assert!(
        pushed_grants(&vta).is_empty(),
        "an acknowledged grant is done"
    );

    let mut settled = push.clone();
    fetch::redact(&mut settled);
    assert!(
        settled
            .pointer("/payload/response/payload/accessToken")
            .is_none()
    );
    assert!(settled.pointer("/payload/response/payload/grant").is_some());
}

/// `hcp/grants/issued`: a decline ends the fetched request and nothing is
/// pushed, now or on a sweep.
#[tokio::test]
async fn hcp_question_78_a_declined_fetched_request_pushes_nothing() {
    const SITE: u8 = 0xD2;
    let vta = vta().await;
    let (_, decided) = fetch_and_decide(&vta, SITE, "urn:uuid:thread-fetch-decline", "deny").await;
    assert!(code(&decided).is_none(), "{decided}");
    assert!(pushed_grants(&vta).is_empty());
    fetch::deliver_due(&vta.state).await;
    assert!(pushed_grants(&vta).is_empty());
    let rows = vta.hcp_fetched().await;
    assert!(rows.iter().all(|r| !r.owed()));
}

/// `hcp/grants/issued`, Errors: a retryable error from the site leaves the
/// push to be retried; `unknownRequest` ends it. Another VID's error counts
/// for nothing, and so does one the site did not sign: the push goes on and the
/// grant is not revoked.
#[tokio::test]
async fn hcp_question_78_the_sites_non_retryable_error_ends_the_push() {
    const SITE: u8 = 0xD3;
    let vta = vta().await;
    fetch_and_decide(&vta, SITE, "urn:uuid:thread-fetch-refused", "approve").await;
    let push = pushed_grants(&vta).remove(0);
    let refuse = json!({
        "code": "hcp/grants/issued:unknownRequest",
        "message": "no such request",
        "retryable": false,
    });
    let grants = vta.state.hcp.stores.grants().await.unwrap();
    assert_eq!(grants.len(), 1);
    let grant_id = grants[0].grant_id();
    let tombstone = || async { vta.state.hcp.stores.tombstone(&grant_id).await.unwrap() };
    answer_notice(&vta, OTHER_AGENT, &push, ERROR_TYPE, refuse.clone()).await;
    answer_notice(
        &vta,
        SITE,
        &push,
        ERROR_TYPE,
        json!({ "code": "unavailable", "message": "busy", "retryable": true }),
    )
    .await;
    assert_eq!(fetch::still_owed(&vta.state, &push).await, Some(true));
    assert!(tombstone().await.is_none(), "neither error revokes");
    for (what, error) in unproven_errors(&vta, SITE, OTHER_AGENT, &push, &refuse) {
        assert!(
            receive_from(&vta, SITE, &error).await.is_empty(),
            "an error is not answered: {what}"
        );
        assert_eq!(
            fetch::still_owed(&vta.state, &push).await,
            Some(true),
            "{what}"
        );
        assert!(tombstone().await.is_none(), "{what}");
    }
    answer_notice(&vta, SITE, &push, ERROR_TYPE, refuse).await;
    assert_eq!(fetch::still_owed(&vta.state, &push).await, Some(false));
    fetch::deliver_due(&vta.state).await;
    assert!(pushed_grants(&vta).is_empty());
    // "SHOULD revoke the grant, since no client is using it" (#3030): the
    // provider revokes it, through the revocation path, as itself.
    let tomb = tombstone().await.expect("the unused grant is revoked");
    let vta_did = vta.state.config.read().await.vta_did.clone();
    assert_eq!(
        tomb.revoked_by.as_str(),
        vta_did
            .as_deref()
            .unwrap_or(vta_hcp::revoke::PROVIDER_REVOKER)
    );
}

/// The site acknowledges the grant while its refusal of an earlier attempt is
/// still being checked: the acknowledgement stands, and the grant, which the
/// site now holds, is not revoked.
#[tokio::test]
async fn hcp_question_78_a_refusal_overtaken_by_the_acknowledgement_revokes_nothing() {
    const SITE: u8 = 0xDB;
    let vta = vta().await;
    fetch_and_decide(&vta, SITE, "urn:uuid:thread-fetch-overtaken", "approve").await;
    let push = pushed_grants(&vta).remove(0);
    let grant_id = vta.state.hcp.stores.grants().await.unwrap()[0].grant_id();
    let ack = signed_answer(
        &vta,
        SITE,
        &push,
        &format!("{}#response", uris::TASK_HCP_GRANTS_ISSUED_0_1),
        json!({ "grantId": grant_id }),
    );
    let state = vta.state.clone();
    let happened = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = happened.clone();
    test_seam::have_happen_meanwhile(push["threadId"].as_str().unwrap(), async move {
        transport::with_binding(
            "tsp",
            accept_from_proven_sender(
                &state,
                &did(SITE),
                &bytes(&ack),
                TransportConfidentiality::EndToEnd,
            ),
        )
        .await;
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    answer_notice(
        &vta,
        SITE,
        &push,
        ERROR_TYPE,
        json!({
            "code": "hcp/grants/issued:unknownRequest",
            "message": "no such request",
            "retryable": false,
        }),
    )
    .await;

    assert!(happened.load(std::sync::atomic::Ordering::SeqCst));
    let row = vta.hcp_fetched().await.remove(0);
    assert!(
        matches!(
            row.delivery,
            vta_hcp::model::FetchedDelivery::Acknowledged { .. }
        ),
        "{:?}",
        row.delivery
    );
    let tombstone = vta.state.hcp.stores.tombstone(&grant_id).await.unwrap();
    assert!(tombstone.is_none(), "the grant the site took stands");
}

/// The other way round: the site's refusal is recorded while its
/// acknowledgement is being handled. The refusal stands, and no row says that
/// the grant was acknowledged.
#[tokio::test]
async fn hcp_question_78_an_acknowledgement_overtaken_by_the_refusal_is_not_recorded() {
    const SITE: u8 = 0xDC;
    let vta = vta().await;
    fetch_and_decide(&vta, SITE, "urn:uuid:thread-fetch-overtaken-2", "approve").await;
    let push = pushed_grants(&vta).remove(0);
    let grant_id = vta.state.hcp.stores.grants().await.unwrap()[0].grant_id();
    let refusal = signed_answer(
        &vta,
        SITE,
        &push,
        ERROR_TYPE,
        json!({
            "code": "hcp/grants/issued:unknownRequest",
            "message": "no such request",
            "retryable": false,
        }),
    );
    let state = vta.state.clone();
    test_seam::have_happen_meanwhile(push["threadId"].as_str().unwrap(), async move {
        transport::with_binding(
            "tsp",
            accept_from_proven_sender(
                &state,
                &did(SITE),
                &bytes(&refusal),
                TransportConfidentiality::EndToEnd,
            ),
        )
        .await;
    });

    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_ISSUED_0_1);
    let body = answer_notice(&vta, SITE, &push, &ack, json!({ "grantId": grant_id })).await;

    assert!(body.is_empty(), "{}", String::from_utf8_lossy(&body));
    let row = vta.hcp_fetched().await.remove(0);
    assert!(
        matches!(
            row.delivery,
            vta_hcp::model::FetchedDelivery::Refused { .. }
        ),
        "{:?}",
        row.delivery
    );
    let rows = vta.audit.0.lock().unwrap().clone();
    assert!(
        rows.iter()
            .all(|r| r.action != "hcp_grant_push.acknowledged"),
        "nothing was acknowledged"
    );
}

/// hcp.md §4.2: leg A over REST is refused, and nothing is fetched.
#[tokio::test]
async fn hcp_question_77_a_fetch_over_rest_is_refused() {
    const SITE: u8 = 0xD4;
    let vta = vta().await;
    let thread = "urn:uuid:thread-fetch-rest";
    serve(&vta, SITE, site_request(&vta, SITE, SITE, thread, |_| {}));
    let doc = fetch_doc(&vta, ADMIN, Some(&did(SITE)));
    let claims = crate::auth::AuthClaims {
        did: did(ADMIN),
        ..crate::test_support::super_admin_claims()
    };
    let outcome = transport::with_binding(
        "https",
        dispatch_trust_task_core(
            &vta.state,
            &claims,
            &bytes(&doc),
            TransportConfidentiality::HopByHop,
        ),
    )
    .await;
    let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    nothing_held(&vta, thread).await;
}

/// `hcp/grants/fetch-request`, Authorization: only the Management Client in
/// effect asks; an admin that is not it, and a caller that is no admin, are
/// `permissionDenied`; with several candidates and none named, a candidate is
/// told `managementClientNotConfigured` (`ambiguous`).
#[tokio::test]
async fn hcp_question_77_only_the_management_client_fetches() {
    const SITE: u8 = 0xD5;
    const OTHER_ADMIN: u8 = 0xC3;
    let vta = vta().await;
    let thread = "urn:uuid:thread-fetch-authz";
    serve(&vta, SITE, site_request(&vta, SITE, SITE, thread, |_| {}));

    let reply = didcomm(&vta, READER, &fetch_doc(&vta, READER, Some(&did(SITE)))).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");

    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    let reply = ask(&vta, SITE).await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/fetch-request:managementClientNotConfigured"),
        "{reply}"
    );
    assert_eq!(
        reply
            .pointer("/payload/details/reason")
            .and_then(Value::as_str),
        Some("ambiguous"),
        "{reply}"
    );
    nothing_held(&vta, thread).await;

    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    let reply = didcomm(
        &vta,
        OTHER_ADMIN,
        &fetch_doc(&vta, OTHER_ADMIN, Some(&did(SITE))),
    )
    .await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    nothing_held(&vta, thread).await;

    let reply = ask(&vta, SITE).await;
    assert_eq!(
        reply.pointer("/payload/requestThreadId"),
        Some(&json!(thread)),
        "{reply}"
    );
}

/// Leg A names the site: one without `sitePeerDid` is `malformedRequest`.
#[tokio::test]
async fn hcp_question_77_a_fetch_naming_no_site_is_malformed() {
    let vta = vta().await;
    let reply = didcomm(&vta, ADMIN, &fetch_doc(&vta, ADMIN, None)).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");
}

/// `notFetched`, one answer for every cause: the site unreachable, the site
/// refusing, a site with no transport. Nothing is held.
#[tokio::test]
async fn hcp_question_77_a_site_that_does_not_hand_over_is_not_fetched() {
    const SITE: u8 = 0xD6;
    const NO_TRANSPORT: u8 = 0xD7;
    let vta = vta().await;
    test_seam::stand_in(&did(SITE), |_| Err("connection refused".into()));
    let reply = ask(&vta, SITE).await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/fetch-request:notFetched"),
        "{reply}"
    );
    assert_eq!(
        reply.pointer("/payload/retryable"),
        Some(&json!(true)),
        "{reply}"
    );

    test_seam::stand_in(&did(SITE), |leg_b| {
        let asked: TrustTask<Value> = serde_json::from_value(leg_b.clone()).unwrap();
        let mut refused = asked.respond_with(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            json!({ "code": "hcp/grants/fetch-request:notFound", "message": "no", "retryable": false }),
        );
        refused.type_uri = ERROR_TYPE.parse().unwrap();
        sign_as_for(SITE, "authentication", &mut refused);
        Ok(serde_json::to_value(refused).unwrap())
    });
    let reply = ask(&vta, SITE).await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/fetch-request:notFetched"),
        "{reply}"
    );

    let reply = ask(&vta, NO_TRANSPORT).await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/fetch-request:notFetched"),
        "{reply}"
    );

    let stores = &vta.state.hcp.stores;
    assert!(stores.fetched_requests().await.unwrap().is_empty());
}

/// `invalidRequest`: the site answered with something the provider cannot
/// hold. Each case is refused before anything is held or the person asked.
#[tokio::test]
async fn hcp_question_77_a_fetched_document_the_provider_cannot_hold_is_invalid() {
    const SITE: u8 = 0xD8;
    let vta = vta().await;
    let thread = "urn:uuid:thread-fetch-invalid";
    let stale = crate::clock::now() - crate::clock::days(1);
    let cases: Vec<(&str, Value)> = vec![
        (
            "signed by another DID",
            site_request(&vta, SITE, OTHER_AGENT, thread, |_| {}),
        ),
        (
            "issued by another DID",
            site_request(&vta, SITE, OTHER_AGENT, thread, |d| {
                d.issuer = Some(did(OTHER_AGENT))
            }),
        ),
        (
            "addressed to another provider",
            site_request(&vta, SITE, SITE, thread, |d| {
                d.recipient = Some(did(READER))
            }),
        ),
        (
            "not a request version served",
            site_request(&vta, SITE, SITE, thread, |d| {
                d.type_uri = uris::TASK_HCP_GRANTS_REVOKE_0_1.parse().unwrap()
            }),
        ),
        (
            "outside the acceptance window",
            site_request(&vta, SITE, SITE, thread, |d| {
                d.issued_at = Some(vta_sdk::tt_time::stamp(
                    vta_sdk::tt_time::truncate_to_seconds(stale),
                ))
            }),
        ),
        (
            "a payload off its schema",
            site_request(&vta, SITE, SITE, thread, |d| {
                d.payload = json!({ "access": "everything" })
            }),
        ),
        ("changed after it was signed", {
            let mut r = site_request(&vta, SITE, SITE, thread, |_| {});
            r["payload"]["access"][0]["categories"] = json!(["health"]);
            r
        }),
    ];
    for (why, request) in cases {
        serve(&vta, SITE, request);
        let reply = ask(&vta, SITE).await;
        assert_eq!(
            code(&reply),
            Some("hcp/grants/fetch-request:invalidRequest"),
            "{why}: {reply}"
        );
        nothing_held(&vta, thread).await;
    }

    // The answer itself: signed by another DID, not this task's response, or
    // carrying the provider's answer rather than a request.
    let request = site_request(&vta, SITE, SITE, thread, |_| {});
    let answers: Vec<(&str, Box<dyn Fn(&Value) -> Value + Send + Sync>)> = vec![
        ("an answer signed by another DID", {
            let r = request.clone();
            Box::new(move |leg_b: &Value| site_answer(leg_b, OTHER_AGENT, json!({ "request": r })))
        }),
        ("an answer that is not the response", {
            let r = request.clone();
            Box::new(move |_: &Value| r.clone())
        }),
        (
            "an answer with no request",
            Box::new(|leg_b: &Value| {
                site_answer(leg_b, SITE, json!({ "requestThreadId": "urn:uuid:x" }))
            }),
        ),
    ];
    for (why, answer) in answers {
        test_seam::stand_in(&did(SITE), move |leg_b| Ok(answer(leg_b)));
        let reply = ask(&vta, SITE).await;
        assert_eq!(
            code(&reply),
            Some("hcp/grants/fetch-request:invalidRequest"),
            "{why}: {reply}"
        );
        nothing_held(&vta, thread).await;
    }
}

/// "Its threadId is fresh": a fetched request on a thread already held — here
/// the agent's own request — is `invalidRequest`, and the person is not asked
/// again.
#[tokio::test]
async fn hcp_question_77_a_fetched_request_on_a_held_thread_is_invalid() {
    const SITE: u8 = 0xD9;
    let vta = vta().await;
    let thread = "urn:uuid:thread-fetch-reused";
    let held = request_grant(&vta, thread).await;
    assert!(is_next_step(&held), "held: {held}");
    assert_eq!(consent_requests(&vta, thread).len(), 1);
    serve(&vta, SITE, site_request(&vta, SITE, SITE, thread, |_| {}));
    let reply = ask(&vta, SITE).await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/fetch-request:invalidRequest"),
        "{reply}"
    );
    assert!(consent_requests(&vta, thread).is_empty());
    assert!(
        vta.state
            .hcp
            .stores
            .fetched_requests()
            .await
            .unwrap()
            .is_empty()
    );
}

/// Move the one fetched request's first push `by` into the past.
async fn first_push_ago(vta: &Vta, by: std::time::Duration) {
    let stores = &vta.state.hcp.stores;
    let row = stores.fetched_requests().await.unwrap().remove(0);
    let read = stores.fetched_for_update(&row.key).await.unwrap().unwrap();
    let mut moved = read.record.clone();
    if let vta_hcp::model::FetchedDelivery::Pushing { first_at, .. } = &mut moved.delivery {
        *first_at -= by;
    }
    assert!(stores.replace_fetched(&read, &moved).await.unwrap());
}

impl Vta {
    async fn hcp_fetched(&self) -> Vec<vta_hcp::model::FetchedRequest> {
        self.state.hcp.stores.fetched_requests().await.unwrap()
    }
}

/// The fetched request's `threadId` keys its hold (`hold:<threadId>\0
/// <issuer>`): one holding NUL or another control character is
/// `invalidRequest`, and nothing is held or asked.
#[tokio::test]
async fn hcp_question_77_a_fetched_request_whose_thread_id_holds_a_control_character_is_invalid() {
    const SITE: u8 = 0xDA;
    let vta = vta().await;
    for thread in [
        "urn:uuid:thread-fetch\0nul",
        "urn:uuid:thread-fetch\u{1}soh",
    ] {
        serve(&vta, SITE, site_request(&vta, SITE, SITE, thread, |_| {}));
        let reply = ask(&vta, SITE).await;
        assert_eq!(
            code(&reply),
            Some("hcp/grants/fetch-request:invalidRequest"),
            "{thread:?}: {reply}"
        );
        // Not `nothing_held`: a scan by this thread is what must never run.
        assert!(consent_requests(&vta, thread).is_empty());
        let stores = &vta.state.hcp.stores;
        assert!(stores.holds().await.unwrap().is_empty());
        assert!(stores.fetched_requests().await.unwrap().is_empty());
    }
}

/// Asking for a site's request drops a listed key that is no longer a
/// candidate. The pending removal of that key lapses with it, and the lapse is
/// told like any other.
#[tokio::test]
async fn hcp_a_removal_that_lapses_as_a_request_is_fetched_is_told() {
    const SITE: u8 = 0xD9;
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    for action in ["add", "remove"] {
        let reply = management_client_at(
            &vta,
            ADMIN,
            MANAGEMENT_CLIENT_SET,
            json!({ "action": action, "did": did(SECOND_ADMIN) }),
        )
        .await;
        assert!(code(&reply).is_none(), "{action}: {reply}");
    }
    assert!(removal_recorded(&vta, &did(SECOND_ADMIN), &did(ADMIN)).await);
    seed_admin(&vta, SECOND_ADMIN, vec!["ctx-a".into()]).await;
    removal_notices(&vta);

    ask(&vta, SITE).await;
    assert!(!removal_recorded(&vta, &did(SECOND_ADMIN), &did(ADMIN)).await);
    told(
        &removal_notices(&vta),
        "lapsed",
        &[did(ADMIN), did(SECOND_ADMIN)],
    );
}
