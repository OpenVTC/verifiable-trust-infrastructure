//! `hcp/grants/list` (HCP 9.4.6; the suite's `hcp/grants/list` 0.1), pulled
//! forward from V2, on the harness in `tests.rs`. Every response is validated
//! against its pinned schema.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::VtaHcp;
use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::cursor::CURSOR_REFUSED;
use crate::error::HcpError;
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, Harness, agent_origin, issue};
use crate::wire::{grants_list, grants_revoke};

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let uri = R::TYPE_URI;
    let schema = vti_specs_hcp::schema_index::schema_for(uri).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
}

fn admin() -> (RequestOrigin, ManagementAuthority) {
    let origin = RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();
    (origin, by)
}

fn payload(v: Value) -> grants_list::Payload {
    serde_json::from_value(v).unwrap()
}

async fn list(h: &Harness, body: Value, now: SystemTime) -> Result<Value, HcpError> {
    let (origin, by) = admin();
    let r = VtaHcp
        .list_grants(&h.ctx(&origin, now), &by, &payload(body))
        .await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

fn ids(r: &Value) -> Vec<String> {
    r["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["grantId"].as_str().unwrap().to_owned())
        .collect()
}

async fn revoke(h: &Harness, grant_id: &str, now: SystemTime) {
    let (origin, by) = admin();
    let p: grants_revoke::Payload = serde_json::from_value(json!({ "grantId": grant_id })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&origin, now), &by, &p)
        .await
        .unwrap();
}

#[tokio::test]
async fn hcp_9_4_6_the_management_client_is_listed_each_grant_by_its_status_now() {
    let h = Harness::new();
    let now = crate::clock::now();
    let a = issue(&h, "t-list-a", now).await.grant.grant_id.to_string();
    let b = issue(&h, "t-list-b", now).await.grant.grant_id.to_string();
    revoke(&h, &b, now).await;

    // No status asks for the active ones.
    let active = list(&h, json!({}), now).await.unwrap();
    assert_eq!(ids(&active), vec![a.clone()]);
    assert_eq!(active["grants"][0]["status"], "active");
    assert!(active.get("nextCursor").is_none());

    // The revoked grant is listed as revoked now, not as it was issued.
    let revoked = list(&h, json!({ "status": "revoked" }), now).await.unwrap();
    assert_eq!(ids(&revoked), vec![b]);
    assert_eq!(revoked["grants"][0]["status"], "revoked");

    // Past its expiry, the active grant is listed as expired.
    let later = now + Duration::from_hours(48);
    let expired = list(&h, json!({ "status": "expired" }), later)
        .await
        .unwrap();
    assert_eq!(ids(&expired), vec![a]);
    assert_eq!(expired["grants"][0]["status"], "expired");
    assert!(ids(&list(&h, json!({}), later).await.unwrap()).is_empty());
}

#[tokio::test]
async fn hcp_9_5_a_page_continues_by_an_opaque_cursor_bound_to_its_status() {
    let h = Harness::new();
    let now = crate::clock::now();
    for i in 0..3 {
        issue(&h, &format!("t-page-{i}"), now).await;
    }
    let first = list(&h, json!({ "limit": 2 }), now).await.unwrap();
    assert_eq!(ids(&first).len(), 2);
    let cursor = first["nextCursor"].as_str().expect("a cursor").to_owned();

    let second = list(&h, json!({ "limit": 2, "cursor": cursor }), now)
        .await
        .unwrap();
    assert_eq!(ids(&second).len(), 1);
    assert!(
        second.get("nextCursor").is_none(),
        "absent on the last page"
    );
    let mut all = ids(&first);
    all.extend(ids(&second));
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 3, "every grant once, none dropped");

    // A cursor sent with another status is refused.
    let err = list(&h, json!({ "status": "revoked", "cursor": cursor }), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::Malformed(m) if m == CURSOR_REFUSED));
}

#[tokio::test]
async fn hcp_question_19_a_context_clients_token_lists_its_own_grant_alone() {
    let h = Harness::new();
    let now = crate::clock::now();
    let mine = issue(&h, "t-own", now).await;
    issue(&h, "t-other", now).await;

    let origin = agent_origin("t-own");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &mine.token, &Demand::grant_only())
        .await
        .unwrap();
    let body = |status: Option<&str>| {
        let mut v = json!({ "accessToken": mine.token.expose() });
        if let Some(s) = status {
            v["status"] = json!(s);
        }
        payload(v)
    };

    let r = VtaHcp
        .list_own_grant(&ctx, &grant, &body(None))
        .await
        .unwrap();
    assert_valid(&r);
    let r = serde_json::to_value(r).unwrap();
    assert_eq!(ids(&r), vec![mine.grant.grant_id.to_string()]);
    assert!(r.get("nextCursor").is_none());
    assert!(
        r["grants"][0]["authorizingPrincipal"]
            .get("delegation")
            .is_none(),
        "withheld from a Context Client (HCP 17.4)"
    );

    // Its grant is active, so a list of revoked grants is empty.
    let none = VtaHcp
        .list_own_grant(&ctx, &grant, &body(Some("revoked")))
        .await
        .unwrap();
    assert!(
        serde_json::to_value(none).unwrap()["grants"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn hcp_6_1_5_reading_a_grant_list_records_no_event() {
    let h = Harness::new();
    let now = crate::clock::now();
    issue(&h, "t-quiet", now).await;
    let before = h.index().await.len();
    list(&h, json!({}), now).await.unwrap();
    assert_eq!(h.index().await.len(), before);
}
