//! `hcp/management-client/{get,set}` (the suite's question 74): choosing the
//! Management Client and every set rule, against the store and audit sink.

use std::sync::Arc;

use chrono::Utc;
use serde_json::json;

use crate::ctx::{RequestOrigin, Transport, Vid};
use crate::error::HcpError;
use crate::management_client::{self, Source, Unresolved};
use crate::tests::{ADMIN, DeadSink, Harness, OTHER};

const THIRD: &str = "did:key:z6MkThird";

fn origin(issuer: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(issuer),
        Some(Vid::new(issuer)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn vids(dids: &[&str]) -> Vec<Vid> {
    dids.iter().map(|d| Vid::new(*d)).collect()
}

async fn set(
    h: &Harness,
    issuer: &str,
    configured: Option<&str>,
    candidates: &[&str],
    did: &str,
    replace: bool,
) -> Result<management_client::SetOutcome, HcpError> {
    let o = origin(issuer);
    let ctx = h.ctx(&o, Utc::now());
    management_client::set(
        &ctx,
        configured,
        &vids(candidates),
        &Vid::new(did),
        replace,
        &json!({ "id": "urn:uuid:request" }),
    )
    .await
}

#[tokio::test]
async fn resolution_follows_config_store_sole_admin_none() {
    let h = Harness::new();
    let r = management_client::resolve(&h.stores, Some(THIRD), &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!((r.did.unwrap().as_str(), r.source), (THIRD, Source::Config));

    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!(
        (r.did.unwrap().as_str(), r.source),
        (ADMIN, Source::SoleAdmin)
    );

    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN, OTHER]))
        .await
        .unwrap();
    assert_eq!(r.source, Source::None);
    assert_eq!(r.unresolved, Some(Unresolved::Ambiguous));
    assert!(matches!(
        r.require(),
        Err(HcpError::ManagementClientNotConfigured { ambiguous: true })
    ));

    let r = management_client::resolve(&h.stores, None, &[])
        .await
        .unwrap();
    assert_eq!(r.unresolved, Some(Unresolved::NoCandidate));
    assert!(matches!(
        r.require(),
        Err(HcpError::ManagementClientNotConfigured { ambiguous: false })
    ));

    set(&h, ADMIN, None, &[ADMIN, OTHER], OTHER, false)
        .await
        .unwrap();
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN, OTHER]))
        .await
        .unwrap();
    assert_eq!((r.did.unwrap().as_str(), r.source), (OTHER, Source::Store));
}

#[tokio::test]
async fn a_stale_stored_value_is_handed_back_and_dropped_only_when_asked() {
    let h = Harness::new();
    set(&h, ADMIN, None, &[ADMIN, OTHER], OTHER, false)
        .await
        .unwrap();
    // OTHER is no longer a candidate.
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN]))
        .await
        .unwrap();
    assert_eq!(
        (r.did.as_ref().unwrap().as_str(), r.source),
        (ADMIN, Source::SoleAdmin)
    );
    assert!(r.stale.is_some());
    assert!(
        h.stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_some()
    );
    management_client::drop_stale(&h.stores, &r).await;
    assert!(
        h.stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_none()
    );
    // Made a candidate again, it does not return.
    let r = management_client::resolve(&h.stores, None, &vids(&[ADMIN, OTHER]))
        .await
        .unwrap();
    assert_eq!(r.source, Source::None);
}

#[tokio::test]
async fn set_applies_each_rule_in_order() {
    let h = Harness::new();
    let both = [ADMIN, OTHER];
    assert!(matches!(
        set(&h, ADMIN, Some(THIRD), &both, OTHER, false).await,
        Err(HcpError::ManagementClientFixed { current }) if current.as_str() == THIRD
    ));
    assert!(matches!(
        set(&h, ADMIN, None, &both, THIRD, false).await,
        Err(HcpError::ManagementClientNotEligible)
    ));
    assert!(
        h.stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_none()
    );

    let first = set(&h, ADMIN, None, &both, OTHER, false).await.unwrap();
    assert!(first.changed && first.previous.is_none());
    let same = set(&h, ADMIN, None, &both, OTHER, true).await.unwrap();
    assert!(!same.changed);
    for replace in [false, true] {
        assert!(matches!(
            set(&h, ADMIN, None, &both, ADMIN, replace).await,
            Err(HcpError::ManagementClientAlreadySet { current }) if current.as_str() == OTHER
        ));
    }
    let replaced = set(&h, OTHER, None, &both, ADMIN, true).await.unwrap();
    assert_eq!(replaced.previous.unwrap().as_str(), OTHER);
    let stored = h
        .stores
        .management_client_for_update()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.record.did.as_str(), ADMIN);
    assert_eq!(stored.record.set_by.as_str(), OTHER);
}

#[tokio::test]
async fn a_set_whose_audit_row_fails_records_nothing() {
    let mut h = Harness::new();
    h.audit = Arc::new(DeadSink);
    assert!(matches!(
        set(&h, ADMIN, None, &[ADMIN, OTHER], OTHER, false).await,
        Err(HcpError::AuditUnavailable)
    ));
    assert!(
        h.stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_response_names_the_previous_value_only_on_a_replacement() {
    let v = |previous: Option<&str>| {
        let outcome = management_client::SetOutcome {
            did: Vid::new(ADMIN),
            previous: previous.map(Vid::new),
            changed: true,
        };
        serde_json::to_value(outcome.into_response().unwrap()).unwrap()
    };
    assert_eq!(
        v(None),
        json!({ "managementClient": ADMIN, "source": "store" })
    );
    assert_eq!(v(Some(OTHER))["previous"], OTHER);
}
