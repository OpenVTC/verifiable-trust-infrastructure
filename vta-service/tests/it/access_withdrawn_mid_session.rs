//! A bearer token carries no authority of its own (VTI-ACL-001), and an
//! entry's expiry is evaluated at every decision, not only at sign-in
//! (VTI-ACL-004). Each test here signs a client in, changes its access control
//! entry while its access token is still valid, and asserts the very next
//! request is decided by the entry as it now stands.
//!
//! The four changes are the ones an operator uses to take access away: removal
//! (`acl/revoke` of the entry), narrowing its contexts (`acl/revoke` of act
//! scope), its `expiresAt` passing, and `device/disable`. Every one of them must
//! bind the next request — not the next sign-in.

use vta_sdk::client::VtaClient;
use vta_test_support::MockVta;
use vti_common::acl::{DeviceBinding, get_acl_entry, store_acl_entry};

const CONTEXT: &str = "agent";
const OTHER: &str = "removed";

async fn agent(mock: &MockVta, seed: u8, contexts: Vec<String>) -> (VtaClient, String) {
    let vta_did = mock.vta_did().to_string();
    let (identity, token) = mock
        .ctx
        .mint_signing_identity(seed, "application", contexts, &vta_did)
        .await;
    let did = identity.client_did.clone();
    let client = VtaClient::new(mock.base_url()).with_identity(identity);
    client.set_token_async(token).await;
    (client, did)
}

/// Change `did`'s stored entry in place, as the ACL operations do.
async fn edit_entry(mock: &MockVta, did: &str, edit: impl FnOnce(&mut vti_common::acl::AclEntry)) {
    let mut entry = get_acl_entry(&mock.ctx.acl_ks, did)
        .await
        .expect("read entry")
        .expect("the agent has an entry");
    edit(&mut entry);
    entry.version = entry.version.saturating_add(1);
    store_acl_entry(&mock.ctx.acl_ks, &entry)
        .await
        .expect("store entry");
}

async fn put(client: &VtaClient, context: &str) -> Result<(), vta_sdk::error::VtaError> {
    client
        .memory_put_versioned(context, "note", "value", None)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn a_removed_entry_refuses_the_next_request() {
    let mock = MockVta::start().await;
    let (client, did) = agent(&mock, 61, vec![CONTEXT.into()]).await;
    put(&client, CONTEXT)
        .await
        .expect("allowed while the entry stands");

    vti_common::acl::delete_acl_entry(&mock.ctx.acl_ks, &did)
        .await
        .expect("remove entry");

    let err = put(&client, CONTEXT)
        .await
        .expect_err("a token outliving its entry must not authorize");
    assert!(
        matches!(err, vta_sdk::error::VtaError::Auth(_)),
        "refused as an authentication failure, so the client signs in again: {err:?}"
    );
    assert!(
        client.memory_get(CONTEXT, &["note"]).await.is_err(),
        "reads are refused too"
    );
}

#[tokio::test]
async fn a_narrowed_entry_refuses_the_removed_context_on_the_next_request() {
    let mock = MockVta::start().await;
    let (client, did) = agent(&mock, 62, vec![CONTEXT.into(), OTHER.into()]).await;
    put(&client, OTHER).await.expect("allowed before narrowing");

    edit_entry(&mock, &did, |e| e.allowed_contexts = vec![CONTEXT.into()]).await;

    put(&client, OTHER)
        .await
        .expect_err("a context narrowed out of the entry must be refused at once");
    assert!(
        client.memory_get(OTHER, &["note"]).await.is_err(),
        "reads in the removed context are refused too"
    );
    put(&client, CONTEXT)
        .await
        .expect("the context the entry keeps still works on the same token");
}

#[tokio::test]
async fn an_expired_entry_refuses_the_next_request() {
    let mock = MockVta::start().await;
    let (client, did) = agent(&mock, 63, vec![CONTEXT.into()]).await;
    put(&client, CONTEXT).await.expect("allowed before expiry");

    edit_entry(&mock, &did, |e| e.expires_at = Some(1)).await;

    put(&client, CONTEXT)
        .await
        .expect_err("an expired entry confers nothing, whatever the token says");
}

#[tokio::test]
async fn a_disabled_device_refuses_the_next_request() {
    let mock = MockVta::start().await;
    let (client, did) = agent(&mock, 64, vec![CONTEXT.into()]).await;
    let binding: DeviceBinding = serde_json::from_str(
        r#"{"deviceId":"d","displayName":"agent","registeredAt":"2026-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    edit_entry(&mock, &did, |e| e.device = Some(binding)).await;
    put(&client, CONTEXT)
        .await
        .expect("an active device is allowed");

    edit_entry(&mock, &did, |e| {
        e.device.as_mut().unwrap().disabled_at = Some("2026-06-01T00:00:00Z".into());
    })
    .await;

    put(&client, CONTEXT)
        .await
        .expect_err("a disabled device must be refused on its next request");
}
