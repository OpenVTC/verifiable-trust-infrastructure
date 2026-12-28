//! A bearer token carries no authority of its own (VTI-ACL-001), and an
//! entry's expiry is evaluated at every decision, not only at sign-in
//! (VTI-ACL-004). Each test here signs a client in, changes its access control
//! entry while its access token is still valid, and asserts the very next
//! request is decided by the entry as it now stands.
//!
//! The changes are the ones an operator uses to take access away: removal
//! (`acl/revoke` of the entry), narrowing its contexts, a lower role
//! (`acl/change-role`), its `expiresAt` passing, and `device/disable`; and the
//! subject's own `acl/swap-key`, which moves the entry to another DID. Every one
//! of them must bind the next request — not the next sign-in.

use vta_sdk::client::{
    ChangeAclRoleRequest, CreateAclRequest, SwapAclRequest, UpdateAclRequest, VtaClient,
};
use vta_sdk::error::VtaError;
use vta_service::test_support::did_for_seed;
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

async fn put(client: &VtaClient, context: &str) -> Result<(), VtaError> {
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
        matches!(err, VtaError::Auth(_)),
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

/// An administrator of every context, and the operator who changes its entry.
async fn administrator(mock: &MockVta, seed: u8) -> (VtaClient, String, VtaClient) {
    let client = mock.signing_client(seed, "admin", vec![]).await;
    let operator = mock.signing_client(0x30, "admin", vec![]).await;
    (client, did_for_seed(seed).0, operator)
}

/// `client` asks for a new administrator of every context: refused, and none is
/// stored.
async fn cannot_grant_an_administrator(mock: &MockVta, client: &VtaClient, seed: u8) -> VtaError {
    let subject = did_for_seed(seed).0;
    let err = client
        .create_acl(CreateAclRequest::new(&subject, "admin"))
        .await
        .expect_err("the caller's entry does not reach this grant");
    let stored = get_acl_entry(&mock.ctx.acl_ks, &subject).await.unwrap();
    assert!(stored.is_none(), "{stored:?}");
    err
}

#[tokio::test]
async fn an_administrator_grants_what_its_entry_allows_now() {
    let mock = MockVta::start().await;
    let (client, did, operator) = administrator(&mock, 65).await;
    client
        .create_acl(CreateAclRequest::new(did_for_seed(66).0, "admin"))
        .await
        .expect("allowed while the entry is an administrator's of every context");

    // To one context.
    let narrower = UpdateAclRequest {
        label: None,
        allowed_contexts: Some(vec!["ctx1".into()]),
        step_up_approver: None,
        step_up_require: None,
        approve_scope: None,
        allowed_keys: None,
        capabilities: None,
        purposes: None,
    };
    operator.update_acl(&did, narrower).await.expect("narrowed");
    cannot_grant_an_administrator(&mock, &client, 67).await;
    client
        .create_acl(
            CreateAclRequest::new(did_for_seed(68).0, "reader").contexts(vec!["ctx1".into()]),
        )
        .await
        .expect("it still administers the context it kept");

    // To a reader.
    operator
        .change_acl_role(
            &did,
            ChangeAclRoleRequest {
                from_role: "admin".into(),
                to_role: "reader".into(),
                reason: None,
            },
        )
        .await
        .expect("demoted");
    cannot_grant_an_administrator(&mock, &client, 67).await;

    // Revoked.
    operator.delete_acl(&did).await.expect("revoked");
    let err = cannot_grant_an_administrator(&mock, &client, 67).await;
    assert!(matches!(err, VtaError::Auth(_)), "{err:?}");
}

/// The entry moves with its narrowing, and nothing is left for the DID it moved
/// from.
#[tokio::test]
async fn a_swapped_key_leaves_its_old_token_nothing() {
    const NEXT: u8 = 70;
    let mock = MockVta::start().await;
    let (client, did) = agent(&mock, 69, vec![CONTEXT.into()]).await;
    put(&client, CONTEXT).await.expect("its role may write");
    edit_entry(&mock, &did, |e| {
        e.capabilities = vec![vti_common::acl::Capability::MemoryRead];
    })
    .await;
    client.memory_get(CONTEXT, &["note"]).await.expect("reads");
    let narrowed = put(&client, CONTEXT).await.expect_err("may only read");
    assert!(!matches!(narrowed, VtaError::Auth(_)), "{narrowed:?}");

    let next = did_for_seed(NEXT).0;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
        &ed25519_dalek::SigningKey::from_bytes(&[NEXT; 32]),
        &next,
        mock.vta_did(),
        now,
        300,
        None,
    );
    client
        .swap_acl_for(&did, SwapAclRequest::new(proof))
        .await
        .expect("swapped");

    let err = put(&client, CONTEXT)
        .await
        .expect_err("the old token has no entry behind it");
    assert!(matches!(err, VtaError::Auth(_)), "{err:?}");
    let err = client
        .memory_get(CONTEXT, &["note"])
        .await
        .expect_err("nor for a read");
    assert!(matches!(err, VtaError::Auth(_)), "{err:?}");

    // The new DID signs in and holds what the entry held.
    let (client, _) = agent(&mock, NEXT, vec![CONTEXT.into()]).await;
    client.memory_get(CONTEXT, &["note"]).await.expect("reads");
    put(&client, CONTEXT).await.expect_err("may only read");
}
