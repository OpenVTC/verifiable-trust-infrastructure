//! The administrative entry `vti-oidc-provider` holds at the VTC (design note
//! `oidc-provider-vtc-admission.md` §3): a custom role `oidc-provider-read`
//! defined with an empty ceiling, held by an entry that is an administrator of
//! no capability. It must be able to read the member list and show one member,
//! and nothing else: not `audit/verify`, not a member write.
//!
//! Requires `--features transport-harness`, like `acl_vtc_client.rs`.
#![cfg(feature = "transport-harness")]

use vtc_client::members::AdmitRequest;
use vtc_client::{HolderKey, VtcClient};
use vtc_service::acl::roles::{self, RoleDefinition};
use vtc_service::acl::{
    AdminAuthority, AdminRole, CapabilityScope, VtcAclEntry, VtcActScope, VtcRole, store_acl_entry,
};
use vtc_service::test_support::{MockVtc, TEST_VTC_DID};

fn did_key_from_seed(seed_byte: u8) -> (String, String) {
    let seed = [seed_byte; 32];
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
    );
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    (did, multibase::encode(multibase::Base::Base58Btc, &buf))
}

#[tokio::test]
async fn the_provider_entry_reads_members_and_nothing_else() {
    let mock = MockVtc::start().await;
    let state = &mock.vtc.state;
    // `vtc acl add --role custom:oidc-provider --admin-role oidc-provider-read`,
    // after `define role oidc-provider-read` with an empty ceiling.
    roles::put(
        &state.acl_ks,
        &RoleDefinition {
            name: "oidc-provider-read".into(),
            description: None,
            ceiling: Vec::new(),
            approve_scope: Vec::new(),
            created_at: 0,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
        },
    )
    .await
    .unwrap();
    let (did, key) = did_key_from_seed(0x61);
    let mut admin = AdminAuthority::for_role(AdminRole::Custom("oidc-provider-read".into()));
    admin.act = VtcActScope::All;
    admin.capabilities = CapabilityScope::Ceiling;
    store_acl_entry(
        &state.acl_ks,
        &VtcAclEntry {
            did: did.clone(),
            role: VtcRole::Member,
            label: Some("oidc-provider".into()),
            admin,
            delegated_by: None,
            created_at: 0,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .unwrap();

    let holder = HolderKey::from_did_key(&did, &key).unwrap();
    let client = VtcClient::with_key(
        &format!("{}/v1", mock.base_url()),
        TEST_VTC_DID,
        HolderKey::from_did_key(&did, &key).unwrap(),
    )
    .with_reply_resolver(mock.vtc.reply_resolver().await);

    // The two reads the provider needs.
    client
        .list_members(None)
        .await
        .unwrap_or_else(|e| panic!("members/list: {e}"));
    assert_eq!(
        client.show_member("did:key:z6MkNobody").await.unwrap(),
        None,
        "members/show answers the declared notFound, not a refusal"
    );

    // Everything else is refused as permissionDenied.
    let audit = client.audit_verify().await.unwrap_err().to_string();
    assert!(audit.contains("permissionDenied"), "audit/verify: {audit}");
    let write = client
        .members_admit(
            &AdmitRequest {
                subject: "did:key:z6MkSomeone".into(),
                role: "member".into(),
                ..Default::default()
            },
            &holder,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(write.contains("permissionDenied"), "members/admit: {write}");

    client.shutdown().await;
    mock.shutdown().await;
}
