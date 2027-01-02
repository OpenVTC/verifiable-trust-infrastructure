//! `pnm did-mgmt role-keys` (`vta_cli_common::commands::did_role_keys`) against
//! a real VTA: a key added to a role of a service's DID, and the old one
//! retired or revoked, through the previews and the approvals the commands
//! answer.

use serde_json::{Value, json};
use vta_cli_common::commands::did_role_keys::{
    HolderStatement, cmd_role_key_add, cmd_role_key_retire, cmd_role_key_revoke,
};
use vta_sdk::client::{
    AddRoleKeyRequest, CreateContextRequest, RetireRoleKeyRequest, RevokeRoleKeyRequest,
    UpdateContextRequest, VtaClient,
};
use vta_sdk::trust_tasks::{TASK_VTA_DIDS_CREATE_1_5, TASK_VTA_DIDS_KEYS_LIST_1_2};
use vta_test_support::MockVta;

/// A level-2 identity with the keys of a VTC, created and approved by `client`.
async fn identity(client: &VtaClient) -> String {
    client
        .create_context(CreateContextRequest::new("community", "Community"))
        .await
        .expect("the context");
    let mut payload = json!({
        "contextId": "community",
        "method": "webvh",
        "template": "vtc-key-roles",
        "templateVars": { "URL": "https://vtc.example" },
        "assuranceLevel": 2,
        "methodParameters": { "url": "https://vtc.example/" },
        "dryRun": true,
    });
    let send = |p: Value| client.dispatch_trust_task(TASK_VTA_DIDS_CREATE_1_5, p, 30);
    let preview = send(payload.clone()).await.expect("the preview");
    payload.as_object_mut().unwrap().remove("dryRun");
    payload["previewId"] = preview["preview"]["previewId"].clone();
    let Err(vta_sdk::error::VtaError::NextStep(step)) = send(payload.clone()).await else {
        panic!("the creation waits for an approval");
    };
    client
        .approve_step_up(step.approve_request.as_ref().unwrap())
        .await
        .expect("the approval");
    let made = send(payload).await.expect("the identity");
    made["did"].as_str().unwrap().to_string()
}

/// The keys of `role` as the VTA lists them, the ended ones too.
async fn listed(client: &VtaClient, did: &str, role: &str) -> Vec<Value> {
    let ask = json!({ "did": did, "roles": [role], "includeEnded": true });
    let answer = client
        .dispatch_trust_task(TASK_VTA_DIDS_KEYS_LIST_1_2, ask, 30)
        .await
        .expect("the list of keys");
    answer["roles"][0]["keys"].as_array().unwrap().clone()
}

/// The state the VTA lists `key` in.
async fn state(client: &VtaClient, did: &str, role: &str, key: &str) -> String {
    listed(client, did, role)
        .await
        .iter()
        .find(|k| k["verificationMethod"] == key)
        .map(|k| k["state"].as_str().unwrap().to_string())
        .unwrap_or_else(|| panic!("{key} is not listed"))
}

/// The keys of `role` that the document gives it.
async fn keys(client: &VtaClient, did: &str, role: &str) -> Vec<String> {
    listed(client, did, role)
        .await
        .iter()
        .filter(|k| !["retired", "revoked"].contains(&k["state"].as_str().unwrap()))
        .map(|k| k["verificationMethod"].as_str().unwrap().to_string())
        .collect()
}

/// The keys of `role`: the one it had, and the one just added. Where a service
/// holds the DID's keys (`held`), the VTA asks for the acknowledgement first.
async fn with_a_second_key(client: &VtaClient, did: &str, role: &str, held: bool) -> Vec<String> {
    let before = keys(client, did, role).await;
    assert_eq!(before.len(), 1);
    let key_type = match role {
        "messaging" => "x25519",
        _ => "ed25519",
    };
    let mut add = AddRoleKeyRequest::new(did, role, key_type);
    if held {
        let refused = cmd_role_key_add(client, add.clone(), true, true)
            .await
            .expect_err("the service does not have the new key");
        assert!(refused.to_string().contains("held outside"), "{refused}");
        assert_eq!(keys(client, did, role).await, before);
        add.acknowledge_holder_break = true;
    }
    cmd_role_key_add(client, add, true, true)
        .await
        .expect("the key is added");
    let both = keys(client, did, role).await;
    assert_eq!(both.len(), 2);
    assert_eq!(both[0], before[0], "the new key comes last");
    both
}

/// Retired: the key leaves its role, and nothing is said against it.
/// While a service holds the keys the VTA asks for the acknowledgement first,
/// and the last key of a role stays whatever is acknowledged.
#[tokio::test]
async fn a_key_is_added_to_a_role_and_the_old_one_retired() {
    let vta = MockVta::start_provisionable().await;
    let client = vta.signing_client(0x32, "admin", vec![]).await;
    let did = identity(&client).await;
    client
        .update_context(
            "community",
            UpdateContextRequest {
                did: Some(did.clone()),
                ..Default::default()
            },
        )
        .await
        .expect("the DID is the context's");
    // A service takes the keys, and is their holder from now on. It has a
    // credential of its own: who was given the keys needs a passkey to approve
    // a change to them.
    let service = vta.signing_client(0x33, "admin", vec![]).await;
    service
        .fetch_context_secrets_sealed("community", Some(&did))
        .await
        .expect("the keys are handed over");

    for role in ["operational", "messaging"] {
        let both = with_a_second_key(&client, &did, role, true).await;
        let retire = RetireRoleKeyRequest::new(&did, role, &both[0]);
        let refused = cmd_role_key_retire(&client, retire.clone(), None, true, true)
            .await
            .expect_err("the VTA cannot see that the service has switched");
        assert!(refused.to_string().contains("held outside"), "{refused}");
        assert_eq!(keys(&client, &did, role).await, both);

        let switched = Some(HolderStatement::Switched);
        cmd_role_key_retire(&client, retire, switched, true, true)
            .await
            .expect("the old key is retired");
        assert_eq!(keys(&client, &did, role).await, both[1..]);
        assert_eq!(state(&client, &did, role, &both[0]).await, "retired");

        let last = RetireRoleKeyRequest::new(&did, role, &both[1]);
        cmd_role_key_retire(&client, last, switched, true, true)
            .await
            .expect_err("a role keeps a key");
        assert_eq!(keys(&client, &did, role).await, both[1..]);
    }
}

/// Revoked: the key leaves its role, listed as revoked.
#[tokio::test]
async fn a_key_is_added_to_a_role_and_the_old_one_revoked() {
    let vta = MockVta::start_provisionable().await;
    let client = vta.signing_client(0x31, "admin", vec![]).await;
    let did = identity(&client).await;

    for role in ["operational", "messaging"] {
        let both = with_a_second_key(&client, &did, role, false).await;
        let revoke = RevokeRoleKeyRequest::new(&did, role, &both[0], "2026-12-01T00:00:00Z");
        cmd_role_key_revoke(&client, revoke, true, true)
            .await
            .expect("the old key is revoked");
        assert_eq!(keys(&client, &did, role).await, both[1..]);
        assert_eq!(state(&client, &did, role, &both[0]).await, "revoked");
    }
}
