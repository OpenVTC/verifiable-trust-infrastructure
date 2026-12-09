//! `pnm contexts reprovision` against a real VTA: the shared
//! `vta_cli_common::commands::contexts::cmd_context_reprovision` driven through
//! the real `VtaClient` and router (`MockVta`).
//!
//! VTI-CLT-001 / VTI-CLT-002: a client mints its own key and the private key
//! never leaves it. A new admin key is minted by the CLI, so the VTA must end
//! up holding no record of it and must never be asked for its secret; only the
//! public `did:key` reaches it, as an admin entry acting in that context.

use vta_cli_common::commands::contexts::{REPROVISION_ADMIN_LABEL, cmd_context_reprovision};
use vta_cli_common::sealed_producer::SealedRecipient;
use vta_sdk::client::{CreateKeyRequest, VtaClient};
use vta_sdk::keys::KeyType;
use vta_test_support::MockVta;

const CONTEXT: &str = "app";

/// A recipient for the sealed bundle: a fresh `did:key` and nonce, as the
/// consumer would paste them.
fn recipient() -> SealedRecipient {
    let (_seed, public) = vta_sdk::sealed_transfer::generate_ed25519_keypair();
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&public)
    );
    SealedRecipient::from_inline(&did, "000102030405060708090a0b0c0d0e0f").expect("recipient")
}

/// A super-admin client and a context to reprovision.
async fn setup() -> (MockVta, VtaClient) {
    let mock = MockVta::start().await;
    let client = mock.signing_client(0x41, "admin", vec![]).await;
    vta_service::contexts::create_context(&mock.ctx.contexts_ks, CONTEXT, "App")
        .await
        .expect("create context");
    (mock, client)
}

/// Every key record the VTA holds.
async fn key_records(mock: &MockVta) -> usize {
    mock.ctx
        .keys_ks
        .prefix_iter_raw("key:")
        .await
        .expect("scan keys")
        .len()
}

/// Every audited action, read straight from the keyspace so this test does not
/// also depend on `audit/list`'s authorization.
async fn audit_actions(mock: &MockVta) -> Vec<String> {
    use vta_audit::{VtaAuditEnvelope, VtaAuditEvent};
    let mut pairs = mock
        .ctx
        .state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .expect("scan audit");
    pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
    pairs
        .into_iter()
        .filter_map(|(_, raw)| {
            let env: VtaAuditEnvelope = serde_json::from_slice(&raw).ok()?;
            match env.event {
                VtaAuditEvent::VtaOperation(op) => Some(op.action),
                _ => None,
            }
        })
        .collect()
}

/// The new-admin-key path creates no key record at the VTA and makes no secret
/// export: the only thing it writes is the admin entry for the `did:key` it
/// minted, scoped to the context.
#[tokio::test]
async fn vti_clt_002_reprovision_mints_the_new_admin_key_locally() {
    let (mock, client) = setup().await;
    let keys_before = key_records(&mock).await;
    let acl_before = client.list_acl(None).await.expect("list acl").entries;

    cmd_context_reprovision(&client, CONTEXT, None, None, recipient())
        .await
        .expect("reprovision");

    assert_eq!(
        key_records(&mock).await,
        keys_before,
        "a new admin key must not become a VTA key record (VTI-CLT-002)"
    );
    let actions = audit_actions(&mock).await;
    assert!(
        !actions.iter().any(|a| a == "key.create"),
        "no key is created at the VTA: {actions:?}"
    );
    assert!(
        !actions.iter().any(|a| a == "key.secret_export"),
        "no secret is exported for a key the client minted: {actions:?}"
    );

    let acl_after = client.list_acl(None).await.expect("list acl").entries;
    let added: Vec<_> = acl_after
        .iter()
        .filter(|e| !acl_before.iter().any(|b| b.did == e.did))
        .collect();
    assert_eq!(added.len(), 1, "exactly one entry is added: {added:?}");
    let entry = added[0];
    assert!(entry.did.starts_with("did:key:z6Mk"), "{}", entry.did);
    assert_eq!(entry.role, "admin");
    assert_eq!(
        entry.allowed_contexts,
        vec![CONTEXT.to_string()],
        "acting in this context alone, never unrestricted"
    );
    assert_eq!(entry.label.as_deref(), Some(REPROVISION_ADMIN_LABEL));
}

/// Non-vacuity for the test above: a key the VTA mints — what the new-key path
/// did before — is seen by both of its probes, as a record and as a
/// `key.create` row.
#[tokio::test]
async fn the_probes_see_a_key_the_vta_mints() {
    let (mock, client) = setup().await;
    let keys_before = key_records(&mock).await;
    client
        .create_key(CreateKeyRequest {
            internal: None,
            key_type: KeyType::Ed25519,
            derivation_path: None,
            key_id: None,
            mnemonic: None,
            label: Some("admin".into()),
            context_id: Some(CONTEXT.into()),
        })
        .await
        .expect("create key");

    assert_eq!(key_records(&mock).await, keys_before + 1);
    let actions = audit_actions(&mock).await;
    assert!(
        actions.iter().any(|a| a == "key.create"),
        "a VTA-minted key is audited: {actions:?}"
    );
}

/// Reusing an existing VTA-held key (`--admin-key`) still exports it, which
/// the VTA releases only over a channel confidential end to end. Over REST it
/// is refused before the reprovision writes anything — no admin entry.
#[tokio::test]
async fn reusing_a_stored_admin_key_over_rest_is_refused_and_writes_nothing() {
    let (_mock, client) = setup().await;
    let key = client
        .create_key(CreateKeyRequest {
            internal: None,
            key_type: KeyType::Ed25519,
            derivation_path: None,
            key_id: None,
            mnemonic: None,
            label: Some("admin".into()),
            context_id: Some(CONTEXT.into()),
        })
        .await
        .expect("create key");
    let acl_before = client.list_acl(None).await.expect("list acl").entries.len();

    let err = cmd_context_reprovision(&client, CONTEXT, Some(key.key_id), None, recipient())
        .await
        .expect_err("the export is refused over REST");
    assert!(err.to_string().contains("keys/export-secret"), "{err}");
    assert_eq!(
        client.list_acl(None).await.expect("list acl").entries.len(),
        acl_before
    );
}
