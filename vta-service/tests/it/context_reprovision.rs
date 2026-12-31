//! `pnm contexts reprovision` against a real VTA: the shared
//! `vta_cli_common::commands::contexts::cmd_context_reprovision` driven through
//! the real `VtaClient` and router (`MockVta`).
//!
//! VTI-CLT-001 / VTI-CLT-002: a client mints its own key and the private key
//! never leaves it. By default the recipient's own request key becomes the
//! admin in a bootstrap entry (`claimBy`), and the bundle carries no admin
//! private key; the recipient rotates the entry onto a long-term key of its
//! own with `acl/swap-key` (VTI-CLT-025). With `--mint-admin-key` the CLI mints the key, so the
//! VTA must end up holding no record of it and must never be asked for its
//! secret; only the public `did:key` reaches it, as an admin entry acting in
//! that context.

use vta_cli_common::commands::contexts::{
    PreviousAdmins, REPROVISION_ADMIN_LABEL, ReprovisionAdmin, ReprovisionOptions,
    cmd_context_reprovision,
};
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

/// `--mint-admin-key`.
fn minted() -> ReprovisionOptions {
    let mut opts = ReprovisionOptions::new();
    opts.admin = ReprovisionAdmin::MintLocally;
    opts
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

/// `--mint-admin-key`: the new-admin-key path creates no key record at the VTA and makes no secret
/// export: the only thing it writes is the admin entry for the `did:key` it
/// minted, scoped to the context.
#[tokio::test]
async fn vti_clt_002_reprovision_mints_the_new_admin_key_locally() {
    let (mock, client) = setup().await;
    let keys_before = key_records(&mock).await;
    let acl_before = client.list_acl(None).await.expect("list acl").entries;

    cmd_context_reprovision(&client, CONTEXT, minted(), recipient())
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

    let mut opts = ReprovisionOptions::new();
    opts.admin = ReprovisionAdmin::ExistingKey(Some(key.key_id));
    let err = cmd_context_reprovision(&client, CONTEXT, opts, recipient())
        .await
        .expect_err("the export is refused over REST");
    assert!(err.to_string().contains("keys/export-secret"), "{err}");
    assert_eq!(
        client.list_acl(None).await.expect("list acl").entries.len(),
        acl_before
    );
}

/// A real bootstrap request, as `pnm bootstrap request` makes one: its seed
/// kept under `dir`, and the recipient parsed from its JSON.
fn request_recipient(
    dir: &std::path::Path,
) -> (
    vta_cli_common::sealed_consumer::CreatedRequest,
    SealedRecipient,
) {
    request_recipient_declaring(dir, true)
}

/// [`request_recipient`], declaring (as current pnm does) or not (as an
/// older pnm or a file-only consumer does) that it can take up a grant.
fn request_recipient_declaring(
    dir: &std::path::Path,
    declare: bool,
) -> (
    vta_cli_common::sealed_consumer::CreatedRequest,
    SealedRecipient,
) {
    let accepts: &[&str] = if declare {
        &[vta_sdk::sealed_transfer::ACCEPTS_CONTEXT_ADMIN_GRANT]
    } else {
        &[]
    };
    let created = vta_cli_common::sealed_consumer::create_bootstrap_request_accepting(
        dir,
        None,
        vta_sdk::sealed_transfer::RequestedSuite::V2,
        accepts,
    )
    .expect("bootstrap request");
    let json = serde_json::to_string(&created.request).expect("request json");
    let recipient = SealedRecipient::from_json_str(&json).expect("recipient");
    assert_eq!(recipient.accepts_admin_grant, declare);
    (created, recipient)
}

async fn entry_of(client: &VtaClient, did: &str) -> Option<vta_sdk::client::AclEntryResponse> {
    client
        .list_acl(None)
        .await
        .expect("list acl")
        .entries
        .into_iter()
        .find(|e| e.did == did)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// VTI-CLT-001/002, VTI-CLT-014: by default the recipient's own request key is
/// the admin. Its entry acts in this context alone and is a bootstrap entry
/// whose claim deadline is 24 hours away, with no expiry of its own; nothing
/// is minted or exported at the VTA.
#[tokio::test]
async fn vti_clt_014_default_reprovision_enrols_the_recipient_key_provisionally() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let (created, recipient) = request_recipient(dir.path());
    let keys_before = key_records(&mock).await;

    cmd_context_reprovision(&client, CONTEXT, ReprovisionOptions::new(), recipient)
        .await
        .expect("reprovision");

    let entry = entry_of(&client, &created.request.client_did)
        .await
        .expect("the recipient's request key is enrolled");
    assert_eq!(entry.role, "admin");
    assert_eq!(entry.allowed_contexts, vec![CONTEXT.to_string()]);
    assert_eq!(entry.label.as_deref(), Some(REPROVISION_ADMIN_LABEL));
    assert_eq!(entry.expires_at, None, "no expiry: the rotated key stands");
    let expires = entry
        .claim_by()
        .unwrap()
        .expect("the bootstrap entry has a claim deadline");
    let day = vta_cli_common::commands::contexts::REPROVISION_PROVISIONAL_SECS;
    assert!(expires > now() + day - 120 && expires <= now() + day + 5);

    assert_eq!(key_records(&mock).await, keys_before);
    let actions = audit_actions(&mock).await;
    assert!(
        !actions
            .iter()
            .any(|a| a == "key.create" || a == "key.secret_export"),
        "{actions:?}"
    );
}

/// The default bundle carries no admin private key, and the recipient takes
/// it up with the key it already holds: the bootstrap entry is rotated with
/// `acl/swap-key` (VTI-CLT-025, VTI-CLT-029) onto a long-term key minted on its
/// side, which is permanent, keeps the context and the label, and carries no
/// claim deadline.
#[tokio::test]
async fn vti_clt_025_the_grant_carries_no_private_key_and_is_taken_up_by_rotation() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let (created, recipient) = request_recipient(dir.path());
    let client_did = created.request.client_did.clone();

    cmd_context_reprovision(&client, CONTEXT, ReprovisionOptions::new(), recipient)
        .await
        .expect("reprovision");

    // The bundle the command emitted, made again for the same request (the
    // command writes its armor to stdout).
    let recipient =
        SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap()).unwrap();
    let grant = vta_sdk::context_provision::ContextAdminGrantBundle::new(
        CONTEXT,
        "App",
        mock.vta_did(),
        client_did.clone(),
        now() + 3600,
    )
    .with_vta_url(Some(mock.base_url().to_string()))
    .with_label(Some(REPROVISION_ADMIN_LABEL.to_string()));
    let sealed = vta_cli_common::sealed_producer::seal_context_admin_grant(grant, &recipient)
        .await
        .expect("seal");
    let bundle_path = dir.path().join("bundle.armor");
    std::fs::write(&bundle_path, &sealed.sealed.armored).unwrap();

    let (opened, secret) = vta_cli_common::sealed_consumer::open_armored_bundle_keeping_secret(
        &bundle_path,
        dir.path(),
        Some(&sealed.sealed.digest),
        false,
    )
    .expect("open");

    // No private key: not the request seed, not any admin credential.
    let payload = serde_json::to_string(&opened.payload).unwrap();
    assert!(payload.contains("context_admin_grant"), "{payload}");
    assert!(!payload.contains("privateKeyMultibase"), "{payload}");
    assert!(!payload.contains("credential"), "{payload}");
    let seed = std::fs::read(&secret).unwrap();
    let seed_mb = multibase::encode(multibase::Base::Base58Btc, &seed);
    assert!(!payload.contains(&seed_mb));
    assert!(
        vta_cli_common::sealed_consumer::extract_admin_credential(opened.payload.clone()).is_err(),
        "a grant installs no credential file by itself"
    );

    let verified = vta_cli_common::sealed_consumer::verify_context_admin_grant(
        opened,
        Some(&sealed.sealed.digest),
        None,
        &secret,
    )
    .expect("verify grant");
    let out = dir.path().join("credential.json");
    let successor =
        vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &out, false)
            .await
            .expect("take up");
    assert!(
        !secret.exists(),
        "the request seed is consumed (VTI-CLT-034)"
    );
    assert!(
        verified.pending_successor_did().unwrap().is_none(),
        "the staged long-term key is removed once written"
    );

    assert_ne!(successor, client_did);
    assert!(
        entry_of(&client, &client_did).await.is_none(),
        "the provisional entry is gone"
    );
    let entry = entry_of(&client, &successor)
        .await
        .expect("the long-term key is enrolled");
    assert_eq!(entry.role, "admin");
    assert_eq!(entry.allowed_contexts, vec![CONTEXT.to_string()]);
    assert_eq!(entry.label.as_deref(), Some(REPROVISION_ADMIN_LABEL));
    assert_eq!(entry.expires_at, None, "the successor outlives the grant");
    assert_eq!(entry.claim_by(), Ok(None), "the rotation clears claimBy");

    let written: vta_sdk::credentials::CredentialBundle =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(written.did, successor);
}

/// A grant naming any key but this request's own was not made for it.
#[tokio::test]
async fn a_grant_for_another_key_is_refused() {
    let mock = MockVta::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (created, recipient) = request_recipient(dir.path());
    let grant = vta_sdk::context_provision::ContextAdminGrantBundle::new(
        CONTEXT,
        "App",
        mock.vta_did(),
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        now() + 3600,
    );
    let sealed = vta_cli_common::sealed_producer::seal_context_admin_grant(grant, &recipient)
        .await
        .unwrap();
    let bundle_path = dir.path().join("bundle.armor");
    std::fs::write(&bundle_path, &sealed.sealed.armored).unwrap();
    let (opened, secret) = vta_cli_common::sealed_consumer::open_armored_bundle_keeping_secret(
        &bundle_path,
        dir.path(),
        Some(&sealed.sealed.digest),
        false,
    )
    .unwrap();
    let err = vta_cli_common::sealed_consumer::verify_context_admin_grant(
        opened,
        Some(&sealed.sealed.digest),
        None,
        &secret,
    )
    .expect_err("refused");
    assert!(err.to_string().contains("not made for"), "{err}");
    assert!(secret.exists(), "the request seed is kept on a refusal");
    let _ = created;
}

/// The request key is single-use: enrolling it again is refused with the fix,
/// and nothing is written.
#[tokio::test]
async fn reprovisioning_to_an_enrolled_request_key_says_how_to_fix_it() {
    let (_mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let (created, recipient) = request_recipient(dir.path());
    cmd_context_reprovision(&client, CONTEXT, ReprovisionOptions::new(), recipient)
        .await
        .expect("first");
    let again =
        SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap()).unwrap();
    let err = cmd_context_reprovision(&client, CONTEXT, ReprovisionOptions::new(), again)
        .await
        .expect_err("second enrolment refused");
    let msg = err.to_string();
    // A deleted entry's DID cannot be granted again, so that is no way out.
    assert!(!msg.contains("acl delete"), "{msg}");
    assert!(msg.contains("fresh bootstrap request"), "{msg}");
}

/// Earlier reprovisions' entries for an admin acting in exactly this context
/// are the only ones `--revoke-previous` removes: never the caller, an
/// unrestricted admin, another context's, or an unrelated label.
#[tokio::test]
async fn revoke_previous_removes_only_this_contexts_reprovision_entries() {
    use vta_sdk::client::CreateAclRequest;
    let (mock, client) = setup().await;
    vta_service::contexts::create_context(&mock.ctx.contexts_ks, "other", "Other")
        .await
        .unwrap();
    let did = |n: u8| {
        let pk = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key();
        format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(pk.as_bytes())
        )
    };
    let (earlier, wide, elsewhere, unrelated) = (did(1), did(2), did(3), did(4));
    for req in [
        CreateAclRequest::new(&earlier, "admin")
            .contexts(vec![CONTEXT.into()])
            .label("admin-reprovision: old"),
        CreateAclRequest::new(&wide, "admin").label(REPROVISION_ADMIN_LABEL),
        CreateAclRequest::new(&elsewhere, "admin")
            .contexts(vec!["other".into()])
            .label(REPROVISION_ADMIN_LABEL),
        CreateAclRequest::new(&unrelated, "admin")
            .contexts(vec![CONTEXT.into()])
            .label("ops"),
    ] {
        client.create_acl(req).await.expect("seed entry");
    }
    let caller = client.signer_did().expect("caller").to_string();

    let mut opts = minted();
    opts.previous = PreviousAdmins::Revoke;
    cmd_context_reprovision(&client, CONTEXT, opts, recipient())
        .await
        .expect("reprovision");

    assert!(entry_of(&client, &earlier).await.is_none(), "revoked");
    for kept in [&wide, &elsewhere, &unrelated, &caller] {
        assert!(entry_of(&client, kept).await.is_some(), "{kept} kept");
    }
}

/// Without a flag and without a terminal (as under the test runner), earlier
/// entries are kept: revoking is irreversible.
#[tokio::test]
async fn earlier_entries_are_kept_by_default_without_a_terminal() {
    use vta_sdk::client::CreateAclRequest;
    let (_mock, client) = setup().await;
    let earlier = {
        let pk = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key();
        format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(pk.as_bytes())
        )
    };
    client
        .create_acl(
            CreateAclRequest::new(&earlier, "admin")
                .contexts(vec![CONTEXT.into()])
                .label(REPROVISION_ADMIN_LABEL),
        )
        .await
        .unwrap();

    cmd_context_reprovision(&client, CONTEXT, minted(), recipient())
        .await
        .expect("reprovision");
    assert!(entry_of(&client, &earlier).await.is_some());
}

/// A request that does not declare it can take up a grant (an older pnm, a
/// file-only consumer) gets a minted admin key by default — a permanent entry
/// for a fresh `did:key`, never its request key — and `--grant` refuses it
/// with the fix, writing nothing.
#[tokio::test]
async fn an_undeclared_request_gets_a_minted_key_and_grant_refuses_it() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let (created, recipient) = request_recipient_declaring(dir.path(), false);
    let acl_before = client.list_acl(None).await.unwrap().entries;
    let keys_before = key_records(&mock).await;

    cmd_context_reprovision(&client, CONTEXT, ReprovisionOptions::new(), recipient)
        .await
        .expect("reprovision");
    assert!(
        entry_of(&client, &created.request.client_did)
            .await
            .is_none()
    );
    let acl_after = client.list_acl(None).await.unwrap().entries;
    let added: Vec<_> = acl_after
        .iter()
        .filter(|e| !acl_before.iter().any(|b| b.did == e.did))
        .collect();
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(
        added[0].expires_at, None,
        "a minted key's entry is permanent"
    );
    assert_eq!(added[0].claim_by(), Ok(None));
    assert_eq!(
        key_records(&mock).await,
        keys_before,
        "minted here, not at the VTA"
    );

    let (created, recipient) = request_recipient_declaring(dir.path(), false);
    let mut opts = ReprovisionOptions::new();
    opts.admin = ReprovisionAdmin::RecipientKey;
    let before = client.list_acl(None).await.unwrap().entries.len();
    let err = cmd_context_reprovision(&client, CONTEXT, opts, recipient)
        .await
        .expect_err("--grant needs the declaration");
    assert!(err.to_string().contains("bootstrap request"), "{err}");
    assert_eq!(client.list_acl(None).await.unwrap().entries.len(), before);
    assert!(
        entry_of(&client, &created.request.client_did)
            .await
            .is_none()
    );
}

// ── #3248: a take-up resumes only with the key it minted for this grant ──

/// Reprovision `CONTEXT` for a fresh request under `dir`, with `opts`.
async fn reprovisioned(
    client: &VtaClient,
    dir: &std::path::Path,
    opts: ReprovisionOptions,
) -> vta_cli_common::sealed_consumer::CreatedRequest {
    let (created, recipient) = request_recipient(dir);
    cmd_context_reprovision(client, CONTEXT, opts, recipient)
        .await
        .expect("reprovision");
    created
}

/// The grant bundle `contexts reprovision` emitted for `created`, made again
/// (the command writes its armor to stdout), naming `vta_url` as the place to
/// take it up; opened and verified as `pnm bootstrap open --out` does.
async fn verified_grant(
    mock: &MockVta,
    dir: &std::path::Path,
    created: &vta_cli_common::sealed_consumer::CreatedRequest,
    vta_url: &str,
) -> (
    vta_cli_common::sealed_consumer::VerifiedContextAdminGrant,
    std::path::PathBuf,
) {
    let recipient =
        SealedRecipient::from_json_str(&serde_json::to_string(&created.request).unwrap()).unwrap();
    let grant = vta_sdk::context_provision::ContextAdminGrantBundle::new(
        CONTEXT,
        "App",
        mock.vta_did(),
        created.request.client_did.clone(),
        now() + 3600,
    )
    .with_vta_url(Some(vta_url.to_string()))
    .with_label(Some(REPROVISION_ADMIN_LABEL.to_string()));
    let sealed = vta_cli_common::sealed_producer::seal_context_admin_grant(grant, &recipient)
        .await
        .expect("seal");
    let bundle_path = dir.join(format!("bundle-{}.armor", now_nanos()));
    std::fs::write(&bundle_path, &sealed.sealed.armored).unwrap();
    let (opened, secret) = vta_cli_common::sealed_consumer::open_armored_bundle_keeping_secret(
        &bundle_path,
        dir,
        Some(&sealed.sealed.digest),
        false,
    )
    .expect("open");
    let verified = vta_cli_common::sealed_consumer::verify_context_admin_grant(
        opened,
        Some(&sealed.sealed.digest),
        None,
        &secret,
    )
    .expect("verify grant");
    (verified, secret)
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// Take up `created`'s grant into a new credential file under `dir`; returns
/// the long-term DID and the file.
async fn taken_up(
    mock: &MockVta,
    dir: &std::path::Path,
    created: &vta_cli_common::sealed_consumer::CreatedRequest,
) -> (String, std::path::PathBuf) {
    let (verified, _) = verified_grant(mock, dir, created, mock.base_url()).await;
    let out = dir.join("first-credential.json");
    let did = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &out, false)
        .await
        .expect("take up");
    (did, out)
}

/// A URL nothing listens on: a take-up against it fails before the commit,
/// as one does when the VTA is stopped.
fn dead_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

/// #3248, VTI-CLT-035 (the issue's first and second rows): a take-up
/// interrupted before the commit keeps the request seed and the long-term key
/// it minted — in the secret store, not in `--out`, which is not written — and
/// the retry resumes with that same key.
#[tokio::test]
async fn vti_clt_035_an_interrupted_take_up_resumes_with_the_key_it_minted() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let created = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let request_did = created.request.client_did.clone();
    let out = dir.path().join("credential.json");

    let (stopped, secret) = verified_grant(&mock, dir.path(), &created, &dead_url()).await;
    let err = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&stopped, &out, false)
        .await
        .expect_err("the VTA is not there");
    assert!(
        err.to_string().contains("Run the same command again"),
        "{err}"
    );
    assert!(secret.exists(), "the request seed is kept on a failure");
    assert!(!out.exists(), "--out is written only after the take-up");
    let pending = stopped
        .pending_successor_did()
        .unwrap()
        .expect("the minted key is kept for the retry");
    assert!(
        entry_of(&client, &request_did).await.is_some(),
        "nothing was committed"
    );

    let (verified, _) = verified_grant(&mock, dir.path(), &created, mock.base_url()).await;
    let did = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &out, false)
        .await
        .expect("the retry completes");
    assert_eq!(did, pending, "the retry resumes with the same key");
    assert!(entry_of(&client, &request_did).await.is_none());
    assert!(entry_of(&client, &did).await.is_some());
    let written: vta_sdk::credentials::CredentialBundle =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(written.did, did);
    assert!(!secret.exists());
    assert!(verified.pending_successor_did().unwrap().is_none());
}

/// #3248, VTI-CLT-033: a take-up that committed but could not write `--out`
/// says the grant was taken up and by which key, keeps that key and the
/// request seed, and a retry to a writable path writes that same key.
#[tokio::test]
async fn vti_clt_033_a_take_up_that_committed_but_could_not_write_resumes() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let created = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let request_did = created.request.client_did.clone();

    let (verified, secret) = verified_grant(&mock, dir.path(), &created, mock.base_url()).await;
    let unwritable = dir.path().join("no-such-dir").join("credential.json");
    let err =
        vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &unwritable, false)
            .await
            .expect_err("the credential cannot be written");
    let pending = verified.pending_successor_did().unwrap().expect("key kept");
    assert!(err.to_string().contains("was taken up"), "{err}");
    assert!(err.to_string().contains(&pending), "{err}");
    assert!(secret.exists(), "the request seed is kept until success");
    assert!(entry_of(&client, &request_did).await.is_none());
    assert!(entry_of(&client, &pending).await.is_some());

    let out = dir.path().join("credential.json");
    let did = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &out, false)
        .await
        .expect("the retry writes the credential");
    assert_eq!(did, pending);
    let written: vta_sdk::credentials::CredentialBundle =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(written.did, did);
    assert!(!secret.exists());
}

/// #3248 (the issue's third row): `--out` holds a credential from an earlier
/// provisioning whose key is still an admin. The take-up refuses before
/// sending anything: the file is unchanged, the provisional entry and the
/// request seed are kept, and no success is reported.
#[tokio::test]
async fn a_live_admin_credential_at_out_is_refused_and_nothing_is_sent() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let first = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let (old_admin, file) = taken_up(&mock, dir.path(), &first).await;
    let before = std::fs::read(&file).unwrap();

    let second = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let (verified, secret) = verified_grant(&mock, dir.path(), &second, mock.base_url()).await;
    let err = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &file, false)
        .await
        .expect_err("an existing --out is refused");
    let msg = err.to_string();
    assert!(msg.contains("already exists"), "{msg}");
    assert!(msg.contains("--force"), "{msg}");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "the file is untouched"
    );
    assert!(secret.exists(), "the request seed is kept");
    assert!(
        verified.pending_successor_did().unwrap().is_none(),
        "nothing was minted"
    );
    assert!(
        entry_of(&client, &second.request.client_did)
            .await
            .is_some_and(|e| e.claim_by().is_ok_and(|c| c.is_some())),
        "the provisional entry is untouched"
    );
    assert!(entry_of(&client, &old_admin).await.is_some());
}

/// #3248 (the issue's last row): `--out` holds a credential whose key was
/// revoked by `--revoke-previous`. The take-up never rolls the grant over to
/// that key: without `--force` it refuses; with `--force` it mints a fresh
/// key, replaces the file, and the revocation stands.
#[tokio::test]
async fn a_revoked_credential_at_out_is_never_reenrolled() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let first = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let (revoked, file) = taken_up(&mock, dir.path(), &first).await;

    let mut opts = ReprovisionOptions::new();
    opts.previous = PreviousAdmins::Revoke;
    let second = reprovisioned(&client, dir.path(), opts).await;
    assert!(
        entry_of(&client, &revoked).await.is_none(),
        "--revoke-previous removed the earlier admin"
    );
    let request_did = second.request.client_did.clone();
    let (verified, secret) = verified_grant(&mock, dir.path(), &second, mock.base_url()).await;

    let err = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &file, false)
        .await
        .expect_err("refused without --force");
    assert!(err.to_string().contains("already exists"), "{err}");
    assert!(entry_of(&client, &revoked).await.is_none());
    assert!(entry_of(&client, &request_did).await.is_some());
    assert!(secret.exists());

    let did = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &file, true)
        .await
        .expect("--force takes the grant up with a fresh key");
    assert_ne!(did, revoked, "never the file's key");
    assert!(
        entry_of(&client, &revoked).await.is_none(),
        "the revocation stands"
    );
    assert!(entry_of(&client, &request_did).await.is_none());
    let entry = entry_of(&client, &did).await.expect("the fresh key");
    assert_eq!(entry.role, "admin");
    assert_eq!(entry.allowed_contexts, vec![CONTEXT.to_string()]);
    let written: vta_sdk::credentials::CredentialBundle =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written.did, did, "--force replaced the file");
    assert!(!secret.exists());
}

/// #3248: `--force` over a live admin's credential also mints a fresh key, and
/// the earlier admin keeps its own entry.
#[tokio::test]
async fn force_over_a_live_admin_credential_mints_a_fresh_key() {
    let (mock, client) = setup().await;
    let dir = tempfile::tempdir().unwrap();
    let first = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let (old_admin, file) = taken_up(&mock, dir.path(), &first).await;

    let second = reprovisioned(&client, dir.path(), ReprovisionOptions::new()).await;
    let (verified, _) = verified_grant(&mock, dir.path(), &second, mock.base_url()).await;
    let did = vta_cli_common::sealed_consumer::take_up_context_admin_grant(&verified, &file, true)
        .await
        .expect("take up");
    assert_ne!(did, old_admin);
    assert!(
        entry_of(&client, &second.request.client_did)
            .await
            .is_none()
    );
    assert!(entry_of(&client, &did).await.is_some());
    assert!(entry_of(&client, &old_admin).await.is_some());
}
