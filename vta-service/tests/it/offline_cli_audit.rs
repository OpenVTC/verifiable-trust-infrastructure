//! The offline CLI writes authority without an authenticated caller, so what it
//! writes must be visible in the audit log (VTI-AUD-001, and the offline-writer
//! note after VTI-ACL-058). Driven as an operator drives it: the real `vta`
//! binary, a real config file, a real fjall store.

use std::path::Path;
use std::process::Command;

use vti_common::config::StoreConfig;
use vti_common::store::Store;

const GATEWAY: &str = "did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn";

/// The test VTA's seed, inlined (`[secrets] seed`): a VTA's store is always
/// encrypted (D8), so the offline CLI derives its storage key from this.
const SEED: [u8; 64] = [0x42; 64];

fn seed_hex() -> String {
    SEED.iter().map(|b| format!("{b:02x}")).collect()
}

/// The storage key the `vta` binary derives from [`SEED`] (default salt).
fn storage_key() -> [u8; 32] {
    *vta_service::hardened_bootstrap::derive_storage_key(&SEED, "vta-storage-v1")
}

fn write_config(dir: &Path) -> std::path::PathBuf {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"vta_did = "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD"

[server]
port = 8080

[store]
data_dir = "{}"

[auth]
jwt_signing_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[secrets]
seed = "{}"
"#,
            data_dir.display(),
            seed_hex()
        ),
    )
    .expect("write config");
    config_path
}

fn vta(config: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vta"))
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("run vta");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// Every audit row as `(action, actor, resource, outcome, channel)`.
async fn audit_rows(dir: &Path) -> Vec<(String, String, String, String, String)> {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let ks = store
        .keyspace(vta_keyspaces::AUDIT)
        .expect("audit ks")
        .with_encryption(storage_key());
    let mut rows = Vec::new();
    for (key, value) in ks.prefix_iter_raw("log:").await.expect("scan") {
        if String::from_utf8_lossy(&key).contains("chain") {
            continue;
        }
        // Chained, as the daemon writes: an envelope whose actor and DID
        // resource travel in its hashed members.
        let env: vta_audit::VtaAuditEnvelope = serde_json::from_slice(&value)
            .unwrap_or_else(|e| panic!("an audit row that is not an envelope ({e})"));
        let vta_audit::VtaAuditEvent::VtaOperation(op) = env.event else {
            continue;
        };
        rows.push((
            op.action,
            env.actor_did_plain.unwrap_or_default(),
            op.resource.or(env.target_did_plain).unwrap_or_default(),
            op.outcome,
            op.channel.unwrap_or_default(),
        ));
    }
    rows
}

#[tokio::test]
async fn offline_context_and_acl_writes_leave_audit_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());

    let (ok, out) = vta(&config, &["contexts", "create", "--id", "gateway"]);
    assert!(ok, "contexts create failed: {out}");
    let (ok, out) = vta(
        &config,
        &[
            "acl",
            "create",
            "--did",
            GATEWAY,
            "--role",
            "initiator",
            "--contexts",
            "gateway",
            "--capabilities",
            "context-create,key-mint,sign-jws,sign-document",
        ],
    );
    assert!(ok, "acl create failed: {out}");

    let rows = audit_rows(dir.path()).await;
    let find = |action: &str, resource: &str| {
        rows.iter()
            .find(|r| r.0 == action && r.2 == resource)
            .unwrap_or_else(|| panic!("no `{action}` row for {resource}: {rows:?}"))
    };
    let created = find("acl.create", GATEWAY);
    assert_eq!(
        created.1, "vta-cli (break-glass)",
        "the actor names the surface"
    );
    assert_eq!(created.3, "success");
    assert_eq!(created.4, "vta-cli");
    find("context.create", "gateway");
    assert_chain_verifies(dir.path()).await;
}

/// The rows are chained, as the daemon's are: an unchained row after the chain
/// opened is a finding to `audit/verify`, so a break-glass write must not
/// look like tampering (VTI-AUD-004).
async fn assert_chain_verifies(dir: &Path) {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let ks = store
        .keyspace(vta_keyspaces::AUDIT)
        .expect("audit ks")
        .with_encryption(storage_key());
    let report = vta_service::operations::audit::verify_audit_chain(&ks)
        .await
        .expect("verify");
    assert!(report.verified, "{report:?}");
    assert_eq!(report.unparseable_skipped, 0, "{report:?}");
    assert_eq!(report.legacy_skipped, 0, "{report:?}");
}

/// The admin grant is checked before anything is written: a bad `--admin-did`
/// refuses the command and leaves no context behind, audited or not.
#[tokio::test]
async fn a_bad_admin_grant_creates_no_context() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());

    for flags in [
        &["--admin-did", "notadid"][..],
        &["--admin-did", GATEWAY, "--admin-handoff"][..],
    ] {
        let mut args = vec!["contexts", "create", "--id", "gateway"];
        args.extend_from_slice(flags);
        let (ok, out) = vta(&config, &args);
        assert!(!ok, "{flags:?} must be refused: {out}");
    }
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "gateway"]);
    assert!(ok, "the id is still free: {out}");
    let actions: Vec<String> = audit_rows(dir.path())
        .await
        .into_iter()
        .map(|r| r.0)
        .filter(|a| a != "audit.key.created")
        .collect();
    assert_eq!(actions, ["context.create"], "one context, created once");
}

#[tokio::test]
async fn offline_acl_update_and_delete_leave_audit_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());

    let (ok, out) = vta(&config, &["contexts", "create", "--id", "gateway"]);
    assert!(ok, "contexts create failed: {out}");
    let (ok, out) = vta(
        &config,
        &[
            "acl",
            "create",
            "--did",
            GATEWAY,
            "--role",
            "initiator",
            "--contexts",
            "gateway",
        ],
    );
    assert!(ok, "acl create failed: {out}");
    let (ok, out) = vta(&config, &["acl", "update", GATEWAY, "--label", "renamed"]);
    assert!(ok, "acl update failed: {out}");
    let (ok, out) = vta(&config, &["acl", "delete", GATEWAY, "--yes"]);
    assert!(ok, "acl delete failed: {out}");

    let actions: Vec<String> = audit_rows(dir.path())
        .await
        .into_iter()
        .map(|r| r.0)
        .collect();
    for expected in ["acl.create", "acl.update", "acl.delete"] {
        assert!(
            actions.iter().any(|a| a == expected),
            "missing {expected}: {actions:?}"
        );
    }
}

#[tokio::test]
async fn a_refused_offline_write_leaves_no_audit_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());

    let (ok, _) = vta(
        &config,
        &[
            "acl",
            "create",
            "--did",
            GATEWAY,
            "--role",
            "initiator",
            "--capabilities",
            "no-such-capability",
        ],
    );
    assert!(!ok, "an unknown capability must be refused");
    assert!(
        audit_rows(dir.path()).await.is_empty(),
        "nothing was written, so nothing is audited"
    );
}

/// How many key records the offline store holds.
async fn key_record_count(dir: &Path) -> usize {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    store
        .keyspace(vta_keyspaces::KEYS)
        .expect("keys ks")
        .with_encryption(storage_key())
        .prefix_iter_raw("key:")
        .await
        .expect("scan keys")
        .len()
}

/// VTI-CLT-001 / VTI-CLT-002 on the offline path: `vta contexts reprovision
/// --mint-admin-key` mints the admin key in the command, not in the
/// keystore. No key record is written and no secret export is audited; the
/// only write is the admin entry for the minted `did:key`, scoped to the
/// context, and the private key leaves only inside the sealed bundle, which
/// opens to a credential for exactly that `did:key`.
#[tokio::test]
async fn vti_clt_002_offline_reprovision_mints_the_new_admin_key_locally() {
    use vta_cli_common::sealed_consumer::{create_bootstrap_request, open_armored_bundle};
    use vta_sdk::sealed_transfer::SealedPayloadV1;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "app"]);
    assert!(ok, "contexts create failed: {out}");
    let keys_before = key_record_count(dir.path()).await;

    let consumer_dir = dir.path().join("consumer");
    let request = create_bootstrap_request(&consumer_dir, None).expect("bootstrap request");
    let request_path = dir.path().join("request.json");
    std::fs::write(
        &request_path,
        serde_json::to_string(&request.request).expect("request json"),
    )
    .expect("write request");
    let bundle_path = dir.path().join("bundle.armor");

    let (ok, out) = vta(
        &config,
        &[
            "contexts",
            "reprovision",
            "--id",
            "app",
            "--recipient",
            request_path.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
            "--mint-admin-key",
        ],
    );
    assert!(ok, "contexts reprovision failed: {out}");

    assert_eq!(
        key_record_count(dir.path()).await,
        keys_before,
        "the new admin key must not become a keystore record (VTI-CLT-002)"
    );
    let rows = audit_rows(dir.path()).await;
    assert!(
        !rows
            .iter()
            .any(|r| r.0 == "key.create" || r.0 == "key.secret_export"),
        "no key created or exported for the admin credential: {rows:?}"
    );

    let armored = std::fs::read_to_string(&bundle_path).expect("bundle");
    let digest = vta_sdk::sealed_transfer::bundle_digest(
        &vta_sdk::sealed_transfer::armor::decode(&armored).expect("armor")[0],
    );
    let opened =
        open_armored_bundle(&bundle_path, &consumer_dir, Some(&digest), false).expect("open");
    let SealedPayloadV1::ContextProvision(bundle) = opened.payload else {
        panic!("a context provision bundle");
    };
    let credential = bundle.credential;
    assert_eq!(credential.did, bundle.admin_did);
    assert!(
        !armored.contains(&credential.private_key_multibase)
            && !out.contains(&credential.private_key_multibase),
        "the private key is never written or printed in cleartext"
    );
    let (_, derived) = vta_sdk::credentials::CredentialBundle::from_ed25519_seed_multibase(
        &credential.private_key_multibase,
        &credential.vta_did,
        None,
    )
    .expect("an Ed25519 seed");
    assert_eq!(
        derived, credential.did,
        "the key in the bundle is the registered key"
    );

    let created = rows
        .iter()
        .find(|r| r.0 == "acl.create" && r.2 == credential.did)
        .unwrap_or_else(|| panic!("no acl.create row for {}: {rows:?}", credential.did));
    assert_eq!(created.3, "success");

    let store = Store::open(&StoreConfig {
        data_dir: dir.path().join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let acl = store
        .keyspace(vta_keyspaces::ACL)
        .expect("acl ks")
        .with_encryption(storage_key());
    let entry = vta_service::acl::get_acl_entry(&acl, &credential.did)
        .await
        .expect("read acl")
        .expect("the minted did:key is registered");
    assert_eq!(entry.role, vta_service::acl::Role::Admin);
    assert_eq!(entry.allowed_contexts, vec!["app".to_string()]);
    assert_eq!(
        entry.label.as_deref(),
        Some(vta_cli_common::commands::contexts::REPROVISION_ADMIN_LABEL)
    );
    drop(acl);
    drop(store);
    assert_chain_verifies(dir.path()).await;
}

/// A bootstrap request written where `vta --recipient` reads it.
fn offline_request(
    dir: &Path,
    name: &str,
    declare: bool,
) -> (
    vta_cli_common::sealed_consumer::CreatedRequest,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let consumer_dir = dir.join(format!("consumer-{name}"));
    let accepts: &[&str] = if declare {
        &[vta_sdk::sealed_transfer::ACCEPTS_CONTEXT_ADMIN_GRANT]
    } else {
        &[]
    };
    let request = vta_cli_common::sealed_consumer::create_bootstrap_request_accepting(
        &consumer_dir,
        None,
        vta_sdk::sealed_transfer::RequestedSuite::V2,
        accepts,
    )
    .expect("bootstrap request");
    let request_path = dir.join(format!("request-{name}.json"));
    std::fs::write(
        &request_path,
        serde_json::to_string(&request.request).expect("request json"),
    )
    .expect("write request");
    (request, request_path, consumer_dir)
}

async fn offline_acl_entry(dir: &Path, did: &str) -> Option<vta_service::acl::AclEntry> {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let acl = store
        .keyspace(vta_keyspaces::ACL)
        .expect("acl ks")
        .with_encryption(storage_key());
    vta_service::acl::get_acl_entry(&acl, did)
        .await
        .expect("read acl")
}

/// VTI-CLT-001/002, VTI-CLT-014, VTI-ACL-054 offline: by default the
/// recipient's request key is enrolled, provisionally and as a hand-off, and
/// the bundle is a `ContextAdminGrant` with no admin private key in it.
#[tokio::test]
async fn vti_clt_014_offline_default_reprovision_enrols_the_recipient_key() {
    use vta_cli_common::sealed_consumer::open_armored_bundle;
    use vta_sdk::sealed_transfer::SealedPayloadV1;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "app"]);
    assert!(ok, "contexts create failed: {out}");
    let keys_before = key_record_count(dir.path()).await;
    let (request, request_path, consumer_dir) = offline_request(dir.path(), "a", true);
    let client_did = request.request.client_did.clone();
    let bundle_path = dir.path().join("bundle.armor");

    let (ok, out) = vta(
        &config,
        &[
            "contexts",
            "reprovision",
            "--id",
            "app",
            "--recipient",
            request_path.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
            "--admin-expires",
            "2h",
        ],
    );
    assert!(ok, "contexts reprovision failed: {out}");
    assert!(
        out.contains("VTI-CLT-015"),
        "the operator is told to confirm: {out}"
    );
    assert_eq!(key_record_count(dir.path()).await, keys_before);

    let entry = offline_acl_entry(dir.path(), &client_did)
        .await
        .expect("the request key is enrolled");
    assert_eq!(entry.role, vta_service::acl::Role::Admin);
    assert_eq!(entry.allowed_contexts, vec!["app".to_string()]);
    assert!(entry.handoff.is_some(), "a hand-off (VTI-ACL-054)");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires = entry.expires_at.expect("provisional (VTI-CLT-014)");
    assert!(expires > now + 7000 && expires <= now + 7205, "{expires}");

    let armored = std::fs::read_to_string(&bundle_path).expect("bundle");
    let digest = vta_sdk::sealed_transfer::bundle_digest(
        &vta_sdk::sealed_transfer::armor::decode(&armored).expect("armor")[0],
    );
    let opened =
        open_armored_bundle(&bundle_path, &consumer_dir, Some(&digest), false).expect("open");
    let payload = serde_json::to_string(&opened.payload).unwrap();
    assert!(!payload.contains("privateKeyMultibase"), "{payload}");
    let SealedPayloadV1::ContextAdminGrant(grant) = opened.payload else {
        panic!("a context admin grant");
    };
    assert_eq!(grant.admin_did, client_did);
    assert_eq!(grant.expires_at, expires);

    let rows = audit_rows(dir.path()).await;
    assert!(
        rows.iter()
            .any(|r| r.0 == "acl.create" && r.2 == client_did && r.3 == "success"),
        "{rows:?}"
    );
    assert_chain_verifies(dir.path()).await;
}

/// Offline `--revoke-previous`: the entry an earlier reprovision of this
/// context created is deleted, audited as `acl.delete`; the new one stays.
#[tokio::test]
async fn offline_reprovision_revokes_the_previous_reprovision_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "app"]);
    assert!(ok, "contexts create failed: {out}");

    let mut dids = Vec::new();
    for (name, extra) in [("a", None), ("b", Some("--revoke-previous"))] {
        let (request, request_path, _) = offline_request(dir.path(), name, true);
        let bundle_path = dir.path().join(format!("bundle-{name}.armor"));
        let mut args = vec![
            "contexts",
            "reprovision",
            "--id",
            "app",
            "--recipient",
            request_path.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ];
        args.extend(extra);
        let (ok, out) = vta(&config, &args);
        assert!(ok, "contexts reprovision {name} failed: {out}");
        dids.push(request.request.client_did.clone());
    }

    assert!(
        offline_acl_entry(dir.path(), &dids[0]).await.is_none(),
        "the earlier reprovision's entry is revoked"
    );
    assert!(offline_acl_entry(dir.path(), &dids[1]).await.is_some());
    let rows = audit_rows(dir.path()).await;
    assert!(
        rows.iter().any(|r| r.0 == "acl.delete" && r.2 == dids[0]),
        "{rows:?}"
    );
    assert_chain_verifies(dir.path()).await;
}

/// The bundle a request gets is what it said it can take up: an undeclared
/// request (an older pnm, mediator setup, a trust registry) gets a
/// `ContextProvision` carrying a minted admin key it can install; a declared
/// one gets the `ContextAdminGrant`, with no admin key. `--grant` refuses an
/// undeclared request and writes nothing.
#[tokio::test]
async fn an_undeclared_request_gets_a_context_provision_and_a_declared_one_the_grant() {
    use vta_cli_common::sealed_consumer::open_armored_bundle;
    use vta_sdk::sealed_transfer::SealedPayloadV1;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path());
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "app"]);
    assert!(ok, "contexts create failed: {out}");

    let mut payloads = Vec::new();
    for (name, declare) in [("old", false), ("new", true)] {
        let (request, request_path, consumer_dir) = offline_request(dir.path(), name, declare);
        let bundle_path = dir.path().join(format!("bundle-{name}.armor"));
        let (ok, out) = vta(
            &config,
            &[
                "contexts",
                "reprovision",
                "--id",
                "app",
                "--recipient",
                request_path.to_str().unwrap(),
                "--out",
                bundle_path.to_str().unwrap(),
                "--keep-previous",
            ],
        );
        assert!(ok, "contexts reprovision {name} failed: {out}");
        if !declare {
            assert!(out.contains("--grant"), "the fallback is said: {out}");
        }
        let armored = std::fs::read_to_string(&bundle_path).expect("bundle");
        let digest = vta_sdk::sealed_transfer::bundle_digest(
            &vta_sdk::sealed_transfer::armor::decode(&armored).expect("armor")[0],
        );
        let opened =
            open_armored_bundle(&bundle_path, &consumer_dir, Some(&digest), false).expect("open");
        payloads.push((request.request.client_did.clone(), opened.payload));
    }

    let (old_did, old) = &payloads[0];
    let SealedPayloadV1::ContextProvision(bundle) = old else {
        panic!("an undeclared request gets a ContextProvision");
    };
    assert_ne!(
        &bundle.admin_did, old_did,
        "a minted key, not the request key"
    );
    assert_eq!(bundle.credential.did, bundle.admin_did);
    assert!(offline_acl_entry(dir.path(), old_did).await.is_none());

    let (new_did, new) = &payloads[1];
    let SealedPayloadV1::ContextAdminGrant(grant) = new else {
        panic!("a declared request gets the grant");
    };
    assert_eq!(&grant.admin_did, new_did);
    assert!(
        !serde_json::to_string(new)
            .unwrap()
            .contains("privateKeyMultibase")
    );

    let (request, request_path, _) = offline_request(dir.path(), "refused", false);
    let (ok, out) = vta(
        &config,
        &[
            "contexts",
            "reprovision",
            "--id",
            "app",
            "--recipient",
            request_path.to_str().unwrap(),
            "--grant",
        ],
    );
    assert!(!ok, "--grant refuses: {out}");
    assert!(out.contains("bootstrap request"), "{out}");
    assert!(
        offline_acl_entry(dir.path(), &request.request.client_did)
            .await
            .is_none()
    );
}
