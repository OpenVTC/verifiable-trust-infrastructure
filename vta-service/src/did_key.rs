use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use chrono::Utc;
use dialoguer::Input;
use zeroize::Zeroizing;

use crate::acl::{AclEntry, Role};
use crate::cli_store::CliStore;
use crate::config::AppConfig;
use crate::contexts::{self, get_context};
use crate::keys;
use crate::keys::seed_store::create_seed_store;
use crate::keys::{KeyOrigin, KeyPurpose, KeyRecord, KeyStatus, KeyType};

pub struct CreateDidKeyArgs {
    pub config_path: Option<PathBuf>,
    pub context: String,
    pub admin: bool,
    pub label: Option<String>,
    /// When set, import the external Ed25519 private key held in this file
    /// (64 hex chars = 32 bytes) as the context's signing key, instead of
    /// deriving a fresh key from the VTA seed. Makes the resulting `did:key`
    /// deterministic in the supplied key material.
    ///
    /// A file rather than a flag value on purpose: an argv-borne secret is
    /// visible in `ps`, shell history, and container/CI process listings.
    pub private_key_file: Option<PathBuf>,
}

pub async fn run_create_did_key(args: CreateDidKeyArgs) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(args.config_path)?;
    let cs = CliStore::open(&config).await?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;

    // The configured seed backend, held by the key engine: this command never
    // sees the seed, only the key it mints or the secret it wraps.
    let engine = keys::engine::KeyEngine::new(std::sync::Arc::from(create_seed_store(&config)?));

    // Resolve context
    let ctx = match get_context(&contexts_ks, &args.context).await? {
        Some(ctx) => ctx,
        None => {
            eprintln!("Context '{}' does not exist.", args.context);
            let name: String = Input::new()
                .with_prompt("Create it with name")
                .default(args.context.clone())
                .interact_text()?;
            let ctx = contexts::create_context(&contexts_ks, &args.context, &name).await?;
            eprintln!("Created context: {} ({})", ctx.id, ctx.base_path);
            ctx
        }
    };

    let label = args.label.as_deref().unwrap_or("did:key");
    // `--admin` mints an administrator's credential; without it the did:key is
    // an identity of its own (VTI-KEY-021).
    let purpose = if args.admin {
        KeyPurpose::AdminCredential
    } else {
        KeyPurpose::DidKeyIdentity
    };

    // Derive (or import) and store the did:key.
    let (did, private_key_multibase) = match args.private_key_file.as_deref() {
        Some(path) => {
            import_ed25519_did_key(&cs, &keys_ks, &engine, &ctx.id, label, purpose, path).await?
        }
        None => {
            let active_seed_id = engine.active_seed_id(&keys_ks).await?;
            engine
                .did_key(
                    &keys_ks,
                    active_seed_id,
                    &ctx.base_path,
                    &ctx.id,
                    label,
                    purpose,
                )
                .await?
        }
    };

    // Optionally create ACL entry
    if args.admin {
        let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;
        let entry = AclEntry::new(did.clone(), Role::Admin, "cli:create-did-key")
            .with_label(args.label.clone())
            .with_contexts(vec![args.context.clone()]);
        // Only while the DID has no entry: one written meanwhile is kept, not
        // replaced by this one.
        if vti_common::acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
            .await?
            .is_err()
        {
            return Err(format!(
                "an ACL entry already exists for {did}; nothing was written — use \
                 `vta acl update` to change it"
            )
            .into());
        }
        eprintln!(
            "ACL entry created: {} (admin, context: {})",
            did, args.context
        );
    }

    // Persist all writes
    cs.persist().await?;

    eprintln!("DID: {did}");

    // When --admin is set, print a credential bundle to stdout
    if args.admin {
        let vta_did = config.vta_did.unwrap_or_default();
        let mut bundle = serde_json::json!({
            "did": did,
            "privateKeyMultibase": private_key_multibase,
            "vtaDid": vta_did,
        });
        if let Some(url) = &config.public_url {
            bundle["vtaUrl"] = serde_json::json!(url);
        }
        let bundle_json = serde_json::to_string(&bundle)?;
        let credential = BASE64.encode(bundle_json.as_bytes());
        eprintln!();
        eprintln!("Credential:");
        println!("{credential}");
    }

    Ok(())
}

/// Read a 32-byte Ed25519 private key from a hex file.
///
/// The file holds 64 hex chars (surrounding whitespace / a trailing newline are
/// tolerated). Both the raw text and the decoded bytes are wrapped in
/// [`Zeroizing`] so neither survives this function — matching the discipline
/// `vta_sdk::protocols::backup_management` applies to the same material.
///
/// Warns (but does not fail) when the file is group- or world-readable: the
/// operator may be mid-pipeline and a hard error would be unhelpful, but a
/// 0644 key file is worth saying out loud.
fn read_private_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o077;
            if mode != 0 {
                eprintln!(
                    "\x1b[1;33mwarning:\x1b[0m {} is readable beyond its owner (mode {:o}) — \
                     private key material should be 0600",
                    path.display(),
                    meta.permissions().mode() & 0o777
                );
            }
        }
    }

    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read --private-key-file {}: {e}", path.display()))?,
    );
    let decoded = Zeroizing::new(
        hex::decode(text.trim())
            .map_err(|e| format!("{} does not contain valid hex: {e}", path.display()))?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "{} must contain 32 bytes (64 hex chars); got {} bytes",
            path.display(),
            decoded.len()
        )
        .into());
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&decoded);
    Ok(key_bytes)
}

/// Store an EXTERNALLY-supplied Ed25519 key as a `did:key` in `context_id`,
/// under key_id = the standard did:key VM (`{did}#{multibase_pubkey}`), so a
/// vault `did-self-issued` entry can reference it and the VTA can load its
/// secret to sign.
///
/// Unlike [`keys::derive_and_store_did_key`] the key material comes from the
/// caller rather than a counter-allocated path off the VTA seed, so the
/// `did:key` is DETERMINISTIC in the supplied bytes — re-runs on a fresh volume
/// reproduce the same DID with no reseed churn. That is the point: it lets a
/// persona DID whose key is held off-box survive a redeploy.
///
/// The secret is encrypted at rest with the VTA seed via
/// [`keys::imported::store_secret`], exactly like any other imported key, and
/// the record is marked [`KeyOrigin::Imported`] with no derivation path.
///
/// Idempotent: `key_id` is derived from the key material, so a re-run finds
/// the record it wrote and leaves it as it is. It never brings a retired key
/// back (VTI-KEY-125; #3268 review): a record already at that id that is not
/// the same active key of this context is refused, as is material a retired,
/// revoked or retiring record holds or a deleted record's tombstone names, and
/// the record is written only where none is (compare-and-set).
async fn import_ed25519_did_key(
    cs: &CliStore,
    keys_ks: &crate::store::KeyspaceHandle,
    engine: &keys::engine::KeyEngine,
    context_id: &str,
    label: &str,
    purpose: KeyPurpose,
    path: &Path,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let key_bytes = read_private_key_file(path)?;

    let (did, key_id, multibase_pubkey) = ed25519_did_key_ids(&key_bytes);
    let private_key_multibase = keys::encode_private_multibase(&KeyType::Ed25519, &*key_bytes);

    // A record already at this id: the same key, active, in this context, is a
    // re-run and is kept as it is; anything else — above all a revoked one — is
    // refused, never overwritten as `active`.
    if let Some(raw) = keys_ks.get_raw(keys::store_key(&key_id)).await? {
        let existing: Option<KeyRecord> = serde_json::from_slice(&raw).ok();
        // In force by the same gate every door asks (status, retirement mark,
        // schedule), not by status alone.
        let in_force = crate::operations::key_custody::key_out_of_force(keys_ks, &key_id)
            .await
            .is_none();
        let same_active = in_force
            && existing.as_ref().is_some_and(|r| {
                r.status == KeyStatus::Active
                    && r.public_key == multibase_pubkey
                    && r.context_id.as_deref() == Some(context_id)
            });
        if !same_active {
            tracing::error!(
                security_alert = true,
                key_id = %key_id,
                "offline did:key import refused: a record of this key that is not active in \
                 this context already exists"
            );
            return Err(format!(
                "{key_id} is already recorded on this VTA and is not an active key of context \
                 `{context_id}` (a retired or revoked key is used for nothing); nothing was \
                 written"
            )
            .into());
        }
        eprintln!("{key_id} is already imported; left as it is");
        return Ok((did, private_key_multibase));
    }
    if let Some(holder) = crate::operations::key_custody::retired_material_holder(
        keys_ks,
        &multibase_pubkey,
        &KeyType::Ed25519,
    )
    .await?
    {
        tracing::error!(
            security_alert = true,
            key_id = %key_id,
            holder = %holder,
            "offline did:key import refused: the key material is retired"
        );
        return Err(format!(
            "this key is key `{holder}`'s, which has been retired, revoked or deleted (or is \
             being retired); a retired key is used for nothing, so it is not imported"
        )
        .into());
    }
    // Nor a key-role identity's active role key, the same rule as
    // `keys/import` (VTI-KEY-071; #3279 re-review, R8).
    if let Some(holder) = crate::operations::dids::role_keys::bound_record_of_material(
        keys_ks,
        &multibase_pubkey,
        &KeyType::Ed25519,
    )
    .await?
    {
        tracing::error!(
            security_alert = true,
            key_id = %key_id,
            holder = %holder.key_id,
            "offline did:key import refused: the key material is a key-role identity's role key"
        );
        return Err(
            "this key is an active role key of a key-role identity held here; a key serves one \
             role of one identity, and its material is reused by no other record (VTI-KEY-071), \
             so it is not imported"
                .into(),
        );
    }

    let now = Utc::now();
    let record = KeyRecord {
        owner: None,
        owner_handle: None,
        exportable: None,
        key_id: key_id.clone(),
        derivation_path: String::new(),
        key_type: KeyType::Ed25519,
        status: KeyStatus::Active,
        public_key: multibase_pubkey.clone(),
        label: Some(label.to_string()),
        context_id: Some(context_id.to_string()),
        seed_id: None,
        origin: KeyOrigin::Imported,
        purpose: Some(purpose),
        created_at: std::time::SystemTime::from(now),
        updated_at: std::time::SystemTime::from(now),
    };
    // The secret before the record that names it: a run that dies between
    // the two leaves an unreferenced secret, never a record with none.
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    engine
        .store_imported_secret(&imported_ks, keys_ks, &key_id, "ed25519", &*key_bytes)
        .await?;
    // Only where no record is: one written since the check above is never
    // overwritten. The secret just stored is this key's own (the id is the
    // material), so it is the same bytes either way.
    let mut batch = vti_common::store::Batch::new();
    batch.require_absent(keys::store_key(&key_id));
    batch.insert(keys::store_key(&key_id), &record)?;
    if !keys_ks.apply_batch(batch).await?.is_applied() {
        return Err(format!(
            "{key_id} was recorded by something else while it was imported; nothing was \
             overwritten — run the command again"
        )
        .into());
    }

    eprintln!("Imported external Ed25519 signing key as {key_id}");
    Ok((did, private_key_multibase))
}

/// Compute the `did:key`, its verification-method id (`{did}#{multibase}`) and
/// the multibase public key for an Ed25519 private key (32-byte seed). The
/// mapping is deterministic and standard (RFC-8032 public key + `did:key`
/// multicodec), so identical key material always yields the identical DID.
fn ed25519_did_key_ids(key_bytes: &[u8; 32]) -> (String, String, String) {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(key_bytes);
    let public_key = signing_key.verifying_key().to_bytes();
    let multibase_pubkey = keys::ed25519_multibase_pubkey(&public_key);
    let did = format!("did:key:{multibase_pubkey}");
    let key_id = format!("{did}#{multibase_pubkey}");
    (did, key_id, multibase_pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_did_key_ids_is_deterministic_and_well_formed() {
        let key = [7u8; 32];
        let (did, key_id, mb) = ed25519_did_key_ids(&key);
        // did:key ed25519 DIDs carry the z6Mk multibase+multicodec prefix.
        assert!(did.starts_with("did:key:z6Mk"), "unexpected did: {did}");
        // The VM id repeats the multibase after '#'.
        assert_eq!(key_id, format!("{did}#{mb}"));
        // Deterministic: the same key yields the same ids. This is the property
        // the whole feature exists for — a redeploy must reproduce the DID.
        let (did2, key_id2, _) = ed25519_did_key_ids(&key);
        assert_eq!(did, did2);
        assert_eq!(key_id, key_id2);
        // A different key yields a different DID.
        let (did_other, _, _) = ed25519_did_key_ids(&[9u8; 32]);
        assert_ne!(did, did_other);
    }

    /// #3268 re-review, S-A (VTI-KEY-125): re-running the offline import of a
    /// `did:key` that has since been revoked is refused and leaves it revoked;
    /// re-running it while it is active is a no-op; and material a deleted
    /// record's tombstone names is not imported under a fresh id.
    #[tokio::test]
    async fn the_offline_did_key_import_never_brings_a_revoked_key_back() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().join("store"),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let cs = CliStore::from_store(store, None).unwrap();
        let keys_ks = cs.keyspace(crate::keyspaces::KEYS).unwrap();
        let engine = keys::engine::KeyEngine::new(std::sync::Arc::new(
            crate::test_support::TestSeedStore(vec![5u8; 64]),
        ));
        let key_file = dir.path().join("key.hex");
        std::fs::write(&key_file, hex::encode([0x21u8; 32])).unwrap();
        let run = || {
            import_ed25519_did_key(
                &cs,
                &keys_ks,
                &engine,
                "ctx",
                "persona",
                KeyPurpose::DidKeyIdentity,
                &key_file,
            )
        };

        run().await.expect("first import");
        let (_, key_id, _) = ed25519_did_key_ids(&[0x21u8; 32]);
        run().await.expect("an active re-run is a no-op");

        let mut r: KeyRecord = keys_ks
            .get(keys::store_key(&key_id))
            .await
            .unwrap()
            .unwrap();
        r.status = KeyStatus::Revoked;
        keys_ks.insert(keys::store_key(&key_id), &r).await.unwrap();
        assert!(
            run().await.is_err(),
            "a revoked did:key is not imported again"
        );
        let after: KeyRecord = keys_ks
            .get(keys::store_key(&key_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.status, KeyStatus::Revoked, "and stays revoked");

        // Deleted with a tombstone: still refused.
        crate::operations::key_custody::delete_key_record(&keys_ks, &key_id)
            .await
            .unwrap();
        assert!(
            run().await.is_err(),
            "a tombstoned did:key is not imported again"
        );
        assert!(
            keys_ks
                .get_raw(keys::store_key(&key_id))
                .await
                .unwrap()
                .is_none()
        );
    }

    /// #3279 re-review, R8 (VTI-KEY-071): the offline `did:key` import of a
    /// key-role identity's active role key is refused, as `keys/import` is.
    #[tokio::test]
    async fn the_offline_did_key_import_refuses_a_role_keys_material() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().join("store"),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let cs = CliStore::from_store(store, None).unwrap();
        let keys_ks = cs.keyspace(crate::keyspaces::KEYS).unwrap();
        let engine = keys::engine::KeyEngine::new(std::sync::Arc::new(
            crate::test_support::TestSeedStore(vec![5u8; 64]),
        ));
        let other_file = dir.path().join("other.hex");
        std::fs::write(&other_file, hex::encode([0x22u8; 32])).unwrap();
        let key_file = dir.path().join("key.hex");
        std::fs::write(&key_file, hex::encode([0x23u8; 32])).unwrap();
        let run = |path: std::path::PathBuf| {
            let (cs, keys_ks, engine) = (&cs, &keys_ks, &engine);
            async move {
                import_ed25519_did_key(
                    cs,
                    keys_ks,
                    engine,
                    "ctx",
                    "persona",
                    KeyPurpose::DidKeyIdentity,
                    &path,
                )
                .await
                .map_err(|e| e.to_string())
            }
        };
        // A record to copy: the role key's, of the material of key 0x23,
        // bound to an identity's role.
        run(other_file).await.expect("an unrelated import");
        let (_, other_id, _) = ed25519_did_key_ids(&[0x22u8; 32]);
        let mut role_key: KeyRecord = keys_ks
            .get(keys::store_key(&other_id))
            .await
            .unwrap()
            .unwrap();
        let (_, _, wanted_mb) = ed25519_did_key_ids(&[0x23u8; 32]);
        role_key.key_id = "did:webvh:example#role-key".into();
        role_key.public_key = wanted_mb;
        keys_ks
            .insert(keys::store_key(&role_key.key_id), &role_key)
            .await
            .unwrap();
        let binding = vta_key_roles::role_keys::RoleBinding {
            key_id: role_key.key_id.clone(),
            did: "did:webvh:example".into(),
            role: "attestation".into(),
            slot: vta_key_roles::role_keys::KeySlot::Current,
            assurance_level: 2,
            export: vta_key_roles::role_keys::ExportPolicy::of(
                vta_sdk::specs::vta::dids::create::v1_4::IdentityKeyRole::Attestation,
                vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
            ),
            preview_id: "pv_role".into(),
            bound_at: 0,
        };
        keys_ks
            .insert(
                format!(
                    "{}{}",
                    crate::operations::dids::role_keys::BINDING_PREFIX,
                    role_key.key_id
                ),
                &binding,
            )
            .await
            .unwrap();
        let refused = run(key_file).await;
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("VTI-KEY-071")),
            "{refused:?}"
        );
        let (_, key_id, _) = ed25519_did_key_ids(&[0x23u8; 32]);
        assert!(
            keys_ks
                .get_raw(keys::store_key(&key_id))
                .await
                .unwrap()
                .is_none(),
            "nothing was written"
        );
    }

    #[test]
    fn read_private_key_file_accepts_64_hex_chars_with_trailing_newline() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key.hex");
        std::fs::write(&path, format!("{}\n", hex::encode([3u8; 32]))).unwrap();

        let key = read_private_key_file(&path).expect("valid key file");
        assert_eq!(*key, [3u8; 32]);
    }

    #[test]
    fn read_private_key_file_rejects_wrong_length_and_bad_hex() {
        let dir = tempfile::TempDir::new().unwrap();

        let short = dir.path().join("short.hex");
        std::fs::write(&short, hex::encode([1u8; 16])).unwrap();
        let err = read_private_key_file(&short).expect_err("16 bytes must be rejected");
        assert!(err.to_string().contains("32 bytes"), "got: {err}");

        let bad = dir.path().join("bad.hex");
        std::fs::write(&bad, "not hex at all").unwrap();
        let err = read_private_key_file(&bad).expect_err("non-hex must be rejected");
        assert!(err.to_string().contains("valid hex"), "got: {err}");

        let missing = dir.path().join("nope.hex");
        let err = read_private_key_file(&missing).expect_err("missing file must be rejected");
        assert!(err.to_string().contains("cannot read"), "got: {err}");
    }
}
