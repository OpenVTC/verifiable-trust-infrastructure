//! Key records: create, import, read, list, rename, revoke, and the lookups by
//! public key.

use super::*;

/// Key records one page of a `keys/list` scan reads from the store (#2627).
pub(super) const LIST_SCAN_PAGE: usize = 256;

pub struct CreateKeyParams {
    pub key_type: KeyType,
    /// Mint a **non-extractable internal key** instead of a BIP-32 derived one.
    ///
    /// The key is generated from the system CSPRNG, has no derivation path,
    /// and **cannot be recovered by any means** — not from the mnemonic, not
    /// from a backup. Losing it loses every signature it was the sole authority
    /// for, permanently. Callers must surface that to an operator before
    /// setting this; the CLI requires an explicit confirmation.
    pub internal: bool,
    pub derivation_path: Option<String>,
    pub key_id: Option<String>,
    pub mnemonic: Option<String>,
    pub label: Option<String>,
    pub context_id: Option<String>,
    /// The owner namespace the key is created in (`keys/_shared/0.2`
    /// CONVENTIONS §6.2, VTI-B084): the handle of the **authenticated** caller,
    /// from `vta_keys::owner::ensure_handle`. The key is stored at
    /// `<handle>/<name>` and `keys:alreadyExists` answers only a name taken in
    /// that namespace. `None` creates in the VTA's own namespace under the bare
    /// name, as every path that mints a key on the VTA's own account does.
    pub owner_handle: Option<String>,
}

pub struct ListKeysParams {
    /// The previous page's `nextCursor`.
    pub cursor: Option<String>,
    pub limit: Option<u64>,
    pub status: Option<KeyStatus>,
    pub context_id: Option<String>,
    /// `keys/list/0.3`: only keys in this owner namespace (a handle).
    pub owner_handle: Option<String>,
}

/// Where a key named `name` is stored, and whether that name is already taken
/// in its namespace. With an owner handle, the namespaced slot — taken if it
/// or the owner's legacy bare slot holds a key; without one, the bare name.
async fn claim_slot(
    keys_ks: &KeyspaceHandle,
    owner_handle: Option<&str>,
    name: &str,
) -> Result<(String, bool), AppError> {
    match owner_handle {
        Some(handle) => Ok((
            vta_keys::owner::storage_id(handle, name),
            vta_keys::owner::name_taken(keys_ks, handle, name).await?,
        )),
        None => Ok((
            name.to_string(),
            keys_ks.get_raw(keys::store_key(name)).await?.is_some(),
        )),
    }
}

/// Mint a non-extractable internal key.
///
/// Split out of [`create_key`] rather than branched inline because the two
/// share almost nothing: this path loads no seed, builds no BIP-32 root, and
/// records no derivation path. Every one of those absences is deliberate — a
/// derivation path would be a reconstruction route, and the origin's whole
/// value is that none exists.
#[allow(clippy::too_many_arguments)]
pub(super) async fn create_internal_key(
    keys_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    params: CreateKeyParams,
    context_id: Option<String>,
    channel: &str,
) -> Result<CreateKeyResultBody, AppError> {
    let key_id = params.key_id.clone().ok_or_else(|| {
        AppError::Validation(
            "an internal key needs an explicit key_id: it has no derivation path to \
             name it after"
                .into(),
        )
    })?;

    let name = key_id;
    let (key_id, taken) = claim_slot(keys_ks, params.owner_handle.as_deref(), &name).await?;
    // A cheap early refusal, so a taken id does not mint a secret first. Not the
    // guard: the conditional writes below are (VTI-B083).
    if taken {
        return Err(AppError::Conflict(format!("key `{name}` already exists")));
    }

    let key_type = params.key_type.clone();
    let label = params.label.clone();
    let public = vta_keys::internal::generate(internal_ks, &key_id, key_type.clone()).await?;
    let public_key = encode_public_multibase(&key_type, &public);

    let now = crate::clock::now();
    let record = KeyRecord {
        owner: None,
        owner_handle: params.owner_handle.clone(),
        key_id: key_id.clone(),
        // Deliberately not a BIP-32 path. It names the origin instead, so a
        // reader of the record cannot mistake it for something re-derivable.
        derivation_path: "internal".to_string(),
        key_type: key_type.clone(),
        status: KeyStatus::Active,
        public_key: public_key.clone(),
        label: label.clone(),
        context_id: context_id.clone(),
        exportable: None,
        // No seed is involved, so there is no seed generation to pin to.
        seed_id: None,
        origin: keys::KeyOrigin::Internal,
        purpose: Some(vta_sdk::keys::KeyPurpose::FreeStanding),
        created_at: now,
        updated_at: now,
    };
    // Conditional, as the derived path's write is: a plain insert let a
    // concurrent create of the same id overwrite this record (VTI-B083). The
    // secret's own insert is conditional too, so a racer that got this far
    // holds the only secret stored under the id — and if a derived key took the
    // record id meanwhile, that secret is this call's alone to discard.
    if !keys_ks
        .insert_if_absent(keys::store_key(&key_id), &record)
        .await?
    {
        if let Err(e) = vta_keys::internal::delete(internal_ks, &key_id).await {
            tracing::warn!(key_id = %key_id, error = %e, "could not discard an internal secret whose record lost a create race");
        }
        return Err(AppError::Conflict(format!("key `{name}` already exists")));
    }

    audit::record_best_effort(
        audit,
        "key.create.internal",
        &auth.did,
        Some(&key_id),
        "success",
        Some(channel),
        context_id.as_deref(),
    )
    .await;

    Ok(CreateKeyResultBody {
        key_id,
        owner: None,
        key_type,
        derivation_path: "internal".to_string(),
        public_key,
        status: KeyStatus::Active,
        label,
        origin: keys::KeyOrigin::Internal,
        created_at: now,
    })
}

pub async fn create_key(
    keys_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    params: CreateKeyParams,
    channel: &str,
) -> Result<CreateKeyResultBody, AppError> {
    // `KeyMint` decides *whether* (Keyring VTI-23); the context resolution
    // below decides *where*. First, so a refused caller learns nothing about
    // which contexts or key ids exist.
    ensure_may_mint_key(acl_ks, auth, "keys/create").await?;

    // Caller-supplied key_ids must stay in the plain-identifier class.
    // VM-shaped ids (`did:...#key-0`) are minted by internal paths only
    // — an API caller who could take one would shadow another DID's
    // verification method in exports and key lookups. The internal
    // default (key_id = derivation path) is exempt: it is not caller
    // input and legitimately contains `/` and `'`.
    if let Some(ref id) = params.key_id {
        vti_common::identifier::validate_identifier("key_id", id)?;
    }

    // Resolve context: explicit > super-admin (None) > single-context default
    let context_id = if let Some(ref ctx) = params.context_id {
        auth.require_context(ctx)?;
        Some(ctx.clone())
    } else if auth.is_super_admin() {
        None
    } else if let Some(ctx) = auth.default_context() {
        Some(ctx.to_string())
    } else {
        return Err(AppError::Forbidden(
            "context_id required: admin has access to multiple contexts".into(),
        ));
    };

    // Internal keys short-circuit here, before any derivation-path resolution:
    // they load no seed, build no BIP-32 root, and record no path, because each
    // of those would be the reconstruction route the origin exists to deny.
    if params.internal {
        return create_internal_key(
            keys_ks,
            internal_ks,
            audit,
            auth,
            params,
            context_id,
            channel,
        )
        .await;
    }

    // Resolve derivation path: use explicit value, or auto-derive from context.
    //
    // An explicit path is key custody's rule 4: super-admin only, and it must
    // belong to the context the record will carry. Without this check a
    // context-scoped admin could derive any key the VTA holds (another tenant's,
    // the VTA's own) and record it under its own context, where
    // `get_key_secret`'s scope check reads the record's context and releases
    // it. See `vta_keys::custody`.
    let derivation_path = match params.derivation_path {
        Some(path) if !path.is_empty() => {
            crate::operations::key_custody::authorize_explicit_key_path(
                contexts_ks,
                auth,
                &path,
                context_id.as_deref(),
                audit,
                channel,
            )
            .await?;
            // The retired-path check first: it compares parsed paths, so a
            // re-spelled retired path is refused and audited as the custody
            // refusal it is, not merely as malformed (#3253 review).
            crate::operations::key_custody::refuse_retired_path(
                keys_ks,
                auth,
                &path,
                context_id.as_deref(),
                audit,
                channel,
            )
            .await?;
            crate::operations::key_custody::refuse_path_before_restore(
                keys_ks,
                contexts_ks,
                auth,
                &path,
                context_id.as_deref(),
                audit,
                channel,
            )
            .await?;
            crate::operations::key_custody::require_canonical_path(&path)?;
            path
        }
        _ => {
            let ctx_id = context_id.as_ref().ok_or_else(|| {
                AppError::Validation(
                    "derivation_path is required when context_id is not provided".into(),
                )
            })?;
            let ctx = get_context(contexts_ks, ctx_id)
                .await?
                .ok_or_else(|| AppError::NotFound(format!("context not found: {ctx_id}")))?;
            allocate_path(keys_ks, &ctx.base_path).await?
        }
    };

    if params.mnemonic.is_some() {
        return Err(AppError::Validation(
            "mnemonic is not accepted via the API — use seed rotation instead".into(),
        ));
    }

    let active_id = engine.active_seed_id(keys_ks).await?;
    let public_key = engine
        .public_key_at(keys_ks, active_id, &derivation_path, &params.key_type)
        .await?;

    let now = crate::clock::now();
    let name = params.key_id.unwrap_or_else(|| derivation_path.clone());
    let (key_id, taken) = claim_slot(keys_ks, params.owner_handle.as_deref(), &name).await?;
    let taken_refusal = || {
        AppError::Conflict(format!(
            "key {name} already exists — choose a different key_id, \
             or rename the existing key first"
        ))
    };
    if taken {
        return Err(taken_refusal());
    }

    let record = KeyRecord {
        owner: None,
        owner_handle: params.owner_handle.clone(),
        key_id: key_id.clone(),
        derivation_path: derivation_path.clone(),
        key_type: params.key_type.clone(),
        status: KeyStatus::Active,
        public_key: public_key.clone(),
        label: params.label.clone(),
        context_id: context_id.clone(),
        exportable: None,
        seed_id: Some(active_id),
        origin: keys::KeyOrigin::Derived,
        purpose: Some(vta_sdk::keys::KeyPurpose::FreeStanding),
        created_at: now,
        updated_at: now,
    };

    if !keys_ks
        .insert_if_absent(keys::store_key(&key_id), &record)
        .await?
    {
        return Err(taken_refusal());
    }

    info!(channel, key_id = %key_id, key_type = ?params.key_type, path = %derivation_path, "key created");
    audit!(
        "key.create",
        actor = &auth.did,
        resource = &key_id,
        outcome = "success"
    );
    audit::record_best_effort(
        audit,
        "key.create",
        &auth.did,
        Some(&key_id),
        "success",
        Some(channel),
        context_id.as_deref(),
    )
    .await;

    Ok(CreateKeyResultBody {
        key_id,
        owner: None,
        key_type: params.key_type,
        derivation_path,
        public_key,
        status: KeyStatus::Active,
        label: params.label,
        origin: keys::KeyOrigin::Derived,
        created_at: now,
    })
}

// ── Import key ─────────────────────────────────────────────────────

pub struct ImportKeyParams {
    pub key_type: KeyType,
    pub private_key_bytes: Vec<u8>,
    pub label: Option<String>,
    pub context_id: Option<String>,
    /// The owner namespace the key is created in (`keys/_shared/0.2`
    /// CONVENTIONS §6.2, VTI-B084): the handle of the **authenticated** caller,
    /// from `vta_keys::owner::ensure_handle`. The key is stored at
    /// `<handle>/<name>` and `keys:alreadyExists` answers only a name taken in
    /// that namespace. `None` creates in the VTA's own namespace under the bare
    /// name, as every path that mints a key on the VTA's own account does.
    pub owner_handle: Option<String>,
}

pub async fn import_key(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    params: ImportKeyParams,
    channel: &str,
) -> Result<CreateKeyResultBody, AppError> {
    // Require admin role (stricter than create_key which allows initiator)
    auth.require_admin()?;

    // Resolve context
    let context_id = if let Some(ref ctx) = params.context_id {
        auth.require_context(ctx)?;
        Some(ctx.clone())
    } else if auth.is_super_admin() {
        None
    } else if let Some(ctx) = auth.default_context() {
        Some(ctx.to_string())
    } else {
        return Err(AppError::Forbidden(
            "context_id required: admin has access to multiple contexts".into(),
        ));
    };

    crate::operations::key_authority::require(
        auth,
        context_id.as_deref(),
        None,
        crate::operations::key_authority::Change::Other,
        "a key import",
    )
    .await?;

    // Validate key bytes and derive public key
    let mut private_bytes = params.private_key_bytes;
    let (public_key, key_type_str) = match params.key_type {
        KeyType::Ed25519 => {
            if private_bytes.len() != 32 {
                return Err(AppError::Validation(format!(
                    "Ed25519 private key must be 32 bytes, got {}",
                    private_bytes.len()
                )));
            }
            let signing_key =
                ed25519_dalek::SigningKey::from_bytes(private_bytes.as_slice().try_into().unwrap());
            let pub_bytes = signing_key.verifying_key().to_bytes();
            let pub_multibase = keys::ed25519_multibase_pubkey(&pub_bytes);
            (pub_multibase, "ed25519")
        }
        KeyType::X25519 => {
            if private_bytes.len() != 32 {
                return Err(AppError::Validation(format!(
                    "X25519 private key must be 32 bytes, got {}",
                    private_bytes.len()
                )));
            }
            let secret_bytes: [u8; 32] = private_bytes.as_slice().try_into().unwrap();
            let secret = x25519_dalek::StaticSecret::from(secret_bytes);
            let public = x25519_dalek::PublicKey::from(&secret);
            // Multicodec-prefixed (`x25519-pub`), as every other published key
            // is (VTI-KEY-012: a key names its own algorithm).
            let pub_multibase = encode_public_multibase(&KeyType::X25519, public.as_bytes());
            (pub_multibase, "x25519")
        }
        KeyType::P256 => {
            let secret_key = p256::SecretKey::from_slice(&private_bytes)
                .map_err(|e| AppError::Validation(format!("invalid P-256 private key: {e}")))?;
            let public = secret_key.public_key();
            let encoded = public.to_sec1_point(true);
            let pub_multibase = encode_public_multibase(&KeyType::P256, encoded.as_bytes());
            (pub_multibase, "p256")
        }
        // `KeyType` is `#[non_exhaustive]`, so this arm is required. Import
        // validates the supplied bytes against the scheme before storing them,
        // and there is no generic validation to fall through to — accepting a
        // key type this function cannot check would store unvalidated material
        // under a label claiming it was checked.
        other => {
            return Err(AppError::Validation(format!(
                "key import does not support {other} yet"
            )));
        }
    };

    // A retired key's material is used for nothing, imported or not
    // (VTI-KEY-125, #3253 review).
    if let Err(e) = crate::operations::key_custody::refuse_retired_material(
        keys_ks,
        auth,
        &public_key,
        &params.key_type,
        context_id.as_deref(),
        audit,
        channel,
    )
    .await
    {
        private_bytes.zeroize();
        return Err(e);
    }
    // Nor is the material of a key-role identity's active role key: a key
    // serves one role of one identity and its material is reused by no other
    // record (VTI-KEY-071). A second record of it outside the identity would
    // reach the key from another context, and would be what a revocation for
    // compromise must chase (#3279 review, M1).
    if let Err(e) = crate::operations::key_custody::refuse_bound_material(
        keys_ks,
        auth,
        &public_key,
        &params.key_type,
        context_id.as_deref(),
        audit,
        channel,
    )
    .await
    {
        private_bytes.zeroize();
        return Err(e);
    }

    let now = crate::clock::now();
    let name = params.label.clone().unwrap_or_else(|| {
        // `%Y%m%d%H%M%S`: the digits of the whole-second RFC 3339 form.
        let stamp: String = crate::clock::rfc3339_secs(now)
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        format!("imported-{key_type_str}-{stamp}")
    });

    // A caller-supplied label becomes the key_id, so it must pass the
    // same identifier validation as create_key's key_id (the generated
    // fallback id is already in the allowed class).
    if params.label.is_some() {
        vti_common::identifier::validate_identifier("label (used as key_id)", &name)
            .inspect_err(|_| private_bytes.zeroize())?;
    }
    let (key_id, taken) = match claim_slot(keys_ks, params.owner_handle.as_deref(), &name).await {
        Ok(slot) => slot,
        Err(e) => {
            private_bytes.zeroize();
            return Err(e);
        }
    };
    let taken_refusal = || {
        AppError::Conflict(format!(
            "key {name} already exists — choose a different label, \
             or rename the existing key first"
        ))
    };
    if taken {
        private_bytes.zeroize();
        return Err(taken_refusal());
    }

    // Claim the key record FIRST: insert_if_absent makes the record the
    // lock on the key_id, so a duplicate import fails here — before it
    // could overwrite the winner's secret ciphertext in store_secret.
    let record = KeyRecord {
        owner: None,
        owner_handle: params.owner_handle.clone(),
        key_id: key_id.clone(),
        derivation_path: String::new(),
        key_type: params.key_type.clone(),
        status: KeyStatus::Active,
        public_key: public_key.clone(),
        label: params.label.clone(),
        context_id: context_id.clone(),
        seed_id: None,
        exportable: None,
        origin: KeyOrigin::Imported,
        purpose: Some(vta_sdk::keys::KeyPurpose::FreeStanding),
        created_at: now,
        updated_at: now,
    };
    if !keys_ks
        .insert_if_absent(keys::store_key(&key_id), &record)
        .await?
    {
        private_bytes.zeroize();
        return Err(taken_refusal());
    }

    // Encrypt and store the secret; if any step fails, compensate by
    // removing the record we just claimed so no secret-less record is
    // left behind.
    let stored: Result<(), AppError> = async {
        engine
            .store_imported_secret(imported_ks, keys_ks, &key_id, key_type_str, &private_bytes)
            .await
    }
    .await;

    // Zeroize private key material
    private_bytes.zeroize();

    if let Err(e) = stored {
        let _ = keys_ks.remove(keys::store_key(&key_id)).await;
        return Err(e);
    }

    // Asked again now the record is stored: a retirement of another record
    // of this material that landed after the first check (its pending mark,
    // or its record's status) is seen here, and the import undone, secret
    // first, rather than leave the retired secret active under a new id
    // (VTI-KEY-125). A retirement landing after this second check finds this
    // record: an active record of the material outside the identity is
    // foreign to it, so the retiring change is refused before its entry is
    // held, or, met only after publication, alerted
    // (`role_keys::removal_scope`).
    #[cfg(test)]
    crate::operations::key_custody::test_hooks::pause("import-recheck", &key_id).await;
    if let Err(e) = crate::operations::key_custody::refuse_retired_material(
        keys_ks,
        auth,
        &public_key,
        &params.key_type,
        context_id.as_deref(),
        audit,
        channel,
    )
    .await
    {
        undo_import(keys_ks, imported_ks, &record).await;
        return Err(e);
    }

    info!(channel, key_id = %key_id, key_type = ?params.key_type, "key imported");
    audit!(
        "key.import",
        actor = &auth.did,
        resource = &key_id,
        outcome = "success"
    );
    audit::record_best_effort(
        audit,
        "key.import",
        &auth.did,
        Some(&key_id),
        "success",
        Some(channel),
        context_id.as_deref(),
    )
    .await;

    Ok(CreateKeyResultBody {
        key_id,
        owner: None,
        key_type: params.key_type,
        derivation_path: String::new(),
        public_key,
        status: KeyStatus::Active,
        label: params.label,
        origin: KeyOrigin::Imported,
        created_at: now,
    })
}

/// Undo an import whose material turned out to be retired (#3268 review):
/// the record is removed only while it is exactly the one this import wrote,
/// then the secret it names. A record changed meanwhile is never removed blind
/// — that could erase a concurrent revocation or another key's record — but
/// it is not left `active` either: whatever record now holds this import
/// (found by its material and creation time, so a rename is followed) is
/// revoked, conditional on it as read, and alerted. Errors are logged, never
/// returned: the caller always answers with the refusal.
async fn undo_import(keys_ks: &KeyspaceHandle, imported_ks: &KeyspaceHandle, record: &KeyRecord) {
    let key_id = record.key_id.as_str();
    let removed = match crate::operations::key_custody::record_as_read(keys_ks, record).await {
        Ok(as_read) => {
            #[cfg(test)]
            crate::operations::key_custody::test_hooks::pause("import-undo", key_id).await;
            let store_key = keys::store_key(key_id);
            let mut batch = vti_common::store::Batch::new();
            batch.require_unchanged(store_key.clone(), as_read);
            batch.remove(store_key);
            keys_ks
                .apply_batch(batch)
                .await
                .map(|outcome| outcome.is_applied())
        }
        Err(_) => Ok(false),
    };
    match removed {
        Ok(true) => {
            if let Err(e) = imported::delete_secret(imported_ks, key_id).await {
                tracing::error!(
                    security_alert = true,
                    key_id,
                    error = %e,
                    "the secret of an undone import of retired key material could not be \
                     deleted; no record names it"
                );
            }
        }
        Ok(false) => revoke_moved_import(keys_ks, record).await,
        Err(e) => {
            tracing::error!(
                security_alert = true,
                key_id,
                error = %e,
                "an import of retired key material could not be undone"
            );
            revoke_moved_import(keys_ks, record).await;
        }
    }
}

/// The import's record changed before it could be undone (renamed, relabelled,
/// revoked): revoke whatever active record now holds it, conditional on that
/// record as read, so the retired material is never left in force
/// (VTI-KEY-125). Up to three attempts per record against further changes.
async fn revoke_moved_import(keys_ks: &KeyspaceHandle, imported: &KeyRecord) {
    let pairs = match keys_ks.prefix_iter_raw("key:").await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(
                security_alert = true,
                key_id = %imported.key_id,
                error = %e,
                "an import of retired key material changed before it could be undone and its \
                 records could not be read; revoke it by hand"
            );
            return;
        }
    };
    for (_, raw) in pairs {
        let Ok(found) = serde_json::from_slice::<KeyRecord>(&raw) else {
            continue;
        };
        if found.public_key != imported.public_key
            || found.created_at != imported.created_at
            || found.status != KeyStatus::Active
        {
            continue;
        }
        let mut revoked = false;
        for _ in 0..3 {
            let Ok(Some(current)) = keys_ks
                .get::<KeyRecord>(keys::store_key(&found.key_id))
                .await
            else {
                break;
            };
            if current.status != KeyStatus::Active {
                revoked = true;
                break;
            }
            let Ok(as_read) =
                crate::operations::key_custody::record_as_read(keys_ks, &current).await
            else {
                continue;
            };
            let mut next = current.clone();
            next.status = KeyStatus::Revoked;
            next.updated_at = crate::clock::now();
            if crate::operations::key_custody::rewrite_record_as_read(keys_ks, as_read, &next)
                .await
                .is_ok()
            {
                revoked = true;
                break;
            }
        }
        tracing::error!(
            security_alert = true,
            key_id = %found.key_id,
            imported_as = %imported.key_id,
            revoked,
            "an import of retired key material changed before it could be undone; the record \
             now holding it was revoked{}",
            if revoked { "" } else { " — NOT: revoke it by hand" }
        );
    }
}

pub async fn get_key(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    key_id: &str,
    channel: &str,
) -> Result<KeyRecord, AppError> {
    // Role floor: Monitor-role principals (intended for metrics / health
    // only) must not be able to read key records, even when the context
    // checks below would pass. Belongs at the top of the function so
    // both REST and DIDComm callers hit it.
    auth.require_read()?;

    // "Absent" and "outside your scope" answer identically, so `keys/show` is
    // no existence oracle for key ids in contexts the caller cannot reach.
    let record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();

    // The guarantee, enforced before any role check so it cannot be reasoned
    // around: an internal key is never exported, to anybody, at any role.
    // Admin is not a bypass — the whole point of the origin is that no caller
    // has this power, so treating it as a permission question would be the
    // wrong shape. It runs after the scope check only so that it does not
    // confirm, to a caller outside the key's scope, that the id exists.
    if record.origin == KeyOrigin::Internal {
        return Err(AppError::Forbidden(format!(
            "key `{key_id}` is an internal key: its material is generated from the \
             system CSPRNG, is not derived from the master seed, and is never \
             exported by any surface. Use the signing oracle instead — and note \
             that an internal key cannot be recovered if lost"
        )));
    }

    info!(channel, key_id = %key_id, "key retrieved");
    Ok(record)
}

pub async fn list_keys(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    params: ListKeysParams,
    channel: &str,
) -> Result<ListKeysResultBody, AppError> {
    // Role floor: Monitor-role principals must not enumerate key
    // records. Per-record context filtering below is a *visibility*
    // filter, not an authorization gate; the gate is here.
    auth.require_read()?;

    // Keyset pagination (`keys/list/0.2`): records in storage order — the
    // specification's "custodian's own order" — a page resuming strictly after
    // the row of the last id the previous one returned, under the filters its
    // cursor was minted for. A cursor this VTA did not issue for
    // these filters is refused rather than guessed at.
    let filters = list_cursor_filters(&params);
    let after = match params.cursor.as_deref() {
        Some(cursor) => Some(open_list_cursor(cursor, &filters).ok_or_else(|| {
            AppError::Validation(
                "keys/list: the cursor was not issued by this VTA for these filters; list \
                 again from the first page"
                    .into(),
            )
        })?),
        None => None,
    };
    // `keys/list/0.2` lets the responder impose its own ceiling: a `limit` of
    // `u64::MAX` is a request for one full page, not the whole key directory.
    let limit = vti_common::pagination::clamp_limit(
        params.limit,
        vti_common::pagination::DEFAULT_LIMIT,
        vti_common::pagination::MAX_LIMIT,
    );

    // A page is a range read from the cursor's row that stops once one more
    // record than the page passes the filters (#2627) — not every key record decoded and sorted per
    // page, which made walking the list quadratic and, over vsock, one frame
    // that stops fitting. Nothing here compares key ids: storage order is
    // `key_id` order only while keys are stored in clear, and a store that
    // hides its keys (post-quantum-vta design note, §5.1.1) orders rows by
    // token. The store resumes after the cursor's row in whatever order it
    // keeps, so paging stays exact either way.
    let mut opts = ScanOpts::new("key:", LIST_SCAN_PAGE);
    if let Some(after) = &after {
        opts = opts.after(format!("key:{after}"));
    }
    let mut pages = keys_ks.scan_pager(opts);
    let mut records: Vec<KeyRecord> = Vec::new();
    let mut skipped = 0usize;
    'scan: loop {
        let page = pages.next_page().await?;
        if page.is_empty() {
            break;
        }
        for (key, value) in page {
            // Skip (don't abort on) a corrupt row: one undeserializable key
            // record must not break key listing for every other key.
            let record: KeyRecord = match serde_json::from_slice(&value) {
                Ok(r) => r,
                Err(e) => {
                    skipped += 1;
                    tracing::warn!(
                        key = %String::from_utf8_lossy(&key),
                        error = %e,
                        "skipping undeserializable key row in list_keys"
                    );
                    continue;
                }
            };
            if let Some(ref status) = params.status
                && record.status != *status
            {
                continue;
            }
            if let Some(ref ctx) = params.context_id
                && record.context_id.as_deref() != Some(ctx.as_str())
            {
                continue;
            }
            if let Some(ref handle) = params.owner_handle
                && vta_keys::owner::record_handle(&record) != Some(handle.as_str())
            {
                continue;
            }
            if !auth.is_super_admin() {
                match record.context_id {
                    Some(ref ctx) if auth.has_context_access(ctx) => {}
                    _ => continue,
                }
            }
            // The cursor names a record by its `key_id` and resumes after that
            // id's row, so a record whose `key_id` disagrees with its row would
            // resume the next page somewhere else. Refuse to serve one.
            if key.as_slice() != vta_keys::store_key(&record.key_id).as_bytes() {
                skipped += 1;
                tracing::warn!(
                    key = %String::from_utf8_lossy(&key),
                    key_id = %record.key_id,
                    "skipping key row whose record names another key id in list_keys"
                );
                continue;
            }
            records.push(record);
            if records.len() > limit {
                break 'scan;
            }
        }
    }
    if skipped > 0 {
        tracing::warn!(channel, skipped, "list_keys skipped corrupt rows");
    }

    let more = records.len() > limit;
    records.truncate(limit);
    let next_cursor = more
        .then(|| records.last().map(|r| list_cursor(&filters, &r.key_id)))
        .flatten();

    info!(channel, caller = %auth.did, count = records.len(), more, "keys listed");

    Ok(ListKeysResultBody {
        keys: records,
        next_cursor,
    })
}

/// The filters of a `keys/list` request, as its cursor binds them.
pub(super) fn list_cursor_filters(params: &ListKeysParams) -> String {
    let status = params
        .status
        .as_ref()
        .and_then(|s| serde_json::to_value(s).ok())
        .unwrap_or(serde_json::Value::Null);
    // `owner` only when set, so a cursor minted before `keys/list/0.3` still
    // opens under the filters it was given.
    match &params.owner_handle {
        Some(owner) => serde_json::json!({
            "status": status,
            "contextId": params.context_id,
            "owner": owner,
        })
        .to_string(),
        None => serde_json::json!({ "status": status, "contextId": params.context_id }).to_string(),
    }
}

pub(super) fn list_filter_digest(filters: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(filters.as_bytes())[..8])
}

/// `k1.<filter digest>.<base64url of the last key id returned>`.
pub(super) fn list_cursor(filters: &str, last_key_id: &str) -> String {
    use base64::Engine as _;
    format!(
        "k1.{}.{}",
        list_filter_digest(filters),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(last_key_id)
    )
}

/// The key id a cursor resumes after, or `None` for one these filters were
/// not given.
pub(super) fn open_list_cursor(cursor: &str, filters: &str) -> Option<String> {
    use base64::Engine as _;
    let rest = cursor.strip_prefix("k1.")?;
    let (digest, id) = rest.split_once('.')?;
    if digest != list_filter_digest(filters) {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id)
        .ok()?;
    String::from_utf8(raw).ok().filter(|s| !s.is_empty())
}

/// The error of [`rename_key`]: a request `keys/rename/0.2` refuses with
/// `keys:invalidArgument` (consumer item 3a), typed so the Trust-Task door
/// names that code, or any other error.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRenameError {
    /// `keys:invalidArgument`: the key belongs to a DID document the VTA
    /// maintains, or `newKeyId` is a DID URL. The message says what to do
    /// instead.
    InvalidArgument(String),
    Other(AppError),
}

impl std::fmt::Display for KeyRenameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message) => f.write_str(message),
            Self::Other(e) => e.fmt(f),
        }
    }
}

impl From<AppError> for KeyRenameError {
    fn from(e: AppError) -> Self {
        Self::Other(e)
    }
}

impl From<KeyRenameError> for AppError {
    /// For a door with no code to carry (`keys/rename/0.1`): a validation
    /// error with the same message.
    fn from(e: KeyRenameError) -> Self {
        match e {
            KeyRenameError::InvalidArgument(message) => AppError::Validation(message),
            KeyRenameError::Other(e) => e,
        }
    }
}

/// Refuse to rename a key of a DID document the VTA holds — a verification
/// method or an update key (VTI-KEY-021) — audited once, here, so every
/// transport and any offline caller share the refusal.
///
/// Such a key is named by its DID URL (`keys/_shared/0.2` CONVENTIONS §6.1),
/// and the VTA finds a DID's keys by those ids: a `#key-0` renamed to a bare
/// name is a key its own DID no longer finds, and a record whose id no longer
/// says what it is for. The recorded purpose decides; a record written before
/// purposes existed is read by its id ([`KeyRecord::effective_purpose`]): a DID
/// URL other than a `did:key`'s own.
async fn refuse_renaming_a_did_documents_key(
    auth: &AuthClaims,
    record: &KeyRecord,
    channel: &str,
) -> Result<(), KeyRenameError> {
    let Some(purpose) = record
        .effective_purpose()
        .filter(|p| p.is_bound_to_a_did_document())
    else {
        return Ok(());
    };
    let key_id = record.key_id.as_str();
    let reason = format!(
        "key {key_id} is a key of a DID document ({purpose}) and keeps the DID URL it is \
         published under: the DID finds its own keys by those ids, so it is never renamed. \
         Address it by that DID URL (`pnm keys list` shows it). If its record no longer \
         carries its DID URL, `pnm did-mgmt dids realign-keys <did>` names it after the \
         DID's published document again; to replace the key itself, rotate the DID's keys"
    );
    tracing::warn!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        key_id,
        %purpose,
        channel,
        "key rename refused: the key belongs to a DID document",
    );
    Err(KeyRenameError::InvalidArgument(reason))
}

/// Rename a key (`keys/rename`): [`rename_key_typed`], with a refusal
/// `keys/rename/0.2` answers `keys:invalidArgument` as a validation error.
pub async fn rename_key(
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    new_key_id: &str,
    channel: &str,
) -> Result<RenameKeyResultBody, AppError> {
    rename_key_typed(keys_ks, audit, auth, key_id, new_key_id, channel)
        .await
        .map_err(AppError::from)
}

/// Rename a key, keeping the refusals `keys/rename/0.2` item 3a answers
/// `keys:invalidArgument` typed — what the `keys/rename` handler calls. They
/// come in the order that item needs: a `newKeyId` that is a DID URL before
/// any lookup; a key out of the caller's scope answered as absent; and only
/// then a DID document's key, so the code never tells a caller that a key it
/// cannot reach exists.
pub async fn rename_key_typed(
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    new_key_id: &str,
    channel: &str,
) -> Result<RenameKeyResultBody, KeyRenameError> {
    rename_key_typed_in(None, keys_ks, audit, auth, key_id, new_key_id, channel).await
}

/// [`rename_key_typed`] where the stored secrets of imported and internal keys can be
/// read (`secrets`). Such a key is renamed only back to the name its secret is
/// stored under, which an earlier version let it lose; without `secrets`, never.
///
/// Every rename is audited with both names, a refused one too.
pub async fn rename_key_typed_in(
    secrets: Option<KeySecrets<'_>>,
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    new_key_id: &str,
    channel: &str,
) -> Result<RenameKeyResultBody, KeyRenameError> {
    let mut read = None;
    let outcome = rename(
        secrets, keys_ks, auth, key_id, new_key_id, channel, &mut read,
    )
    .await;
    let (was, context) = match &read {
        Some((id, context)) => (id.as_str(), context.as_deref()),
        None => (key_id, None),
    };
    let from_to = format!(
        "from={} to={}",
        was.escape_debug(),
        new_key_id.escape_debug()
    );
    let (resource, result, detail) = match &outcome {
        Ok((stored_id, _)) => (stored_id.as_str(), "success", from_to),
        Err(e) => (was, "denied", format!("{from_to}: {e}")),
    };
    audit!(
        "key.rename",
        actor = &auth.did,
        resource = resource,
        outcome = result
    );
    audit::record_with_detail_best_effort(
        audit,
        "key.rename",
        &auth.did,
        Some(resource),
        result,
        Some(channel),
        context,
        Some(&detail),
    )
    .await;
    outcome.map(|(_, body)| body)
}

/// The name a client gives the storage id `home` of `record`'s owner by.
fn home_name<'a>(record: &KeyRecord, home: &'a str) -> &'a str {
    vta_keys::owner::record_handle(record)
        .and_then(|handle| home.strip_prefix(handle)?.strip_prefix('/'))
        .unwrap_or(home)
}

/// The rename itself: the id the key is stored under now, and the reply.
/// `read` gets the stored id and context of the key, for the audit row.
#[allow(clippy::too_many_arguments)]
async fn rename(
    secrets: Option<KeySecrets<'_>>,
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    key_id: &str,
    new_key_id: &str,
    channel: &str,
    read: &mut Option<(String, Option<String>)>,
) -> Result<(String, RenameKeyResultBody), KeyRenameError> {
    // A rename never gives a key a DID URL (CONVENTIONS §6.1): a free-standing
    // key may not have one, and a DID document's key is never renamed.
    if vta_keys::owner::is_did_url(new_key_id) {
        return Err(KeyRenameError::InvalidArgument(format!(
            "newKeyId {new_key_id} is a DID URL, and a rename never gives a key one: a \
             free-standing key is not named by a DID URL, and a DID document's key keeps the \
             one it is published under. Choose a name without the `did:` prefix and `#` \
             fragment"
        )));
    }
    // Same identifier class as create_key's key_id: rename must not be
    // a back door into VM-shaped or namespace-colliding names.
    vti_common::identifier::validate_identifier("new_key_id", new_key_id)?;

    // Absent and out-of-scope answer alike (no existence oracle).
    let mut record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();
    *read = Some((stored_id.clone(), record.context_id.clone()));

    refuse_renaming_a_did_documents_key(auth, &record, channel).await?;

    // The secret of an imported or internal key is stored under the key's name,
    // so the key keeps it. Only one that an earlier version renamed goes back to
    // it. A security limit.
    let home = match (has_stored_secret(&record), secrets) {
        (true, Some(secrets)) => secrets.stored_as(keys_ks, &record).await?,
        _ => None,
    };

    if has_stored_secret(&record)
        && !home
            .as_deref()
            .is_some_and(|home| home != key_id && home_name(&record, home) == new_key_id)
    {
        return Err(KeyRenameError::InvalidArgument(format!(
            "key {} is an imported or internal key and keeps its name, under which its \
             secret is stored{}",
            vta_keys::owner::wire_name(&record),
            match &home {
                Some(home) if *home != key_id => {
                    format!(
                        "; it can only be renamed back to {}, where its secret is",
                        home_name(&record, home)
                    )
                }
                _ => String::new(),
            }
        )));
    }

    let old_store_key = keys::store_key(key_id);
    // The move below is conditional on these bytes: a retirement or
    // revocation landing meanwhile is never carried to the new id as
    // `active` (VTI-KEY-125).
    let as_read = crate::operations::key_custody::record_as_read(keys_ks, &record).await?;

    // The new name is taken, and kept, in the key's own namespace
    // (`keys/rename/0.2`): a free-standing key moves to `<handle>/<new>` —
    // a key written before owner namespaces leaves its legacy bare slot — and
    // only a name taken in that namespace refuses the rename.
    let taken_refusal = || {
        KeyRenameError::Other(AppError::Conflict(format!(
            "key {new_key_id} already exists"
        )))
    };
    let new_storage_id = match vta_keys::owner::record_handle(&record) {
        Some(handle) => {
            let handle = handle.to_string();
            if vta_keys::owner::name_taken(keys_ks, &handle, new_key_id).await? {
                return Err(taken_refusal());
            }
            record.owner_handle = Some(handle.clone());
            // Back to where the secret is, which for a key written before
            // owner namespaces is a bare name.
            home.unwrap_or_else(|| vta_keys::owner::storage_id(&handle, new_key_id))
        }
        None => new_key_id.to_string(),
    };
    let new_store_key = keys::store_key(&new_storage_id);
    record.key_id = new_storage_id.clone();
    record.updated_at = crate::clock::now();

    match keys_ks
        .move_if_unchanged(old_store_key, as_read, new_store_key, &record)
        .await?
    {
        vti_common::store::MoveOutcome::Moved => {}
        vti_common::store::MoveOutcome::TargetExists => return Err(taken_refusal()),
        vti_common::store::MoveOutcome::SourceMissing
        | vti_common::store::MoveOutcome::SourceChanged => {
            return Err(KeyRenameError::Other(AppError::Conflict(format!(
                "key {key_id} changed while it was being renamed; try again"
            ))));
        }
    }

    info!(channel, old_id = %key_id, new_id = %new_key_id, "key renamed");

    let body = RenameKeyResultBody {
        key_id: new_key_id.to_string(),
        updated_at: record.updated_at,
    };
    Ok((new_storage_id, body))
}

/// Revoke a key without its stored secret at hand: an imported or internal
/// key's stays stored, which is audited. Use [`revoke_key_in`] to destroy it.
pub async fn revoke_key(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    reason: Option<&str>,
    channel: &str,
) -> Result<RevokeKeyResultBody, KeyOpError> {
    revoke(
        keys_ks,
        SecretsOf::Named(imported_ks),
        audit,
        auth,
        key_id,
        reason,
        channel,
    )
    .await
    .map(|(body, _)| body)
}

/// [`revoke_key`] where the stored secrets of imported and internal keys can be
/// read: the key's own is destroyed, whatever name it is under, and what became
/// of it is answered and audited (`key.secret_destroy`).
#[allow(clippy::too_many_arguments)]
pub async fn revoke_key_in(
    keys_ks: &KeyspaceHandle,
    secrets: KeySecrets<'_>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    reason: Option<&str>,
    channel: &str,
) -> Result<(RevokeKeyResultBody, SecretFate), KeyOpError> {
    revoke(
        keys_ks,
        SecretsOf::Any(secrets),
        audit,
        auth,
        key_id,
        reason,
        channel,
    )
    .await
}

/// How a revocation finds the key's stored secret.
#[derive(Clone, Copy)]
enum SecretsOf<'a> {
    /// Without the seed: not at all. Whether the one under the key's own name
    /// is this key's cannot be told, so it stays, and that is audited.
    Named(&'a KeyspaceHandle),
    /// By the key itself.
    Any(KeySecrets<'a>),
}

impl SecretsOf<'_> {
    async fn destroy(&self, keys_ks: &KeyspaceHandle, record: &KeyRecord) -> SecretFate {
        match self {
            Self::Any(secrets) => secrets.destroy(keys_ks, record).await,
            Self::Named(imported_ks) if record.origin == KeyOrigin::Imported => {
                match imported_ks
                    .get_raw(format!("secret:{}", record.key_id))
                    .await
                {
                    Ok(None) => SecretFate::NotFound,
                    Ok(Some(_)) => SecretFate::Failed(no_seed().to_string()),
                    Err(e) => SecretFate::Failed(e.to_string()),
                }
            }
            Self::Named(_) => SecretFate::NoneStored,
        }
    }
}

/// Delete the record of `key_id`, then the stored secret it named, audited.
/// The record goes first: it is the step that can be refused, and leaves the key
/// whole. `None` where there was no record.
///
/// Nothing but the record names the secret, so where the secret cannot be looked
/// for now (its store or the seed does not answer) nothing is deleted, and the
/// caller's next attempt finishes both.
pub(crate) async fn delete_key_with_secret(
    keys_ks: &KeyspaceHandle,
    secrets: KeySecrets<'_>,
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    channel: &str,
) -> Result<Option<(KeyRecord, SecretFate)>, AppError> {
    // One that does not read names no secret, and is deleted all the same.
    let raw = keys_ks.get_raw(keys::store_key(key_id)).await?;
    let record = raw
        .as_ref()
        .and_then(|raw| serde_json::from_slice::<KeyRecord>(raw).ok());
    match &record {
        Some(record) if has_stored_secret(record) => {
            secrets.stored_as(keys_ks, record).await?;
        }
        None if raw.is_some() => tracing::error!(
            security_alert = true,
            key_id,
            "a key record that cannot be read is deleted; a stored secret it may have had is \
             not looked for"
        ),
        _ => {}
    }
    crate::operations::key_custody::delete_key_record(keys_ks, key_id).await?;
    let Some(record) = record else {
        return Ok(None);
    };
    // Again after a fault: no later attempt finds the record.
    let mut fate = secrets.destroy(keys_ks, &record).await;
    for _ in 0..2 {
        if !matches!(fate, SecretFate::Failed(_)) {
            break;
        }
        fate = secrets.destroy(keys_ks, &record).await;
    }
    audit_secret_fate(audit, actor, &record, &fate, channel).await;
    Ok(Some((record, fate)))
}

/// Audit what became of the secret of a key that is revoked or deleted, and
/// alert where it is not known to be destroyed.
pub(crate) async fn audit_secret_fate(
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    record: &KeyRecord,
    fate: &SecretFate,
    channel: &str,
) {
    if *fate == SecretFate::NoneStored {
        return;
    }
    let why = fate.not_destroyed();
    if let Some(why) = &why {
        tracing::error!(
            security_alert = true,
            key_id = %record.key_id,
            why,
            "the secret of a key that has ended is not known to be destroyed"
        );
    }
    audit::record_with_detail_best_effort(
        audit,
        "key.secret_destroy",
        actor,
        Some(&record.key_id),
        if why.is_none() { "success" } else { "failure" },
        Some(channel),
        record.context_id.as_deref(),
        why.as_deref(),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn revoke(
    keys_ks: &KeyspaceHandle,
    secrets: SecretsOf<'_>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    reason: Option<&str>,
    channel: &str,
) -> Result<(RevokeKeyResultBody, SecretFate), KeyOpError> {
    // Absent and out-of-scope answer alike (no existence oracle).
    let mut record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();
    crate::operations::key_authority::require(
        auth,
        record.context_id.as_deref(),
        Some(crate::operations::standing_documents::bare(key_id)),
        crate::operations::key_authority::Change::Other,
        "a key revocation",
    )
    .await?;
    let store_key = keys::store_key(key_id);

    // A key published in a role of an identity is withdrawn with the document,
    // never under it (CONVENTIONS §5.5 item 3). A refusing binding — one
    // naming no identity (a did:webs role key boot could not bind, or a row
    // this build cannot read) — serves no role, and no document task can
    // withdraw it: it is revoked here, so a compromise of it is recorded and a
    // later boot that could bind it finds it revoked (VTI-KEY-125).
    if let Some(b) = crate::operations::dids::role_keys::binding(keys_ks, key_id).await?
        && !b.did.is_empty()
    {
        audit::record_with_detail_best_effort(
            audit,
            "key.revoke",
            &auth.did,
            Some(key_id),
            "denied",
            Some(channel),
            record.context_id.as_deref(),
            Some("boundToIdentifier"),
        )
        .await;
        return Err(KeyOpError::Refused(
            KeyBoundRefusal::BoundToIdentifier,
            format!(
                "key `{key_id}` serves the `{}` role of {}; withdraw it with \
                 vta/dids/keys/revoke, which changes the document and custody together",
                b.role, b.did
            ),
        ));
    }

    if record.status == KeyStatus::Revoked {
        // A revocation cut short before it destroyed the secret is finished.
        let fate = secrets.destroy(keys_ks, &record).await;
        if !matches!(fate, SecretFate::NotFound) {
            audit_secret_fate(audit, &auth.did, &record, &fate, channel).await;
        }
        let more = match &fate {
            SecretFate::Destroyed => {
                "; its secret was still stored, and is destroyed now".to_string()
            }
            SecretFate::Failed(_) => format!("; {}", fate.not_destroyed().unwrap_or_default()),
            _ => String::new(),
        };
        return Err(AppError::Conflict(format!("key {key_id} is already revoked{more}")).into());
    }
    // The revocation is written only over the record as read: written blind
    // after a concurrent rename moved it, it would leave a revoked record
    // under the old id and the key active under the new one (VTI-KEY-125).
    let as_read = crate::operations::key_custody::record_as_read(keys_ks, &record).await?;

    record.status = KeyStatus::Revoked;
    record.updated_at = crate::clock::now();

    // The revocation first, conditional on the record as read; then the
    // secret. The other order left, when the write lost its race, an `active`
    // record whose secret was gone — still found by public key, and its
    // material importable again (#3268 review).
    #[cfg(test)]
    crate::operations::key_custody::test_hooks::pause("revoke", key_id).await;
    let mut batch = vti_common::store::Batch::new();
    batch.require_unchanged(store_key.clone(), as_read);
    batch.insert(store_key, &record)?;
    if !keys_ks.apply_batch(batch).await?.is_applied() {
        return Err(AppError::Conflict(format!(
            "key {key_id} changed while it was being revoked; try again"
        ))
        .into());
    }

    // Destroy the stored secret. The record is already revoked, so a failure
    // here leaves a secret no door releases: it is alerted, answered and
    // audited, and the revocation stands. A second one tries again.
    let fate = secrets.destroy(keys_ks, &record).await;
    audit_secret_fate(audit, &auth.did, &record, &fate, channel).await;

    info!(channel, key_id = %key_id, "key revoked");
    audit!(
        "key.revoke",
        actor = &auth.did,
        resource = key_id,
        outcome = "success"
    );
    // The operator's `reason` (keys/revoke/0.1) goes into the audit row's
    // detail, as an ACL revocation's does (#2583).
    audit::record_with_detail_best_effort(
        audit,
        "key.revoke",
        &auth.did,
        Some(key_id),
        "success",
        Some(channel),
        record.context_id.as_deref(),
        reason,
    )
    .await;

    let body = RevokeKeyResultBody {
        key_id: key_id.to_string(),
        status: record.status,
        updated_at: record.updated_at,
    };
    Ok((body, fate))
}

/// Find an **active** key of context `context_id` by its multibase public key.
///
/// For a caller that acts on the record it finds (realign-keys rewrites and
/// deletes it). A record of another context, an unscoped record, or a revoked
/// one is never returned, so a public key someone copied into their own
/// document cannot reach a record they do not own.
pub async fn find_key_by_public_multibase_in_context(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
    context_id: &str,
) -> Result<Option<KeyRecord>, AppError> {
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        if record.public_key == public_key
            && record.status == KeyStatus::Active
            && record.context_id.as_deref() == Some(context_id)
        {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

/// Find a VTA key by its multibase public key.
///
/// Used by the mdoc receive path to answer "do we hold the private half of this
/// credential's MSO `deviceKey`?". A linear scan of the key records: the
/// keyspace is indexed by key id, not by public key, and adding a reverse index
/// for one caller on the receive path is not worth the write amplification on
/// every mint.
///
/// Deliberately takes no `AuthClaims` — it answers a factual question about the
/// keyspace, not an authorization one. The **caller** must gate on the returned
/// record's `context_id`, because binding a credential to a key in a context the
/// caller cannot act in would be a cross-tenant escape.
pub async fn find_key_by_public_multibase(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
) -> Result<Option<KeyRecord>, AppError> {
    for (raw_key, value) in keys_ks.prefix_iter_raw("key:").await? {
        // Skip (don't abort on) a corrupt row, matching `list_keys`: one bad
        // record must not make every lookup fail.
        let record: KeyRecord = match serde_json::from_slice(&value) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    key = %String::from_utf8_lossy(&raw_key),
                    error = %e,
                    "skipping undeserializable key record during public-key lookup"
                );
                continue;
            }
        };
        if record.public_key == public_key {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthClaims;
    use crate::operations::keys::test_support::*;
    use vti_common::acl::Role;

    #[tokio::test]
    async fn create_key_refuses_to_overwrite_existing_record() {
        // Reproduces the silent-overwrite hole: a second create with the
        // same key_id (e.g. naming a key after the VTA's own signing key)
        // must Conflict and leave the original record untouched.
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        let victim = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &auth,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: Some("victim-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("first create succeeds");

        let err = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &auth,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: Some("m/26'/2'/0'/7'".into()),
                key_id: Some("victim-key".into()),
                mnemonic: None,
                label: Some("attacker remap".into()),
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect_err("duplicate key_id must be refused");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        let record: KeyRecord = h
            .keys_ks
            .get(keys::store_key("victim-key"))
            .await
            .unwrap()
            .expect("victim record still present");
        assert_eq!(record.public_key, victim.public_key);
        assert_eq!(record.derivation_path, victim.derivation_path);
        assert_eq!(record.label, None, "attacker's label must not land");
    }

    /// Once a restore drew a branch, a path chosen by hand below the plain base
    /// or an older branch is refused: what was made there after the backup is
    /// not known here. Below the branch in force it is taken, as is a path that
    /// a record here has.
    #[tokio::test]
    async fn a_chosen_path_from_before_a_restore_is_refused() {
        use vti_common::store::branch::{FIRST, KEY_BRANCH_ROW};
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        let make_in = |path: String, id: &'static str, context: Option<&str>| {
            create_key(
                &h.keys_ks,
                &h.internal_ks,
                &h.contexts_ks,
                &h.engine,
                &h.audit,
                &h.acl_ks,
                &auth,
                CreateKeyParams {
                    owner_handle: None,
                    internal: false,
                    key_type: KeyType::Ed25519,
                    derivation_path: Some(path),
                    key_id: Some(id.into()),
                    mnemonic: None,
                    label: None,
                    context_id: context.map(Into::into),
                },
                "test",
            )
        };
        let make = |path: String, id: &'static str| make_in(path, id, Some("test-ctx"));
        let base = "m/26'/2'/0'";
        make(format!("{base}/7'"), "known")
            .await
            .expect("no branch");
        for b in [FIRST + 1, FIRST + 2] {
            h.keys_ks
                .insert_raw(KEY_BRANCH_ROW, b.to_le_bytes().to_vec())
                .await
                .unwrap();
        }
        for path in [
            format!("{base}/12'"),
            format!("{base}/{}'/0'", FIRST + 1),
            format!("{base}/{}'", FIRST + 2),
            format!("{base}/900'/1'"),
        ] {
            let err = make(path.clone(), "again").await.expect_err(&path);
            assert!(
                matches!(&err, AppError::Conflict(m) if m.contains("restored from a backup")),
                "{path}: {err:?}"
            );
        }
        make(format!("{base}/7'"), "known-too")
            .await
            .expect("a record here has the path");
        make(format!("{base}/{}'/900'", FIRST + 2), "new")
            .await
            .expect("below the branch in force");
        // With no context to name: one made after the backup may have had it.
        let err = make_in("m/26'/2'/5'/0'".into(), "none", None).await;
        assert!(matches!(err, Err(AppError::Conflict(_))), "{err:?}");
        make_in("m/26'/77'/0'".into(), "elsewhere", None)
            .await
            .expect("outside the contexts' tree");
        // Of another seed the record says nothing of the key made there now.
        let row = "key:known";
        let mut known: KeyRecord = h.keys_ks.get(row).await.unwrap().unwrap();
        known.seed_id = Some(41);
        h.keys_ks.insert(row, &known).await.unwrap();
        h.keys_ks.remove("key:known-too").await.unwrap();
        let err = make(format!("{base}/7'"), "other-seed").await;
        assert!(matches!(err, Err(AppError::Conflict(_))), "{err:?}");
    }

    #[tokio::test]
    async fn create_key_rejects_separator_shaped_key_id() {
        // Caller-supplied key_ids must not be able to take VM-shaped or
        // namespace-colliding names; those are minted by internal paths
        // only. Kid shapes (`did:...#key-0`) are the concrete attack.
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        for bad in ["did:web:example.com#key-0", "key:sneaky", "a/b", "x y"] {
            let err = create_key(
                &h.keys_ks,
                &h.internal_ks,
                &h.contexts_ks,
                &h.engine,
                &h.audit,
                &h.acl_ks,
                &auth,
                CreateKeyParams {
                    owner_handle: None,
                    internal: false,
                    key_type: KeyType::Ed25519,
                    derivation_path: None,
                    key_id: Some(bad.into()),
                    mnemonic: None,
                    label: None,
                    context_id: Some("test-ctx".into()),
                },
                "test",
            )
            .await
            .expect_err("separator-shaped key_id must be rejected");
            assert!(matches!(err, AppError::Validation(_)), "{bad}: {err:?}");
        }
    }

    #[tokio::test]
    async fn import_key_refuses_duplicate_key_id() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        let first = import_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.engine,
            &h.audit,
            &auth,
            ImportKeyParams {
                owner_handle: None,
                key_type: KeyType::Ed25519,
                private_key_bytes: vec![0x11u8; 32],
                label: Some("shared-name".into()),
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("first import succeeds");

        let err = import_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.engine,
            &h.audit,
            &auth,
            ImportKeyParams {
                owner_handle: None,
                key_type: KeyType::Ed25519,
                private_key_bytes: vec![0x22u8; 32],
                label: Some("shared-name".into()),
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect_err("duplicate import key_id must be refused");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        // The winner's record AND secret must be intact: the loser must
        // not have overwritten the stored ciphertext before failing.
        let record: KeyRecord = h
            .keys_ks
            .get(keys::store_key("shared-name"))
            .await
            .unwrap()
            .expect("first import's record still present");
        assert_eq!(record.public_key, first.public_key);
        let secret = h
            .engine
            .imported_secret(&h.imported_ks, &h.keys_ks, "shared-name", "ed25519")
            .await
            .expect("first import's secret still decryptable");
        assert_eq!(secret.as_slice(), &[0x11u8; 32]);
    }

    /// A revocation cut short between the record and the secret is finished by
    /// the next one, which still says that the key is revoked.
    #[tokio::test]
    async fn a_second_revocation_destroys_an_imported_secret_left_behind() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        import_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.engine,
            &h.audit,
            &auth,
            ImportKeyParams {
                key_type: KeyType::Ed25519,
                private_key_bytes: vec![0x11u8; 32],
                label: Some("left-behind".into()),
                context_id: Some("test-ctx".into()),
                owner_handle: None,
            },
            "test",
        )
        .await
        .expect("imported");
        let row = keys::store_key("left-behind");
        let mut record: KeyRecord = h.keys_ks.get(row.clone()).await.unwrap().unwrap();
        record.status = KeyStatus::Revoked;
        h.keys_ks.insert(row, &record).await.unwrap();
        assert_eq!(h.imported_ks.prefix_iter_raw("").await.unwrap().len(), 1);

        // Without the seed it cannot be told whose it is, and stays.
        revoke_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.audit,
            &auth,
            "left-behind",
            None,
            "test",
        )
        .await
        .expect_err("already revoked");
        assert_eq!(h.imported_ks.prefix_iter_raw("").await.unwrap().len(), 1);

        revoke_key_in(
            &h.keys_ks,
            KeySecrets {
                imported_ks: &h.imported_ks,
                internal_ks: &h.internal_ks,
                engine: Some(&h.engine),
            },
            &h.audit,
            &auth,
            "left-behind",
            None,
            "test",
        )
        .await
        .expect_err("already revoked");
        assert!(h.imported_ks.prefix_iter_raw("").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rename_key_rejects_separator_shaped_new_key_id() {
        // rename is the other wire path that takes a caller-supplied id;
        // it must not be a bypass around create_key's validation.
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &auth,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: Some("plain-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create succeeds");

        // `keys/rename/0.2` item 3a: a DID-URL `newKeyId` is the declared
        // `keys:invalidArgument`, decided before the key is looked up.
        let err = rename_key_typed(
            &h.keys_ks,
            &h.audit,
            &auth,
            "plain-key",
            "did:web:example.com#key-0",
            "test",
        )
        .await
        .expect_err("VM-shaped rename target must be rejected");
        assert!(
            matches!(&err, KeyRenameError::InvalidArgument(m) if m.contains("DID URL")),
            "got {err:?}"
        );
        let err = rename_key_typed(
            &h.keys_ks,
            &h.audit,
            &auth,
            "no-such-key",
            "did:web:example.com#key-0",
            "test",
        )
        .await
        .expect_err("a DID-URL target is refused whatever key it names");
        assert!(
            matches!(err, KeyRenameError::InvalidArgument(_)),
            "got {err:?}"
        );
        // Any other unusable name is still the identifier gate's.
        let err = rename_key_typed(&h.keys_ks, &h.audit, &auth, "plain-key", "a/b", "test")
            .await
            .expect_err("a separator-shaped name must be rejected");
        assert!(
            matches!(err, KeyRenameError::Other(AppError::Validation(_))),
            "got {err:?}"
        );

        let still_there: Option<KeyRecord> =
            h.keys_ks.get(keys::store_key("plain-key")).await.unwrap();
        assert!(still_there.is_some(), "record must remain at the old id");
    }

    /// VTI-KEY-021: `keys/create` records a free-standing key, whatever the
    /// caller asks, and a free-standing key keeps that purpose — and stays
    /// renamable — through a rename.
    #[tokio::test]
    async fn vti_key_021_purpose_is_set_at_creation_and_survives_a_rename() {
        use vta_sdk::keys::KeyPurpose;
        let h = TestHarness::new().await;
        let created = mint_derived(&h, "plain-purpose").await;
        assert_eq!(created.purpose, Some(KeyPurpose::FreeStanding));

        rename_key(
            &h.keys_ks,
            &h.audit,
            &h.super_admin_auth(),
            "plain-purpose",
            "still-free-standing",
            "test",
        )
        .await
        .expect("a free-standing key is renamed");
        let renamed: KeyRecord = h
            .keys_ks
            .get(keys::store_key(&vta_keys::owner::storage_id(
                vta_keys::owner::VTA_HANDLE,
                "still-free-standing",
            )))
            .await
            .unwrap()
            .expect("the renamed record");
        assert_eq!(renamed.purpose, Some(KeyPurpose::FreeStanding));
        assert!(!renamed.is_bound_to_a_did_document());
    }

    /// Store a key record at `key_id` with `purpose` — `None` writes a record
    /// as it was stored before purposes existed.
    async fn plant_purposed(
        h: &TestHarness,
        key_id: &str,
        purpose: Option<vta_sdk::keys::KeyPurpose>,
    ) {
        vta_keys::save_key_record(
            &h.keys_ks,
            key_id,
            "m/26'/2'/0'/7'",
            KeyType::Ed25519,
            "z6MkPlantedKey",
            key_id,
            Some("test-ctx"),
            None,
            purpose.unwrap_or(vta_sdk::keys::KeyPurpose::FreeStanding),
        )
        .await
        .unwrap();
        if purpose.is_none() {
            let mut legacy: KeyRecord = h
                .keys_ks
                .get(keys::store_key(key_id))
                .await
                .unwrap()
                .expect("planted");
            legacy.purpose = None;
            h.keys_ks
                .insert(keys::store_key(key_id), &legacy)
                .await
                .unwrap();
        }
    }

    /// Rename `key_id` with an audit sink that keeps its rows, returning the
    /// outcome and the rows.
    async fn rename_recorded(
        h: &TestHarness,
        key_id: &str,
        new_key_id: &str,
    ) -> (
        Result<RenameKeyResultBody, KeyRenameError>,
        Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>,
    ) {
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();
        let out = rename_key_typed(
            &h.keys_ks,
            &audit,
            &h.super_admin_auth(),
            key_id,
            new_key_id,
            "test",
        )
        .await;
        let rows = sink.rows.lock().await.clone();
        (out, rows)
    }

    /// The refusal of renaming `key_id`, a key of a DID document: refused in
    /// the operation as `keys:invalidArgument` (`keys/rename/0.2` item 3a),
    /// with the fix in the message, one `denied` audit row, and the record
    /// left where it was.
    async fn assert_rename_refused(h: &TestHarness, key_id: &str) {
        let (out, rows) = rename_recorded(h, key_id, "a-bare-name").await;
        let err = out.expect_err("a DID document's key must not be renamed");
        assert!(
            matches!(&err, KeyRenameError::InvalidArgument(m)
                if m.contains(key_id) && m.contains("realign-keys")),
            "{key_id}: {err:?}"
        );
        assert_eq!(rows.len(), 1, "{key_id}: one audit row: {rows:?}");
        let row = &rows[0];
        assert_eq!(row.action, "key.rename");
        assert_eq!(row.outcome, "denied");
        assert_eq!(row.resource.as_deref(), Some(key_id));
        assert!(
            row.detail.as_deref().is_some_and(|d| d.contains(key_id)),
            "{row:?}"
        );
        assert!(
            h.keys_ks
                .get::<KeyRecord>(keys::store_key(key_id))
                .await
                .unwrap()
                .is_some(),
            "{key_id}: the record stays at its DID URL"
        );
        assert!(
            h.keys_ks
                .get::<KeyRecord>(keys::store_key("a-bare-name"))
                .await
                .unwrap()
                .is_none(),
            "{key_id}: nothing lands at the new name"
        );
    }

    /// VTI-KEY-021, CONVENTIONS §6.1: a DID's verification-method key is named
    /// by its DID URL, and the DID finds it by that id — never renamed.
    #[tokio::test]
    async fn vti_key_021_a_did_verification_method_key_is_never_renamed() {
        let h = TestHarness::new().await;
        let vm_id = "did:webvh:QmScid:example.com#key-0";
        plant_purposed(
            &h,
            vm_id,
            Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod),
        )
        .await;
        assert_rename_refused(&h, vm_id).await;
    }

    /// VTI-KEY-021: a DID's update key (a `did:webvh` pre-rotation key) is
    /// refused the same way.
    #[tokio::test]
    async fn vti_key_021_a_did_update_key_is_never_renamed() {
        let h = TestHarness::new().await;
        let update_id = "did:webvh:QmScid:example.com#pre-rotation-0";
        plant_purposed(&h, update_id, Some(vta_sdk::keys::KeyPurpose::DidUpdate)).await;
        assert_rename_refused(&h, update_id).await;
    }

    /// A record written before purposes existed and not yet backfilled is
    /// read by its id: a DID URL other than a `did:key`'s own is a key of that
    /// DID, and is refused.
    #[tokio::test]
    async fn vti_key_021_a_legacy_unmarked_did_url_record_is_never_renamed() {
        let h = TestHarness::new().await;
        let vm_id = "did:webs:example.com:EAbc#EKeyZero";
        plant_purposed(&h, vm_id, None).await;
        assert_rename_refused(&h, vm_id).await;
    }

    /// An administrator's credential (a `did:key`'s own key), marked or from
    /// before purposes, and a free-standing key are not a DID document's keys:
    /// each is still renamed, and the rename is audited as a success.
    #[tokio::test]
    async fn vti_key_021_keys_of_no_did_document_are_still_renamed() {
        let h = TestHarness::new().await;
        let admin = "did:key:z6MkAdminCred#z6MkAdminCred";
        let legacy_did_key = "did:key:z6MkLegacy#z6MkLegacy";
        plant_purposed(&h, admin, Some(vta_sdk::keys::KeyPurpose::AdminCredential)).await;
        plant_purposed(&h, legacy_did_key, None).await;
        mint_derived(&h, "free-standing").await;

        for (from, to) in [
            (admin, "admin-credential"),
            (legacy_did_key, "legacy-did-key"),
            ("free-standing", "free-standing-2"),
        ] {
            let (out, rows) = rename_recorded(&h, from, to).await;
            assert_eq!(out.expect("renamed").key_id, to, "{from}");
            assert!(
                rows.iter()
                    .any(|r| r.action == "key.rename" && r.outcome == "success"),
                "{from}: {rows:?}"
            );
        }
    }

    #[tokio::test]
    async fn import_key_rejects_separator_shaped_label_as_key_id() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        let err = import_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.engine,
            &h.audit,
            &auth,
            ImportKeyParams {
                owner_handle: None,
                key_type: KeyType::Ed25519,
                private_key_bytes: vec![0x11u8; 32],
                label: Some("evil:label".into()),
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect_err("label used as key_id must pass identifier validation");
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn test_create_key_ed25519() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        let result = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &auth,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: Some("test-ed25519".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create_key should succeed");

        assert_eq!(result.key_type, KeyType::Ed25519);
        assert_eq!(result.status, KeyStatus::Active);
        assert!(
            !result.public_key.is_empty(),
            "public_key must be non-empty"
        );
        assert_eq!(result.key_id, "test-ed25519");
    }

    #[tokio::test]
    async fn test_create_key_p256() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        let result = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &auth,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::P256,
                derivation_path: None,
                key_id: Some("test-p256".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create_key should succeed");

        assert_eq!(result.key_type, KeyType::P256);
        assert_eq!(result.status, KeyStatus::Active);
        assert!(
            !result.public_key.is_empty(),
            "public_key must be non-empty"
        );
        assert_eq!(result.key_id, "test-p256");
    }

    /// Regression test for the missing role floor on `get_key` /
    /// `list_keys`. A Monitor-role caller (intended for metrics +
    /// health endpoints only) must not be able to read key records,
    /// even when context filtering would otherwise let them through.
    #[tokio::test]
    async fn get_key_and_list_keys_reject_monitor_role() {
        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

        // Plant a key under test-ctx so there's something to read.
        let key = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &admin,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: Some("monitor-floor-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("seed key");

        // Monitor role with the same context scope still must be refused
        // by the role floor — the floor sits above the per-record context
        // check intentionally so DIDComm callers hit it too.
        let monitor = AuthClaims {
            did: "did:key:zMonitor".into(),
            role: Role::Monitor,
            allowed_contexts: vec!["test-ctx".into()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };

        let get_err = get_key(&h.keys_ks, &monitor, &key.key_id, "test")
            .await
            .expect_err("monitor must not get_key");
        assert!(
            matches!(get_err, AppError::Forbidden(_)),
            "expected Forbidden, got {get_err:?}"
        );

        let list_err = list_keys(
            &h.keys_ks,
            &monitor,
            ListKeysParams {
                owner_handle: None,
                status: None,
                context_id: None,
                cursor: None,
                limit: None,
            },
            "test",
        )
        .await
        .expect_err("monitor must not list_keys");
        assert!(
            matches!(list_err, AppError::Forbidden(_)),
            "expected Forbidden, got {list_err:?}"
        );

        // Sanity check: a Reader-role caller in the same context CAN
        // read — the floor is "at least Reader", not "Admin only".
        let reader = AuthClaims {
            did: "did:key:zReader".into(),
            role: Role::Reader,
            allowed_contexts: vec!["test-ctx".into()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        get_key(&h.keys_ks, &reader, &key.key_id, "test")
            .await
            .expect("reader-role caller can get_key");
    }

    /// `keys/list` pages in storage order and resumes after the cursor's row,
    /// so it never compares key ids (post-quantum-vta design note, §5.1.1):
    /// every record is served exactly once across pages, and a row whose
    /// record names another key id is not served at all.
    #[tokio::test]
    async fn list_keys_pages_in_storage_order_and_skips_misfiled_rows() {
        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();
        let mut created = Vec::new();
        for i in 0..5 {
            let key = create_key(
                &h.keys_ks,
                &h.internal_ks,
                &h.contexts_ks,
                &h.engine,
                &h.audit,
                &h.acl_ks,
                &admin,
                CreateKeyParams {
                    owner_handle: None,
                    internal: false,
                    key_type: KeyType::Ed25519,
                    derivation_path: None,
                    key_id: Some(format!("page-key-{i}")),
                    mnemonic: None,
                    label: None,
                    context_id: Some("test-ctx".into()),
                },
                "test",
            )
            .await
            .expect("create key");
            created.push(key);
        }
        // A record filed under another key id's row.
        let mut misfiled = created[0].clone();
        misfiled.key_id = "page-key-elsewhere".into();
        h.keys_ks
            .insert(keys::store_key("page-key-misfiled"), &misfiled)
            .await
            .unwrap();

        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = list_keys(
                &h.keys_ks,
                &admin,
                ListKeysParams {
                    owner_handle: None,
                    status: None,
                    context_id: Some("test-ctx".into()),
                    cursor: cursor.take(),
                    limit: Some(2),
                },
                "test",
            )
            .await
            .expect("list page");
            assert!(page.keys.len() <= 2);
            seen.extend(page.keys.into_iter().map(|k| k.key_id));
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let mut want: Vec<String> = created.into_iter().map(|k| k.key_id).collect();
        let mut got = seen.clone();
        want.sort();
        got.sort();
        assert_eq!(got, want, "every record once, none misfiled: {seen:?}");
    }
}
