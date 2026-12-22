//! Offline state-assembly helpers.
//!
//! Read the VTA's local keystore / context / ACL / webvh state directly and
//! produce the same wire-shape bundles that the equivalent `VtaClient` flows
//! build over REST. Used by on-host `vta context reprovision` and
//! `vta keys bundle` CLIs — the cold-start / air-gapped case where PNM
//! cannot reach the VTA over the network.
//!
//! The output shapes (`DidSecretsBundle`, `ContextProvisionBundle`) are
//! identical to what `VtaClient::fetch_did_secrets_bundle` and
//! `vta_cli_common::commands::contexts::cmd_context_reprovision` produce,
//! so downstream `vta_cli_common::sealed_producer::emit_did_secrets_bundle` /
//! `emit_context_provision_bundle` seal + print them the same way.
//!
//! All functions here are pure reads — they do not mutate state. The only
//! write path used by the reprovision flow (creating an ACL entry for the
//! admin DID if none exists) is done via `super::acl::create_acl` in the
//! caller, kept out of this module so its boundaries stay "fetch state".

use tracing::debug;

use super::keys::ExportChannel;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::store::KeyspaceHandle;
use vta_sdk::context_provision::{ContextProvisionBundle, ProvisionedDid};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry, select_secret_kid};
use vta_sdk::keys::KeyStatus;

/// Dependencies for the offline state-assembly helpers.
///
/// Borrowed from `AppState` (or built directly from a CLI-opened store)
/// so the caller doesn't have to thread eight keyspaces through every
/// signature.
pub struct ExportDeps<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    pub imported_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub acl_ks: &'a KeyspaceHandle,
    #[cfg(feature = "webvh")]
    pub webvh_ks: &'a KeyspaceHandle,
    /// The `did:webs` records, whose key event logs give such a DID's current
    /// document: what a bundle for one is checked against.
    pub webs_ks: &'a KeyspaceHandle,
    pub engine: &'a crate::keys::engine::KeyEngine,
}

/// Every private key of `context_id`'s own DID, for the service that operates it.
///
/// # Why this exists as one operation
///
/// A service that the VTA holds an identity for has to hold that DID's private keys to
/// decrypt what is addressed to it — it cannot ask the VTA per frame. So it fetches them at
/// startup, in one call, with one authorization decision.
///
/// # `KeyExport`, and why a role floor was not enough (VTI-VTA-003)
///
/// This is an export: the keys leave the VTA and stay with the caller after its authority
/// is withdrawn. VTI-VTA-003 requires that such an export "MUST be gated by a capability
/// distinct from the capability to use the key, and MUST be audited". So the gate is
/// [`vti_common::acl::Capability::KeyExport`] — the same capability `keys/export-secret` requires — and not
/// the `Application` role floor this task used to have (#1625), which let any principal
/// that could *use* a context's keys also *take* them.
///
/// `KeyExport` is derived by `admin` alone (#1619), so the principal that operates a
/// context's DID is an administrator **scoped to that context** — which is what
/// `provision-integration` already mints for the mediator, did-hosting and the VTC. The gate
/// reads the caller's **entry**, so a narrowing that removes `key-export` from an admin stops
/// the very next fetch (the rule every capability gate follows since #1279).
///
/// Scope is still checked separately, and neither check is this function being careful —
/// both are checks the keys surface already makes:
///
/// - [`AuthClaims::require_context`], inside [`build_did_secrets_bundle`], on the context
///   asked for — so an admin of another context is refused before a single key is read,
///   and before the context is even looked up. The entitlement is a scope, not a rank;
/// - the per-key context gate and `key.secret_export` audit record of
///   [`super::keys::release_context_key`] (the same release as
///   [`super::keys::get_key_secret`], minus the capability read the bundle did once) —
///   the "MUST be audited" half of VTI-VTA-003; each row says which authority released it.
///
/// The capability gate runs before either, and its answer does not depend on whether the
/// context exists, so a refused caller learns nothing about ids it may not reach.
///
/// # The context's owner
///
/// The recorded provisioner of exactly this context (not a descendant, parent or sibling),
/// still holding `context-create`, may fetch without `key-export`
/// ([`super::keys::is_context_owner`]), but gets only what [`owner_release_set`] clears:
/// verification-method keys of the DID, with the whole release refused when the DID or a key
/// is an ACL subject or a key is the log's update authority. `keys/export-secret` stays
/// `key-export` alone.
///
/// # Why it delegates
///
/// [`build_did_secrets_bundle`] is the whole of the traversal, and the only thing that
/// differs between its two callers is the gate: the offline export path runs as a local
/// super-admin, while `vta/contexts/secrets/1.0` is reachable over the wire. A second
/// traversal here would be a second set of rules to keep in step — which key ids are
/// verification methods of the DID, which secrets are excluded, how the pages are walked —
/// and those rules are exactly the part that must not drift.
pub async fn get_context_secrets(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
) -> Result<DidSecretsBundle, AppError> {
    let authority = super::keys::context_release_authority(
        deps.acl_ks,
        deps.contexts_ks,
        auth,
        "vta/contexts/secrets",
        context_id,
    )
    .await?;
    let bundle = build_bundle(deps, auth, context_id, channel, Some(authority.clone())).await?;
    tracing::info!(
        channel = channel.audit_channel(),
        context = %context_id,
        did = %bundle.did,
        keys = bundle.secrets.len(),
        authority = ?authority.audit_detail(),
        "context secrets released to the service that operates them"
    );
    Ok(bundle)
}

/// Build a [`DidSecretsBundle`] for `context_id` by enumerating active
/// keys in the local store and loading each secret.
///
/// Mirrors [`vta_sdk::client::VtaClient::fetch_did_secrets_bundle`] —
/// same traversal (context → active keys → secret per key), same kid
/// selection via [`vta_sdk::did_secrets::select_secret_kid`]. Secrets
/// that aren't verification methods of the context DID (admin `did:key`
/// rolled into the same context, free-text-labelled records) are
/// excluded; including them would corrupt the operating-secret set the
/// mediator matches inbound JWE recipients against. So are the DID's update
/// keys (`#pre-rotation-<n>`): the VTA signs the DID's log, and the service
/// that operates the DID's keys has no use for them.
pub async fn build_did_secrets_bundle(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    export_channel: ExportChannel<'_>,
) -> Result<DidSecretsBundle, AppError> {
    build_bundle(deps, auth, context_id, export_channel, None).await
}

/// [`build_did_secrets_bundle`]; with `Some(authority)` the caller has already
/// passed the release gate for the whole bundle, so each key is released under it
/// without re-reading the caller's entry. `None` gates every key on `key-export`.
async fn build_bundle(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    export_channel: ExportChannel<'_>,
    authority: Option<super::keys::ReleaseAuthority>,
) -> Result<DidSecretsBundle, AppError> {
    let channel = export_channel.audit_channel();
    auth.require_context(context_id)?;

    let ctx = crate::contexts::get_context(deps.contexts_ks, context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context not found: {context_id}")))?;
    let did = ctx.did.clone().ok_or_else(|| {
        AppError::Validation(format!("context '{context_id}' has no DID assigned"))
    })?;

    // Page through active keys in the context. `list_keys` already
    // applies context-access gating based on `auth`; we only traverse
    // what the caller is allowed to see. Collected first, so an owner's checks
    // (below) run over every key before any is released.
    let mut all_keys = Vec::new();
    let page_size = 100u64;
    let mut cursor: Option<String> = None;
    loop {
        let page = super::keys::list_keys(
            deps.keys_ks,
            auth,
            super::keys::ListKeysParams {
                owner_handle: None,
                cursor: cursor.take(),
                limit: Some(page_size),
                status: Some(KeyStatus::Active),
                context_id: Some(context_id.to_string()),
            },
            channel,
        )
        .await?;
        if page.keys.is_empty() {
            break;
        }
        all_keys.extend(page.keys);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    let mut secrets = Vec::new();
    {
        let mut owner_keys: Option<std::collections::BTreeSet<String>> = None;
        if authority.as_ref().is_some_and(|a| a.is_owner()) {
            owner_keys = Some(
                owner_release_set(deps, auth, context_id, &did, &all_keys, export_channel).await?,
            );
        }
        for key in &all_keys {
            // Update authority is never an operating key (VTI-KEY-021): with
            // a `did:webvh`'s pre-rotated key a service could write the next
            // entry of the identifier's log. Left out before its secret is
            // loaded, so none is derived or audited as exported.
            if key.effective_purpose() == Some(vta_sdk::keys::KeyPurpose::DidUpdate) {
                debug!(
                    channel,
                    %context_id,
                    key_id = %key.key_id,
                    "excluding a DID update key from the did-secrets bundle"
                );
                continue;
            }
            // A key-role identity's `attestation` and `update` keys are never
            // exported (CONVENTIONS §5.5 item 2; VTI-KEY-110): they are not
            // operating secrets, so the bundle leaves them out rather than
            // failing for the whole context. The export door below refuses
            // them anyway; this only keeps them from sinking the bundle of a
            // level-2 identity's operating keys (operational, messaging).
            if crate::operations::dids::role_keys::binding(deps.keys_ks, &key.key_id)
                .await?
                .is_some_and(|b| b.export.never_exportable)
            {
                debug!(
                    channel,
                    %context_id,
                    key_id = %key.key_id,
                    "excluding a never-exportable role key from the did-secrets bundle"
                );
                continue;
            }
            // An owner releases only the set `owner_release_set` cleared.
            if let Some(set) = &owner_keys
                && !set.contains(&key.key_id)
            {
                continue;
            }
            let secret = match &authority {
                Some(authority) => {
                    super::keys::release_context_key(
                        deps.keys_ks,
                        deps.imported_ks,
                        deps.contexts_ks,
                        deps.engine,
                        deps.audit,
                        auth,
                        &key.key_id,
                        export_channel,
                        authority,
                    )
                    .await?
                }
                None => {
                    super::keys::get_key_secret(
                        deps.keys_ks,
                        deps.imported_ks,
                        deps.contexts_ks,
                        deps.acl_ks,
                        deps.engine,
                        deps.audit,
                        auth,
                        &key.key_id,
                        export_channel,
                    )
                    .await?
                }
            };
            // The kid a mediator matches inbound JWE recipients against MUST be
            // a verification-method id of *this* context's DID. Resolve it from
            // the authoritative store key_id (falling back to the label only
            // when the label is itself a strict VM id); drop anything that
            // isn't a VM id of `did`. Identical contract to the online
            // `VtaClient::fetch_did_secrets_bundle` — shared helper.
            match select_secret_kid(&did, &secret.key_id, key.label.as_deref()) {
                Some(key_id) => secrets.push(SecretEntry {
                    key_id,
                    key_type: secret.key_type,
                    private_key_multibase: secret.private_key_multibase,
                }),
                None => {
                    debug!(
                        channel,
                        %context_id,
                        %did,
                        key_id = %secret.key_id,
                        label = key.label.as_deref().unwrap_or(""),
                        "excluding secret from did-secrets bundle: not a verification \
                         method of the context DID (e.g. an admin did:key minted into \
                         this context, or a free-text-labelled key). Including it would \
                         corrupt the DIDComm operating-secret set and break the \
                         mediator's exact-match recipient lookup."
                    );
                }
            }
        }
    }

    // The DID's operating keys now have a holder outside this VTA: recorded
    // before they leave, so a later change that would remove or replace one
    // of them is refused unless acknowledged (VTI-KEY-227, VTI-KEY-233;
    // `did_webvh::holder_guard`). Refusing on a failed write, as the export's
    // audit row does: the guard is only as good as its evidence.
    #[cfg(feature = "webvh")]
    if !secrets.is_empty() {
        crate::webvh_store::mark_secrets_exported(deps.webvh_ks, &did, channel).await?;
    }
    let mut bundle = DidSecretsBundle { did, secrets };
    restrict_to_webs_document(deps, &mut bundle).await;
    debug!(channel, %context_id, did = %bundle.did, secret_count = bundle.secrets.len(), "built did-secrets bundle from local store");
    Ok(bundle)
}

/// The key ids a context's **owner** may take, decided over every key of the
/// context **before any is released**, so a refusal made here leaves no export
/// row behind. (A failure inside the release itself, after this, can leave the
/// rows of the keys released before it.)
///
/// An owner gets a narrower set than an admin: only a key that
///
/// - is recorded as a verification method of the DID (`DidVerificationMethod`)
///   and whose **key id** names it as one of `did` (a label is not enough), and
/// - is not a never-exportable role key.
///
/// Update keys, credentials and free-standing keys are not in it, and are never
/// loaded. The whole release is **refused** (fail closed, audited as a `denied`
/// `key.secret_export` row) if any of these holds:
///
/// - the channel is not end-to-end confidential (REST), even when the set is empty;
/// - the DID is a `did:key` (the key *is* the DID, and may be an ACL subject), or
///   anything but a `did:webvh` or `did:scid` whose log this VTA holds;
/// - the DID, or its `did:scid`/`did:webvh` alias, is an ACL subject — releasing
///   its keys would let the owner authenticate as that entry;
/// - a key of the set is an ACL subject as its own `did:key`;
/// - a key of the set is the head's **update authority**: in its update keys when
///   no pre-rotation commits the next key, else the key whose hash is committed
///   (a level-1 `did:webvh` without pre-rotation uses its signing key as its
///   update key, so the owner could write the log);
/// - the ACL, the log or a key's state cannot be read, a key is internal, held
///   for rotation or marked non-exportable. (Reach is bounded by `list_keys`,
///   which only lists keys the caller's scope covers, and again at release.)
async fn owner_release_set(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    did: &str,
    keys: &[vta_sdk::keys::KeyRecord],
    export_channel: ExportChannel<'_>,
) -> Result<std::collections::BTreeSet<String>, AppError> {
    let channel = export_channel.audit_channel();
    let refuse = |why: String| async move {
        tracing::warn!(
            security_alert = true, caller = %auth.did, context = %context_id, reason = %why,
            "release to a context's owner refused"
        );
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            "key.secret_export",
            &auth.did,
            Some(context_id),
            "denied",
            Some(channel),
            Some(context_id),
            Some("authority=context-owner"),
        )
        .await;
        AppError::Forbidden(format!("release to the context's owner refused: {why}"))
    };

    if let ExportChannel::HopByHop(_) = export_channel {
        return Err(refuse(
            "a private key is released only over DIDComm or TSP, not REST/HTTPS".into(),
        )
        .await);
    }

    #[cfg(not(feature = "webvh"))]
    if did.starts_with("did:webvh:") || vta_sdk::did_scid::is_scid(did) {
        return Err(refuse("this build holds no did:webvh logs".into()).await);
    }

    // 1. The DID, under every name it is known by, is no ACL subject.
    let mut names = vec![did.to_string()];
    #[cfg(feature = "webvh")]
    let log_did: Option<String>;
    if let Some((bare, _)) = vta_sdk::did_scid::scid_forms(did) {
        names.push(bare);
    }
    if did.starts_with("did:webvh:") {
        #[cfg(feature = "webvh")]
        {
            log_did = Some(did.to_string());
        }
    } else if vta_sdk::did_scid::is_scid(did) {
        names.push(vta_sdk::did_scid::identity(did));
        #[cfg(feature = "webvh")]
        match crate::webvh_store::get_scid_identity(deps.webvh_ks, did).await {
            Ok(Some(identity)) => {
                names.push(identity.webvh_did.clone());
                log_did = Some(identity.webvh_did);
            }
            Ok(None) => return Err(refuse("the DID's log is not held here".into()).await),
            Err(_) => return Err(refuse("the DID's log could not be read".into()).await),
        }
    } else if did.starts_with("did:key:") {
        return Err(refuse(
            "a did:key context DID is the key itself and may be an access credential; \
             its keys are an administrator's to release"
                .into(),
        )
        .await);
    } else {
        return Err(refuse("only a did:webvh or did:scid context DID is served".into()).await);
    }
    for name in &names {
        match vti_common::acl::get_acl_entry(deps.acl_ks, name).await {
            Ok(None) => {}
            Ok(Some(_)) => return Err(refuse("the DID is an access credential".into()).await),
            Err(_) => return Err(refuse("the ACL could not be read".into()).await),
        }
    }

    // 2. The keys that would be released.
    let mut set = Vec::new();
    for key in keys {
        if key.effective_purpose() != Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod)
            || select_secret_kid(did, &key.key_id, None).is_none()
        {
            continue;
        }
        match crate::operations::dids::role_keys::binding(deps.keys_ks, &key.key_id).await {
            Ok(Some(b)) if b.export.never_exportable => continue,
            Ok(_) => {}
            Err(_) => return Err(refuse("a key's role binding could not be read".into()).await),
        }
        set.push(key);
    }

    // 3. Update authority in force.
    #[cfg(feature = "webvh")]
    let head = match &log_did {
        Some(log_did) => {
            match crate::operations::did_webvh::key_role_append::read_head(deps.webvh_ks, log_did)
                .await
            {
                Ok(Some(head)) => Some(head),
                Ok(None) => return Err(refuse("the DID's log is not held here".into()).await),
                Err(_) => return Err(refuse("the DID's log could not be read".into()).await),
            }
        }
        None => None,
    };
    for key in &set {
        match vti_common::acl::get_acl_entry(deps.acl_ks, &format!("did:key:{}", key.public_key))
            .await
        {
            Ok(None) => {}
            Ok(Some(_)) => {
                return Err(refuse(format!("key `{}` is an access credential", key.key_id)).await);
            }
            Err(_) => return Err(refuse("the ACL could not be read".into()).await),
        }
        #[cfg(feature = "webvh")]
        if let Some(head) = &head {
            // The head's own update authority, as `key_custody` reads it: the
            // update keys in force, or - once pre-rotation commits the next -
            // exactly the key whose hash is committed.
            let authority = if head.next_key_hashes.is_empty() {
                head.active_update_keys.contains(&key.public_key)
            } else {
                match affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(
                    &key.public_key,
                ) {
                    Ok(h) => head.next_key_hashes.contains(&h),
                    Err(_) => {
                        return Err(refuse("a key's public key could not be hashed".into()).await);
                    }
                }
            };
            if authority {
                return Err(refuse(format!(
                    "key `{}` is the DID's update authority",
                    key.key_id
                ))
                .await);
            }
        }
        if key.origin == vta_sdk::keys::KeyOrigin::Internal {
            return Err(refuse(format!("key `{}` is an internal key", key.key_id)).await);
        }
        if key.exportable == Some(false) {
            return Err(refuse(format!("key `{}` is marked non-exportable", key.key_id)).await);
        }
        if super::key_custody::require_key_in_force(
            deps.keys_ks,
            deps.audit,
            &auth.did,
            &key.key_id,
            channel,
        )
        .await
        .is_err()
        {
            return Err(refuse(format!("key `{}` is held out of use", key.key_id)).await);
        }
    }
    Ok(set.into_iter().map(|k| k.key_id.clone()).collect())
}

/// A `did:webs` bundle holds exactly the keys its current document lists,
/// led by the one it lists for authentication.
///
/// A `did:webs` names each key by the key (`<did>#<CESR key>`), and its key
/// records are named so; but its context also holds the key event log's
/// pre-rotated successor (`<did>#pre-rotation-<sn>`), an Ed25519 key under the
/// DID that is in no relationship of the document. Kept, it would hand the
/// service the key that controls the identifier's next rotation, and a reader
/// taking the first Ed25519 key could sign with a key no verifier accepts. The
/// document the VTA derives from its own log is the authority, as for every
/// node key (VTI-KEY-150); a `did:webs` the VTA does not hold is left as it
/// was.
async fn restrict_to_webs_document(deps: &ExportDeps<'_>, bundle: &mut DidSecretsBundle) {
    if !bundle.did.starts_with("did:webs:") {
        return;
    }
    let Some(document) =
        crate::self_keys::own_document(&bundle.did, None, Some(deps.webs_ks)).await
    else {
        return;
    };
    let listed: std::collections::BTreeSet<String> = document
        .get("verificationMethod")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|vm| vm.get("id").and_then(serde_json::Value::as_str))
        .map(|id| match id.strip_prefix('#') {
            Some(fragment) => format!("{}#{fragment}", bundle.did),
            None => id.to_string(),
        })
        .collect();
    bundle.secrets.retain(|entry| {
        let kept = listed.contains(&entry.key_id);
        if !kept {
            debug!(did = %bundle.did, key_id = %entry.key_id, "excluding a key the did:webs document does not list (a pre-rotated successor)");
        }
        kept
    });
    bundle.lead_with_trust_task_signing_key(&document);
}

/// Derive an admin [`CredentialBundle`] from an existing key in the
/// store. The key's private seed is loaded; the bundle + derived
/// `did:key` come from the shared
/// [`CredentialBundle::from_ed25519_seed_multibase`] helper so this
/// and the online path in
/// `vta-cli-common::commands::contexts::credential_from_key` can't
/// drift in their encoding choices.
///
/// Returns `(credential, admin_did)` where `admin_did` is the derived
/// `did:key:z6Mk...` string.
pub async fn credential_from_key_offline(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    key_id: &str,
    vta_did: &str,
    vta_url: Option<&str>,
    channel: &str,
) -> Result<(CredentialBundle, String), AppError> {
    let secret = super::keys::get_key_secret(
        deps.keys_ks,
        deps.imported_ks,
        deps.contexts_ks,
        deps.acl_ks,
        deps.engine,
        deps.audit,
        auth,
        key_id,
        // `_offline`: on-host, as the VTA's own OS user.
        ExportChannel::Local(channel),
    )
    .await?;
    CredentialBundle::from_ed25519_seed_multibase(&secret.private_key_multibase, vta_did, vta_url)
        .map_err(|e| AppError::Internal(format!("decode admin key secret: {e}")))
}

/// Inputs to [`build_context_provision_bundle`].
///
/// `key_id` names the existing key whose seed backs the exported admin
/// credential. The CLI caller is responsible for resolving it (explicit
/// `--key` flag, interactive prompt, or single-key auto-select) before
/// calling this function — the library stays UI-agnostic.
pub struct ContextReprovisionInputs {
    pub context_id: String,
    pub key_id: String,
}

/// Build a [`ContextProvisionBundle`] for an existing context.
///
/// Mirrors the online `cmd_context_reprovision` flow (minus the
/// interactive prompt): fetch context, build credential from the named
/// key, fetch the DID log + secrets when the context has a DID, stitch
/// together the bundle. The caller must separately ensure an ACL entry
/// exists for the derived `admin_did` via `super::acl::create_acl` when
/// the bundle is about to be sealed for a new admin.
///
/// `vta_did` and `vta_url` come from the caller's `AppConfig` — they
/// are metadata woven into the bundle so the consumer can reconnect
/// over REST/DIDComm after installing.
pub async fn build_context_provision_bundle(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    inputs: ContextReprovisionInputs,
    vta_did: &str,
    vta_url: Option<&str>,
    channel: &str,
) -> Result<ContextProvisionBundle, AppError> {
    let ContextReprovisionInputs { context_id, key_id } = inputs;
    auth.require_context(&context_id)?;
    // The context is checked before the key is exported, so a missing
    // context exports nothing.
    require_existing_context(deps, &context_id).await?;

    let (credential, admin_did) =
        credential_from_key_offline(deps, auth, &key_id, vta_did, vta_url, channel).await?;

    build_context_provision_bundle_with_credential(
        deps, auth, context_id, credential, admin_did, vta_did, vta_url, channel,
    )
    .await
}

async fn require_existing_context(
    deps: &ExportDeps<'_>,
    context_id: &str,
) -> Result<crate::contexts::ContextRecord, AppError> {
    crate::contexts::get_context(deps.contexts_ks, context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context not found: {context_id}")))
}

/// [`build_context_provision_bundle`] with an admin credential the caller
/// already holds, for an admin key minted outside the VTA (VTI-CLT-001): no
/// key record is read and no secret is exported for it. The caller registers
/// `admin_did`'s ACL entry.
#[allow(clippy::too_many_arguments)]
pub async fn build_context_provision_bundle_with_credential(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: String,
    credential: CredentialBundle,
    admin_did: String,
    vta_did: &str,
    vta_url: Option<&str>,
    channel: &str,
) -> Result<ContextProvisionBundle, AppError> {
    let (context_name, provisioned_did) =
        gather_context_did_material(deps, auth, &context_id, channel).await?;

    Ok(ContextProvisionBundle {
        context_id,
        context_name,
        vta_url: vta_url.map(String::from),
        vta_did: Some(vta_did.to_string()),
        credential,
        admin_did,
        did: provisioned_did,
    })
}

/// A context's name and, when it has a DID registered, that DID's material
/// (document, log entry, active-key secrets): what a context reprovision
/// hands over besides its admin identity. Requires access to the context.
pub async fn gather_context_did_material(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: &str,
) -> Result<(String, Option<ProvisionedDid>), AppError> {
    auth.require_context(context_id)?;
    let ctx = require_existing_context(deps, context_id).await?;

    #[cfg(feature = "webvh")]
    let provisioned_did = match ctx.did.as_deref() {
        Some(did_id) => {
            Some(fetch_did_material_offline(deps, auth, did_id, context_id, channel).await?)
        }
        None => None,
    };
    #[cfg(not(feature = "webvh"))]
    let provisioned_did = {
        let _ = channel;
        None
    };
    Ok((ctx.name, provisioned_did))
}

/// Load the DID document + log entry + all active-key secrets for a
/// DID that is registered in a context. Used by
/// [`build_context_provision_bundle`] when the context has a DID.
///
/// The key secrets come from [`build_did_secrets_bundle`] applied to
/// the same context, ensuring exact parity with the online path.
#[cfg(feature = "webvh")]
async fn fetch_did_material_offline(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    context_id: &str,
    channel: &str,
) -> Result<ProvisionedDid, AppError> {
    // Fetch the raw did.jsonl log from the local webvh store. `get_did_webvh`
    // with `include_log` returns a record whose `log` field holds the
    // serialized log string; parse it to extract the latest document
    // state.
    let log_result =
        super::did_webvh::get_did_webvh(deps.webvh_ks, auth, did, channel, true).await?;
    let log_entry = log_result.log;
    let did_document = log_entry
        .as_deref()
        .and_then(|log_str| serde_json::from_str::<serde_json::Value>(log_str).ok())
        .and_then(|v| v.get("state").cloned());

    let secrets_bundle =
        build_did_secrets_bundle(deps, auth, context_id, ExportChannel::Local(channel)).await?;
    Ok(ProvisionedDid {
        id: did.to_string(),
        did_document,
        log_entry,
        secrets: secrets_bundle.secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::keys::seed_store::PlaintextSeedStore;
    use crate::keys::seed_store::SeedStore;
    use crate::store::{KeyspaceHandle, Store};
    use std::path::PathBuf;
    use std::sync::Arc;
    use vti_common::acl::Capability;

    struct TestEnv {
        _dir: tempfile::TempDir,
        _store: Store,
        contexts_ks: KeyspaceHandle,
        keys_ks: KeyspaceHandle,
        imported_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        acl_ks: KeyspaceHandle,
        #[cfg(feature = "webvh")]
        webvh_ks: KeyspaceHandle,
        webs_ks: KeyspaceHandle,
        seed_store: Arc<dyn SeedStore>,
        engine: crate::keys::engine::KeyEngine,
        data_dir: PathBuf,
    }

    async fn open_env() -> TestEnv {
        let dir = tempfile::tempdir().expect("temp dir");
        let data_dir = dir.path().to_path_buf();
        let store = Store::open(&StoreConfig {
            data_dir: data_dir.clone(),
        })
        .expect("open store")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        TestEnv {
            contexts_ks: store.keyspace(crate::keyspaces::CONTEXTS).unwrap(),
            keys_ks: store.keyspace(crate::keyspaces::KEYS).unwrap(),
            imported_ks: store.keyspace(crate::keyspaces::IMPORTED_SECRETS).unwrap(),
            audit: vta_audit::shared_keyspace_sink(
                store.keyspace(crate::keyspaces::AUDIT).unwrap(),
            ),
            acl_ks: store.keyspace(crate::keyspaces::ACL).unwrap(),
            #[cfg(feature = "webvh")]
            webvh_ks: store.keyspace(crate::keyspaces::WEBVH).unwrap(),
            webs_ks: store.keyspace(crate::keyspaces::WEBS).unwrap(),
            seed_store: Arc::new(PlaintextSeedStore::new(&data_dir)),
            engine: crate::keys::engine::KeyEngine::new(Arc::new(PlaintextSeedStore::new(
                &data_dir,
            ))),
            _dir: dir,
            _store: store,
            data_dir,
        }
    }

    fn deps_of(env: &TestEnv) -> ExportDeps<'_> {
        ExportDeps {
            keys_ks: &env.keys_ks,
            contexts_ks: &env.contexts_ks,
            imported_ks: &env.imported_ks,
            audit: &env.audit,
            acl_ks: &env.acl_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &env.webvh_ks,
            webs_ks: &env.webs_ks,
            engine: &env.engine,
        }
    }

    fn super_admin() -> AuthClaims {
        AuthClaims {
            did: "did:key:zTestCli".into(),
            role: crate::acl::Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    /// A caller with a role and a set of contexts it may act in.
    ///
    /// The pair is the whole of the authorization model this task turns on:
    /// `role` is the floor and `allowed_contexts` is the scope, and a non-empty
    /// scope narrows even [`Role::Admin`] (only an *empty* list means "all").
    fn scoped(role: crate::acl::Role, contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: "did:key:zTestCaller".into(),
            role,
            allowed_contexts: contexts.iter().map(|c| (*c).to_string()).collect(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    #[tokio::test]
    async fn build_did_secrets_rejects_missing_context() {
        let env = open_env().await;
        let auth = super_admin();
        let err =
            build_did_secrets_bundle(&deps_of(&env), &auth, "nope", ExportChannel::Local("test"))
                .await
                .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
        let msg = err.to_string();
        assert!(msg.contains("nope"), "got: {msg}");
    }

    #[tokio::test]
    async fn build_did_secrets_rejects_context_without_did() {
        let env = open_env().await;
        let auth = super_admin();
        // Create a context but leave its DID field unset.
        crate::contexts::create_context(&env.contexts_ks, "no-did", "No DID Ctx")
            .await
            .expect("create context");

        let err = build_did_secrets_bundle(
            &deps_of(&env),
            &auth,
            "no-did",
            ExportChannel::Local("test"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got: {err:?}");
        assert!(err.to_string().contains("no DID assigned"));
    }

    #[tokio::test]
    async fn build_context_provision_requires_existing_context() {
        let env = open_env().await;
        let auth = super_admin();
        let err = build_context_provision_bundle(
            &deps_of(&env),
            &auth,
            ContextReprovisionInputs {
                context_id: "missing".into(),
                key_id: "did:key:zFake#zFake".into(),
            },
            "did:key:zVta",
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "got: {err:?}");
        assert!(err.to_string().contains("missing"));
    }

    // Keep this warning silenced: `data_dir` is only read in the
    // happy-path test hooks that land once a seed-bootstrap helper is
    // available to the test module.
    #[allow(dead_code)]
    fn _unused_data_dir(env: &TestEnv) -> &PathBuf {
        &env.data_dir
    }

    /// The DID a seeded context is given. Every operating key below is a
    /// verification method of it.
    const SEEDED_DID: &str = "did:webvh:QmScid:mediator.example.com:med";

    /// Stand up one context holding the three key records the bundle logic has
    /// to tell apart: two operating keys whose ids ARE verification methods of
    /// [`SEEDED_DID`], and an admin `did:key` minted into the same context whose
    /// VM id belongs to a *different* DID and whose label is free text.
    ///
    /// Shared by the kid-selection test and the authorization tests so the two
    /// cannot disagree about what a correctly-populated context looks like.
    async fn seed_context_with_keys(env: &TestEnv, context_id: &str) -> String {
        use crate::keys::paths::allocate_path;
        use crate::keys::{KeyRecord, store_key};
        use vta_sdk::keys::{KeyOrigin, KeyStatus, KeyType};

        // Seed the external store so derived keys can be minted + read back.
        env.seed_store
            .set(&[0xABu8; 32])
            .await
            .expect("seed the store");

        crate::contexts::create_context(&env.contexts_ks, context_id, "Mediator Ctx")
            .await
            .expect("create context");
        let mut rec = crate::contexts::get_context(&env.contexts_ks, context_id)
            .await
            .expect("get context")
            .expect("context exists");
        rec.did = Some(SEEDED_DID.to_string());
        crate::contexts::store_context(&env.contexts_ks, &rec)
            .await
            .expect("store did on context");

        // Mint a key record the way internal DID provisioning does: an
        // allocated path + a directly-written KeyRecord. VM-shaped key_ids are
        // exclusive to this internal path — the public create_key/import_key ops
        // reject them at validation. The stored public_key is not consulted by
        // the bundle (secrets are re-derived from the path), so a placeholder is
        // fine here.
        async fn mint_internal(
            env: &TestEnv,
            context_id: &str,
            base_path: &str,
            kid: &str,
            kt: KeyType,
            label: Option<&str>,
        ) {
            let path = allocate_path(&env.keys_ks, base_path)
                .await
                .expect("allocate path");
            let now = crate::clock::now();
            let record = KeyRecord {
                owner: None,
                owner_handle: None,
                exportable: None,
                key_id: kid.to_string(),
                derivation_path: path,
                key_type: kt,
                status: KeyStatus::Active,
                public_key: "zPlaceholderNotUnderTest".into(),
                label: label.map(String::from),
                context_id: Some(context_id.to_string()),
                seed_id: None,
                origin: KeyOrigin::Derived,
                purpose: None,
                created_at: now,
                updated_at: now,
            };
            env.keys_ks
                .insert(store_key(kid), &record)
                .await
                .expect("store key record");
        }

        for (suffix, kt) in [("#key-0", KeyType::Ed25519), ("#key-1", KeyType::X25519)] {
            mint_internal(
                env,
                context_id,
                &rec.base_path,
                &format!("{SEEDED_DID}{suffix}"),
                kt,
                None,
            )
            .await;
        }
        mint_internal(
            env,
            context_id,
            &rec.base_path,
            &format!("{ADMIN_DID_KEY}#z6Mkt6eNM38RhFfjSdmXBtT1SRL7sPgPZD1MkXZbwjYBhTLf"),
            KeyType::Ed25519,
            Some("admin DID for context med-ctx"),
        )
        .await;

        SEEDED_DID.to_string()
    }

    /// An admin `did:key` that gets minted into a service context in practice.
    /// Not a verification method of [`SEEDED_DID`], so it belongs in no bundle.
    const ADMIN_DID_KEY: &str = "did:key:z6Mkt6eNM38RhFfjSdmXBtT1SRL7sPgPZD1MkXZbwjYBhTLf";

    /// Happy-path coverage for the kid-selection contract: the offline
    /// bundle must carry exactly the keys whose ids are verification
    /// methods of the context DID, and must drop an admin `did:key`
    /// minted into the same context (a different DID, free-text label).
    ///
    /// Locks the wiring of [`select_secret_kid`] into the offline path —
    /// the per-decision rules are unit-tested in
    /// `vta_sdk::did_secrets`, but this proves `build_did_secrets_bundle`
    /// feeds it the authoritative store `key_id` (and the label) so a
    /// refactor can't silently re-include non-VM secrets and re-brick the
    /// mediator's exact-match recipient lookup (the storm.ws outage).
    #[tokio::test]
    async fn build_did_secrets_excludes_non_vm_admin_did_key() {
        let env = open_env().await;
        let did = seed_context_with_keys(&env, "med-ctx").await;

        let bundle = build_did_secrets_bundle(
            &deps_of(&env),
            &super_admin(),
            "med-ctx",
            ExportChannel::Local("test"),
        )
        .await
        .expect("bundle builds");

        assert_eq!(bundle.did, did);
        let expect_0 = format!("{did}#key-0");
        let expect_1 = format!("{did}#key-1");
        let mut kids: Vec<&str> = bundle.secrets.iter().map(|s| s.key_id.as_str()).collect();
        kids.sort_unstable();
        assert_eq!(
            kids,
            vec![expect_0.as_str(), expect_1.as_str()],
            "only the two VM-id operating keys belong in the bundle; the admin \
             did:key minted into the context must be excluded"
        );
        assert!(
            !bundle
                .secrets
                .iter()
                .any(|s| s.key_id.contains(ADMIN_DID_KEY)),
            "admin did:key must not appear in the operating-secret bundle"
        );
    }

    /// A `did:webvh`'s pre-rotated key authorizes the next entry of its log,
    /// so it never reaches the service: neither a record that states its
    /// purpose, nor one written before purposes existed, nor one renamed.
    #[tokio::test]
    async fn vti_key_021_a_did_webvh_bundle_carries_no_update_key() {
        use crate::keys::{KeyRecord, store_key};
        use vta_sdk::keys::{KeyOrigin, KeyPurpose, KeyStatus, KeyType};

        let env = open_env().await;
        let did = seed_context_with_keys(&env, "med-ctx").await;
        let rec = crate::contexts::get_context(&env.contexts_ks, "med-ctx")
            .await
            .unwrap()
            .unwrap();
        for (key_id, purpose) in [
            (format!("{did}#pre-rotation-0"), Some(KeyPurpose::DidUpdate)),
            (format!("{did}#pre-rotation-1"), None),
            (format!("{did}#renamed"), Some(KeyPurpose::DidUpdate)),
        ] {
            let path = crate::keys::paths::allocate_path(&env.keys_ks, &rec.base_path)
                .await
                .unwrap();
            let now = crate::clock::now();
            let record = KeyRecord {
                owner: None,
                owner_handle: None,
                exportable: None,
                key_id: key_id.clone(),
                derivation_path: path,
                key_type: KeyType::Ed25519,
                status: KeyStatus::Active,
                public_key: "zPlaceholderNotUnderTest".into(),
                label: None,
                context_id: Some("med-ctx".into()),
                seed_id: None,
                origin: KeyOrigin::Derived,
                purpose,
                created_at: now,
                updated_at: now,
            };
            env.keys_ks
                .insert(store_key(&key_id), &record)
                .await
                .unwrap();
        }

        let bundle = build_did_secrets_bundle(
            &deps_of(&env),
            &super_admin(),
            "med-ctx",
            ExportChannel::Local("test"),
        )
        .await
        .expect("bundle builds");
        let mut kids: Vec<&str> = bundle.secrets.iter().map(|s| s.key_id.as_str()).collect();
        kids.sort_unstable();
        assert_eq!(kids, [format!("{did}#key-0"), format!("{did}#key-1")]);
    }

    /// A mediator whose DID this VTA manages receives the hybrid post-quantum
    /// envelope with the ML-KEM-1024 key `vta/webvh/dids/update/1.4` minted
    /// for it, so `vta/contexts/secrets` must carry that key — once it is in
    /// force, and never while it is a staged (unpublished) record.
    #[tokio::test]
    async fn the_mediator_did_bundle_carries_its_ml_kem_1024_key_once_in_force() {
        use crate::keys::{KeyRecord, store_key};
        use vta_sdk::keys::{KeyOrigin, KeyStatus, KeyType};

        let env = open_env().await;
        let did = seed_context_with_keys(&env, "med-ctx").await;
        let rec = crate::contexts::get_context(&env.contexts_ks, "med-ctx")
            .await
            .unwrap()
            .unwrap();
        let path = crate::keys::paths::allocate_path(&env.keys_ks, &rec.base_path)
            .await
            .unwrap();
        let vm_id = format!("{did}#mlkem1024-0");
        let staged_id = format!("{vm_id}@rotating-00000000-0000-0000-0000-000000000000");
        let now = std::time::SystemTime::now();
        let record = |key_id: &str, status: KeyStatus| KeyRecord {
            owner: None,
            owner_handle: None,
            exportable: None,
            key_id: key_id.to_string(),
            derivation_path: path.clone(),
            key_type: KeyType::MlKem1024,
            status,
            public_key: "zPlaceholderNotUnderTest".into(),
            label: Some(vm_id.clone()),
            context_id: Some("med-ctx".into()),
            seed_id: None,
            origin: KeyOrigin::Derived,
            purpose: Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod),
            created_at: now,
            updated_at: now,
        };
        let kids = |bundle: &vta_sdk::did_secrets::DidSecretsBundle| {
            let mut kids: Vec<String> = bundle.secrets.iter().map(|s| s.key_id.clone()).collect();
            kids.sort_unstable();
            kids
        };

        // Staged: committed, not yet published — not exported.
        env.keys_ks
            .insert(
                store_key(&staged_id),
                &record(&staged_id, KeyStatus::Revoked),
            )
            .await
            .unwrap();
        let bundle = build_did_secrets_bundle(
            &deps_of(&env),
            &super_admin(),
            "med-ctx",
            ExportChannel::Local("test"),
        )
        .await
        .expect("bundle builds");
        assert!(
            !kids(&bundle).iter().any(|k| k.contains("mlkem1024")),
            "a staged key is not in force: {:?}",
            kids(&bundle)
        );

        // Promoted: exported under its method id, as an ML-KEM-1024 secret.
        env.keys_ks.remove(store_key(&staged_id)).await.unwrap();
        env.keys_ks
            .insert(store_key(&vm_id), &record(&vm_id, KeyStatus::Active))
            .await
            .unwrap();
        let bundle = build_did_secrets_bundle(
            &deps_of(&env),
            &super_admin(),
            "med-ctx",
            ExportChannel::Local("test"),
        )
        .await
        .expect("bundle builds");
        assert_eq!(
            kids(&bundle),
            vec![
                format!("{did}#key-0"),
                format!("{did}#key-1"),
                vm_id.clone()
            ],
        );
        let ml_kem = bundle
            .secrets
            .iter()
            .find(|s| s.key_id == vm_id)
            .expect("the ML-KEM-1024 key");
        assert_eq!(ml_kem.key_type, KeyType::MlKem1024);
    }

    // ---------------------------------------------------------------------
    // `get_context_secrets` — the Trust Task path.
    //
    // VTI-VTA-003: releasing a DID's private keys is an export, gated on
    // `KeyExport` (derived by admin alone) read from the caller's entry, and
    // bounded by scope. These tests used to assert the opposite — that an
    // `Application` could take the keys (#1625) — and are written so that
    // restoring the old role floor fails them.
    // ---------------------------------------------------------------------

    /// Store an entry for [`scoped`]'s caller so the gate reads it, as it does
    /// for every live caller.
    async fn store_caller(
        env: &TestEnv,
        role: crate::acl::Role,
        contexts: &[&str],
        capabilities: Vec<Capability>,
    ) -> AuthClaims {
        let auth = scoped(role.clone(), contexts);
        vti_common::acl::store_acl_entry(
            &env.acl_ks,
            &crate::acl::AclEntry::new(&auth.did, role, "did:key:zRoot")
                .with_contexts(auth.allowed_contexts.clone())
                .with_capabilities(capabilities),
        )
        .await
        .expect("store the caller's entry");
        auth
    }

    fn forbidden_message(err: AppError) -> String {
        match err {
            AppError::Forbidden(m) => m,
            other => panic!("expected Forbidden, got {other:?}"),
        }
    }

    /// The operator of a context's DID is an admin scoped to that context — what
    /// `provision-integration` mints — and it gets the context DID's operating
    /// keys, and only those.
    #[tokio::test]
    async fn vti_vta_003_a_context_admin_fetches_its_own_contexts_secrets() {
        let env = open_env().await;
        let did = seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Admin, &["med-ctx"], vec![]).await;

        let bundle = get_context_secrets(
            &deps_of(&env),
            &auth,
            "med-ctx",
            ExportChannel::EndToEnd("test"),
        )
        .await
        .expect("a context admin derives KeyExport");

        assert_eq!(bundle.did, did);
        let mut kids: Vec<&str> = bundle.secrets.iter().map(|s| s.key_id.as_str()).collect();
        kids.sort_unstable();
        assert_eq!(kids, vec![format!("{did}#key-0"), format!("{did}#key-1")]);
    }

    /// #1625: an `Application` in this very context may *use* its keys through
    /// the oracle, and must not thereby take them. The refusal names the fix.
    #[tokio::test]
    async fn vti_vta_003_an_application_in_the_context_is_refused() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Application, &["med-ctx"], vec![]).await;

        let msg = forbidden_message(
            get_context_secrets(
                &deps_of(&env),
                &auth,
                "med-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("Application does not carry KeyExport"),
        );
        assert!(msg.contains("key-export"), "{msg}");
        assert!(
            msg.contains(&format!(
                "pnm acl change-role --did {} --from application --to admin",
                auth.did
            )),
            "the refusal must print the exact fix: {msg}"
        );
    }

    /// An `Initiator` holds `Sign` and `KeyMint`, and #1619 deliberately withheld
    /// `KeyExport` from it. This path must not be the way round that.
    #[tokio::test]
    async fn vti_vta_003_an_initiator_in_the_context_is_refused() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Initiator, &["med-ctx"], vec![]).await;

        let msg = forbidden_message(
            get_context_secrets(
                &deps_of(&env),
                &auth,
                "med-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("Initiator does not carry KeyExport"),
        );
        assert!(msg.contains("--from initiator --to admin"), "{msg}");
    }

    /// The entry is read, so an admin narrowed without `key-export` is refused on
    /// the next call — which a role check would have let through. The fix
    /// restates the narrowing rather than suggesting `--capabilities-all`.
    #[tokio::test]
    async fn vti_vta_003_an_admin_narrowed_without_key_export_is_refused() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(
            &env,
            crate::acl::Role::Admin,
            &["med-ctx"],
            vec![Capability::Sign, Capability::KeyMint],
        )
        .await;

        let msg = forbidden_message(
            get_context_secrets(
                &deps_of(&env),
                &auth,
                "med-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("narrowed away, KeyExport is gone"),
        );
        assert!(
            msg.contains(&format!(
                "pnm acl update {} --capabilities sign,key-mint,key-export",
                auth.did
            )),
            "{msg}"
        );
    }

    /// Scope, not rank. An admin holds `KeyExport`, and it still reaches nothing
    /// outside its `allowed_contexts` — only an *empty* list means "all".
    #[tokio::test]
    async fn vti_vta_003_an_admin_of_another_context_is_refused() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Admin, &["some-other-ctx"], vec![]).await;

        let err = get_context_secrets(
            &deps_of(&env),
            &auth,
            "med-ctx",
            ExportChannel::EndToEnd("test"),
        )
        .await
        .expect_err("admin of another context is still not this context's service");
        assert!(matches!(err, AppError::Forbidden(_)), "got: {err:?}");
    }

    /// A non-admin authorized in no context must never be told to promote
    /// itself as it stands: that would mint a super-admin.
    #[tokio::test]
    async fn vti_vta_003_an_unscoped_non_admin_is_told_to_scope_first() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Application, &[], vec![]).await;

        let msg = forbidden_message(
            get_context_secrets(
                &deps_of(&env),
                &auth,
                "med-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("no KeyExport"),
        );
        assert!(
            msg.contains(&format!(
                "pnm acl update {} --contexts <CONTEXT> &&",
                auth.did
            )),
            "{msg}"
        );
    }

    /// Make `owner` the recorded provisioner of `context_id`, keeping its record.
    async fn make_provisioned(env: &TestEnv, context_id: &str, owner: &str) {
        let record = crate::contexts::get_context(&env.contexts_ks, context_id)
            .await
            .unwrap()
            .unwrap();
        crate::contexts::delete_context(&env.contexts_ks, context_id)
            .await
            .unwrap();
        assert!(
            crate::contexts::store_new_provisioned_context(&env.contexts_ks, &record, owner)
                .await
                .unwrap()
        );
    }

    async fn store_initiator(env: &TestEnv, did: &str, contexts: &[&str]) -> AuthClaims {
        let auth = AuthClaims {
            did: did.into(),
            ..scoped(crate::acl::Role::Initiator, contexts)
        };
        vti_common::acl::store_acl_entry(
            &env.acl_ks,
            &crate::acl::AclEntry::new(did, crate::acl::Role::Initiator, "did:key:zRoot")
                .with_contexts(auth.allowed_contexts.clone())
                .with_capabilities(vec![Capability::ContextCreate]),
        )
        .await
        .unwrap();
        auth
    }

    /// A context's owner is served only for a DID whose log this VTA holds:
    /// for the seeded `did:webvh`, which has no log here, it is
    /// refused and nothing is released. The positive paths run against real
    /// identities in `trust_tasks::dids_posture_tests::owner_release`.
    #[tokio::test]
    async fn vti_vta_003_the_owner_is_refused_a_did_whose_log_is_not_held() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        make_provisioned(&env, "med-ctx", "did:key:zOwner").await;
        let owner = store_initiator(&env, "did:key:zOwner", &["med-ctx"]).await;
        let err = get_context_secrets(
            &deps_of(&env),
            &owner,
            "med-ctx",
            ExportChannel::EndToEnd("test"),
        )
        .await
        .expect_err("fail closed");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("log is not held")),
            "{err:?}"
        );
    }

    /// A reader is refused too — the gate replaced the role floor, and a reader
    /// derives no `KeyExport`.
    #[tokio::test]
    async fn vti_vta_003_a_reader_of_this_very_context_is_refused() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        let auth = store_caller(&env, crate::acl::Role::Reader, &["med-ctx"], vec![]).await;

        let err = get_context_secrets(
            &deps_of(&env),
            &auth,
            "med-ctx",
            ExportChannel::EndToEnd("test"),
        )
        .await
        .expect_err("a reader may see that keys exist, never hold one");
        assert!(matches!(err, AppError::Forbidden(_)), "got: {err:?}");
    }

    /// The non-leak claim the spec makes about `notFound`: entitlement is
    /// checked before existence, so a caller who is not entitled to an id gets
    /// the *same* refusal whether or not that id exists. Holds for both gates.
    #[tokio::test]
    async fn entitlement_is_checked_before_existence() {
        let env = open_env().await;
        seed_context_with_keys(&env, "med-ctx").await;
        for (role, ctx) in [
            (crate::acl::Role::Admin, "some-other-ctx"),
            (crate::acl::Role::Application, "med-ctx"),
        ] {
            let auth = store_caller(&env, role, &[ctx], vec![]).await;
            let real = get_context_secrets(
                &deps_of(&env),
                &auth,
                "med-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("exists, not yours");
            let imaginary = get_context_secrets(
                &deps_of(&env),
                &auth,
                "no-such-ctx",
                ExportChannel::EndToEnd("test"),
            )
            .await
            .expect_err("does not exist, and not yours either");

            assert!(matches!(real, AppError::Forbidden(_)), "got: {real:?}");
            assert!(
                matches!(imaginary, AppError::Forbidden(_)),
                "an id that does not exist must not be distinguishable from one that \
                 does but is not the caller's — got: {imaginary:?}"
            );
            assert_eq!(
                real.to_string().replace("med-ctx", "<id>"),
                imaginary.to_string().replace("no-such-ctx", "<id>"),
                "the two refusals must differ only in the id echoed back"
            );
        }
    }
}
