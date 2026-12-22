//! Releasing a context's secrets without administrative authority:
//! `vta/contexts/secrets` under the additive capability
//! `context-secrets-release` (VTI-CTX-030 – VTI-CTX-036).
//!
//! A service that operates as a context's DID needs that DID's private keys at
//! every start. The provisioner fetching them on its behalf should be neither an
//! administrator (VTI-CTX-026) nor a holder of `key-export`, which reaches every
//! key its act scope covers (VTI-VTA-003). This is the one narrow grant that
//! lets it fetch the keys of one context's DID, and nothing else.
//!
//! # What is checked, in order
//!
//! 1. **The capability and its one context, before the context is looked up**
//!    (VTI-CTX-034): the caller's *stored* entry (never the token) must be
//!    live, name `context-secrets-release`, and act in exactly the context
//!    asked for — not a descendant, ancestor or sibling (VTI-CTX-031 item 1).
//!    So `notFound` is said only to an entry whose act scope names the context.
//! 2. **The binding** (VTI-CTX-035): TSP or DIDComm, end to end; never HTTPS.
//! 3. **The entry's `stepUp`** (VTI-CTX-036): a session below `aal2` is asked
//!    to step up. Approval rules on the task's Type URI apply through the
//!    policy gate as for every task.
//! 4. **The DID** (VTI-CTX-033 items 1, 6): a durable identity whose log this
//!    node holds (`did:webvh`, or a `did:scid` mapped to one) — never a
//!    `did:key` or any other method — and the subject of no ACL entry under any
//!    name it is known by.
//! 5. **Every verification method of its current document** (VTI-CTX-033
//!    items 2 – 6): backed by exactly one active record of this context whose
//!    public key is the published one, derived (never imported or generated)
//!    at a path whose **owning context** — the deepest base strictly above it
//!    (`vta_keys::custody::owning_context`) — is this context, so neither an
//!    ancestor's base (VTI-KEY-032) nor a descendant's, sibling's or any other
//!    context's; in force; exportable; not the log's update authority; and not
//!    an ACL subject as its `did:key`. An `attestation` or `update` role key is
//!    left out (VTI-CTX-034); any other failure refuses the **whole** request,
//!    before a single key is loaded.
//! 6. **The holder of record** (VTI-CTX-035), written before any key is loaded,
//!    and refusing when it cannot be.
//! 7. **The release**, key by key through the export door
//!    (`keys::release_under_context_secrets_release`), each with its durable
//!    `key.secret_export` row naming this authority; then one summary row with
//!    the key ids and the bundle's digest (VTI-CTX-036).
//!
//! # One refusal
//!
//! Every refusal — no capability, the capability for another context, a
//! condition of VTI-CTX-033 or VTI-CTX-035 — is the answer a caller without the
//! capability receives (VTI-CTX-034): the `key-export` refusal the caller's own
//! entry gets ([`super::keys::ensure_may_export`]), an [`AppError::Forbidden`]
//! the spine answers as `permissionDenied`. That text depends on the caller's
//! entry alone, never on the request, so it never says which condition failed
//! or which entry, DID or key it concerned: that would tell the holder which
//! identifiers are ACL subjects (VTI-ACL-009). The reason goes to the audit
//! trail and a `security_alert` log line, where an administrator reads it.

use crate::auth::AuthClaims;
use crate::error::AppError;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vti_common::acl::{ActScope, Capability};

use super::export::ExportDeps;
use super::keys::ExportChannel;

/// The authority a release under this module is recorded under (VTI-CTX-036).
pub const AUTHORITY: &str = "context-secrets-release";

/// The ACR a satisfied step-up reaches.
const STEP_UP_TARGET_ACR: &str = "aal2";

/// What a refusal is audited and logged with.
struct Refusal<'a> {
    deps: &'a ExportDeps<'a>,
    auth: &'a AuthClaims,
    context_id: &'a str,
    binding: &'a str,
    entry: String,
    did: Option<String>,
    /// The one answer (see the module documentation).
    answer: String,
}

impl Refusal<'_> {
    /// Audit and log `condition` (and the `key` it concerned), and return the
    /// uniform refusal. Best effort: the refusal itself releases nothing.
    async fn refuse(&self, condition: &str, key: Option<&str>) -> AppError {
        let detail = format!(
            "authority={AUTHORITY}; entry={}; did={}; binding={}; condition={condition}{}",
            self.entry,
            self.did.as_deref().unwrap_or("-"),
            self.binding,
            key.map(|k| format!("; key={k}")).unwrap_or_default(),
        );
        tracing::warn!(
            security_alert = true,
            caller = %self.auth.did,
            context = %self.context_id,
            entry = %self.entry,
            did = self.did.as_deref().unwrap_or("-"),
            condition,
            key = key.unwrap_or("-"),
            "vta/contexts/secrets refused under context-secrets-release (VTI-CTX-034)"
        );
        vta_audit::record_with_detail_best_effort(
            self.deps.audit,
            "key.secret_export",
            &self.auth.did,
            Some(self.did.as_deref().unwrap_or(self.context_id)),
            "denied",
            Some(self.binding),
            Some(self.context_id),
            Some(&detail),
        )
        .await;
        AppError::Forbidden(self.answer.clone())
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Release `context_id`'s DID's keys to `auth` under `context-secrets-release`.
///
/// Called by [`super::export::get_context_secrets`] for a caller `key-export`
/// does not entitle, with `answer`, the message of the `key-export` refusal it
/// got: every refusal here is that answer (VTI-CTX-034). See the module
/// documentation for what is checked.
pub async fn release(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
    answer: String,
) -> Result<DidSecretsBundle, AppError> {
    let binding = channel.audit_channel();
    let mut refusal = Refusal {
        deps,
        auth,
        context_id,
        binding,
        entry: format!("subject:{}", auth.did),
        did: None,
        answer,
    };

    // 1. The capability and its one context, from the stored entry, before the
    //    context is looked up (VTI-CTX-031, VTI-CTX-034). Bound to the entry:
    //    a removed entry holds nothing, and an entry written later for the same
    //    subject holds it only by a grant of its own.
    let entry = match vti_common::acl::get_acl_entry(deps.acl_ks, &auth.did).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return Err(refusal.refuse("no-entry", None).await),
        Err(_) => return Err(refusal.refuse("acl-unreadable", None).await),
    };
    if let Some(id) = &entry.entry_id {
        refusal.entry = id.clone();
    }
    if entry.expires_at.is_some_and(|at| at <= now_secs()) {
        return Err(refusal.refuse("entry-expired", None).await);
    }
    if !entry
        .capabilities
        .contains(&Capability::ContextSecretsRelease)
    {
        return Err(refusal.refuse("capability-not-held", None).await);
    }
    match entry.act_scope() {
        ActScope::Contexts(cs) if cs.len() == 1 && cs[0] == context_id => {}
        _ => return Err(refusal.refuse("capability-for-another-context", None).await),
    }

    // 2. End to end only: TSP or DIDComm, never HTTPS (VTI-CTX-035).
    if !matches!(channel, ExportChannel::EndToEnd(_)) {
        return Err(refusal.refuse("binding-not-end-to-end", None).await);
    }

    // 3. The entry's `stepUp` applies to the release (VTI-CTX-036).
    if entry
        .step_up_require
        .is_some_and(|m| m != vti_common::auth::step_up::StepUpMode::None)
        && auth.acr != STEP_UP_TARGET_ACR
    {
        return Err(AppError::StepUpRequired(
            "vta/contexts/secrets: this entry requires a step-up for the release".into(),
        ));
    }

    #[cfg(feature = "webvh")]
    {
        release_held_log(deps, auth, &entry, context_id, binding, refusal).await
    }
    #[cfg(not(feature = "webvh"))]
    {
        let _ = entry;
        Err(refusal.refuse("method-not-served", None).await)
    }
}

/// One verification method of the DID's current document.
#[cfg(feature = "webvh")]
struct Method {
    /// Its id as the bundle names it (under the context's DID).
    kid: String,
    /// Its published `publicKeyMultibase`, when it has one.
    public_key: Option<String>,
}

/// Every verification method of `doc` that is one of `did`'s, by its bundle id.
/// Methods embedded in a relationship count; references do not add a method.
#[cfg(feature = "webvh")]
fn methods_of(did: &str, log_did: &str, doc: &serde_json::Value) -> Vec<Method> {
    use vta_sdk::did_secrets::select_secret_kid;
    let mut objects: Vec<&serde_json::Value> = Vec::new();
    if let Some(vms) = doc.get("verificationMethod").and_then(|v| v.as_array()) {
        objects.extend(vms.iter().filter(|v| v.is_object()));
    }
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        if let Some(list) = doc.get(relationship).and_then(|v| v.as_array()) {
            objects.extend(list.iter().filter(|v| v.is_object()));
        }
    }
    let mut out: Vec<Method> = Vec::new();
    for vm in objects {
        let Some(id) = vm.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = if id.starts_with('#') {
            format!("{log_did}{id}")
        } else {
            id.to_string()
        };
        let Some(kid) = select_secret_kid(did, &id, None) else {
            continue;
        };
        if out.iter().any(|m| m.kid == kid) {
            continue;
        }
        out.push(Method {
            kid,
            public_key: vm
                .get("publicKeyMultibase")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        });
    }
    out
}

/// Steps 4 – 7 of the module documentation, for a DID whose `did:webvh` log
/// this VTA holds.
#[cfg(feature = "webvh")]
async fn release_held_log(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    entry: &vti_common::acl::AclEntry,
    context_id: &str,
    binding: &str,
    mut refusal: Refusal<'_>,
) -> Result<DidSecretsBundle, AppError> {
    use std::collections::BTreeSet;
    use vta_sdk::did_secrets::select_secret_kid;
    use vta_sdk::keys::{KeyOrigin, KeyPurpose, KeyStatus};

    // The context, looked up only now (VTI-CTX-034).
    let ctx = match crate::contexts::get_context(deps.contexts_ks, context_id).await {
        Ok(Some(ctx)) => ctx,
        Ok(None) => {
            return Err(AppError::NotFound(format!(
                "context not found: {context_id}"
            )));
        }
        Err(_) => return Err(refusal.refuse("context-unreadable", None).await),
    };
    let Some(did) = ctx.did.clone() else {
        return Err(refusal.refuse("context-has-no-did", None).await);
    };
    refusal.did = Some(did.clone());

    // 4. A durable identity whose log this node holds (VTI-CTX-033 item 1).
    if did.starts_with("did:key:") {
        return Err(refusal.refuse("did-key", None).await);
    }
    let log_did = if did.starts_with("did:webvh:") {
        did.clone()
    } else if vta_sdk::did_scid::is_scid(&did) {
        match crate::webvh_store::log_did_for(deps.webvh_ks, &did).await {
            Ok(Some(log)) if log.starts_with("did:webvh:") => log,
            Ok(_) => return Err(refusal.refuse("log-not-held", None).await),
            Err(_) => return Err(refusal.refuse("log-unreadable", None).await),
        }
    } else {
        return Err(refusal.refuse("method-not-node-owned-durable", None).await);
    };

    // The DID, under every name it is known by, is no ACL subject
    // (VTI-CTX-033 item 6).
    let mut names: BTreeSet<String> = BTreeSet::new();
    names.insert(did.clone());
    names.insert(log_did.clone());
    for n in [did.as_str(), log_did.as_str()] {
        if let Some((bare, _)) = vta_sdk::did_scid::scid_forms(n) {
            names.insert(bare);
        }
        if vta_sdk::did_scid::is_scid(n) {
            names.insert(vta_sdk::did_scid::identity(n));
        }
    }
    for name in &names {
        match vti_common::acl::get_acl_entry(deps.acl_ks, name).await {
            Ok(None) => {}
            Ok(Some(_)) => return Err(refusal.refuse("did-is-acl-subject", None).await),
            Err(_) => return Err(refusal.refuse("acl-unreadable", None).await),
        }
    }

    // The current document and the log's update authority, from this node's
    // own records (VTI-CTX-033: established when the request is answered).
    let Some(document) =
        crate::self_keys::own_document(&log_did, Some(deps.webvh_ks), Some(deps.webs_ks)).await
    else {
        return Err(refusal.refuse("document-unreadable", None).await);
    };
    let head =
        match crate::operations::did_webvh::key_role_append::read_head(deps.webvh_ks, &log_did)
            .await
        {
            Ok(Some(head)) => head,
            Ok(None) => return Err(refusal.refuse("log-not-held", None).await),
            Err(_) => return Err(refusal.refuse("log-unreadable", None).await),
        };
    let methods = methods_of(&did, &log_did, &document);

    // Every context's base, for the owning-context check.
    let contexts = match crate::contexts::list_contexts(deps.contexts_ks).await {
        Ok(cs) => cs,
        Err(_) => return Err(refusal.refuse("contexts-unreadable", None).await),
    };

    // Every record of the context, whatever its status.
    let mut records = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = match super::keys::list_keys(
            deps.keys_ks,
            auth,
            super::keys::ListKeysParams {
                owner_handle: None,
                cursor: cursor.take(),
                limit: Some(100),
                status: None,
                context_id: Some(context_id.to_string()),
            },
            binding,
        )
        .await
        {
            Ok(page) => page,
            Err(_) => return Err(refusal.refuse("keys-unreadable", None).await),
        };
        if page.keys.is_empty() {
            break;
        }
        records.extend(page.keys);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    // 5. Every verification method, before any key is loaded (VTI-CTX-033,
    //    VTI-CTX-034): all or nothing, attestation and update keys left out.
    let mut cleared: Vec<(String, vta_sdk::keys::KeyRecord)> = Vec::new();
    for method in &methods {
        let kid = method.kid.as_str();
        let Some(public_key) = method.public_key.as_deref() else {
            return Err(refusal
                .refuse("method-public-key-unreadable", Some(kid))
                .await);
        };
        // Item 2: backed by exactly one active record whose public half is the
        // published one. A record naming the method's id with other material
        // backs nothing.
        let backing: Vec<&vta_sdk::keys::KeyRecord> = records
            .iter()
            .filter(|r| {
                r.status == KeyStatus::Active
                    && r.public_key == public_key
                    && select_secret_kid(&did, &r.key_id, None).as_deref() == Some(kid)
            })
            .collect();
        let [record] = backing.as_slice() else {
            return Err(refusal.refuse("method-not-backed", Some(kid)).await);
        };
        let record = (*record).clone();
        let key_id = record.key_id.as_str();

        // Item 5 / VTI-CTX-034: an `attestation` or `update` role key is left
        // out; any other never-exportable binding refuses. An unreadable
        // custodian record reads as never-exportable (`role_keys::binding`).
        match crate::operations::dids::role_keys::binding(deps.keys_ks, key_id).await {
            Ok(Some(b)) if b.role == "attestation" || b.role == "update" => continue,
            Ok(Some(b)) if b.export.never_exportable => {
                return Err(refusal.refuse("never-exportable", Some(key_id)).await);
            }
            Ok(_) => {}
            Err(_) => return Err(refusal.refuse("binding-unreadable", Some(key_id)).await),
        }
        if record.effective_purpose() == Some(KeyPurpose::DidUpdate) {
            return Err(refusal.refuse("update-key", Some(key_id)).await);
        }
        if record.context_id.as_deref() != Some(context_id) {
            return Err(refusal
                .refuse("record-of-another-context", Some(key_id))
                .await);
        }
        // Item 3: derived, never generated or imported, at a path this
        // context owns — the deepest base strictly above it is this one.
        if record.origin != KeyOrigin::Derived {
            return Err(refusal.refuse("not-derived", Some(key_id)).await);
        }
        let Ok(path) = vta_keys::custody::parse_path(&record.derivation_path) else {
            return Err(refusal.refuse("path-unreadable", Some(key_id)).await);
        };
        let owner = vta_keys::custody::owning_context(
            &path,
            contexts
                .iter()
                .map(|c| (c.id.as_str(), c.base_path.as_str())),
        );
        if owner != Some(context_id) {
            return Err(refusal
                .refuse("path-outside-context-base", Some(key_id))
                .await);
        }
        // Item 4: active (above) and in force — not held by a rotation, a
        // retirement or a room's end.
        if crate::operations::key_custody::require_key_in_force(
            deps.keys_ks,
            deps.audit,
            &auth.did,
            key_id,
            binding,
        )
        .await
        .is_err()
        {
            return Err(refusal.refuse("key-not-in-force", Some(key_id)).await);
        }
        // Item 5: marked non-exportable at creation, or since.
        if record.exportable == Some(false) {
            return Err(refusal.refuse("non-exportable", Some(key_id)).await);
        }
        // Item 5: not the log's update authority — the update keys in force,
        // or once pre-rotation commits the next, the key whose hash it commits
        // (a level-1 did:webvh without pre-rotation signs its log with
        // `#key-0`).
        let authority = if head.next_key_hashes.is_empty() {
            head.active_update_keys.contains(&record.public_key)
        } else {
            match affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(
                &record.public_key,
            ) {
                Ok(hash) => head.next_key_hashes.contains(&hash),
                Err(_) => return Err(refusal.refuse("key-unhashable", Some(key_id)).await),
            }
        };
        if authority {
            return Err(refusal.refuse("update-authority", Some(key_id)).await);
        }
        // Item 6: the key is no ACL subject as its `did:key`.
        match vti_common::acl::get_acl_entry(deps.acl_ks, &format!("did:key:{}", record.public_key))
            .await
        {
            Ok(None) => {}
            Ok(Some(_)) => return Err(refusal.refuse("key-is-acl-subject", Some(key_id)).await),
            Err(_) => return Err(refusal.refuse("acl-unreadable", Some(key_id)).await),
        }
        cleared.push((kid.to_string(), record));
    }

    // 6. The holder of record, before any key is loaded (VTI-CTX-035).
    let holder = crate::webvh_store::SecretsHolder::new(entry.entry_id.clone(), auth.did.clone());
    if crate::webvh_store::mark_secrets_holder(deps.webvh_ks, &did, &holder)
        .await
        .is_err()
        || (!cleared.is_empty()
            && crate::webvh_store::mark_secrets_exported(deps.webvh_ks, &did, binding)
                .await
                .is_err())
    {
        return Err(refusal.refuse("holder-of-record-unwritten", None).await);
    }

    // 7. The release, each key through the export door with its own row.
    let detail = format!("authority={AUTHORITY}; entry={}", refusal.entry);
    let mut secrets: Vec<SecretEntry> = Vec::with_capacity(cleared.len());
    for (kid, record) in &cleared {
        match super::keys::release_under_context_secrets_release(
            deps.keys_ks,
            deps.imported_ks,
            deps.contexts_ks,
            deps.engine,
            deps.audit,
            auth,
            &record.key_id,
            binding,
            &detail,
        )
        .await
        {
            Ok(secret) => secrets.push(SecretEntry {
                key_id: kid.clone(),
                key_type: secret.key_type,
                private_key_multibase: secret.private_key_multibase,
            }),
            Err(_) => {
                zeroize_all(&mut secrets);
                return Err(refusal.refuse("release-failed", Some(&record.key_id)).await);
            }
        }
    }

    // The summary row: the key ids released and the bundle's digest, never the
    // material (VTI-CTX-036). Durable, as an export's row is.
    let digest = bundle_digest(&did, &secrets);
    let ids: Vec<&str> = secrets.iter().map(|s| s.key_id.as_str()).collect();
    let summary = format!(
        "authority={AUTHORITY}; entry={}; did={did}; binding={binding}; keys={}; digest=sha256:{digest}",
        refusal.entry,
        ids.join(",")
    );
    if vta_audit::record_with_detail(
        deps.audit,
        "key.secret_export",
        &auth.did,
        Some(&did),
        "success",
        Some(binding),
        Some(context_id),
        Some(&summary),
    )
    .await
    .is_err()
    {
        zeroize_all(&mut secrets);
        return Err(refusal.refuse("audit-unwritten", None).await);
    }
    tracing::info!(
        channel = binding,
        context = %context_id,
        %did,
        keys = secrets.len(),
        authority = AUTHORITY,
        "context secrets released under context-secrets-release"
    );
    Ok(DidSecretsBundle { did, secrets })
}

#[cfg(feature = "webvh")]
fn zeroize_all(secrets: &mut [SecretEntry]) {
    use zeroize::Zeroize;
    for s in secrets {
        s.private_key_multibase.zeroize();
    }
}

/// SHA-256 of the bundle as released, hex: what the summary row names.
#[cfg(feature = "webvh")]
fn bundle_digest(did: &str, secrets: &[SecretEntry]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(did.as_bytes());
    for s in secrets {
        h.update([0u8]);
        h.update(s.key_id.as_bytes());
        h.update([0u8]);
        h.update(s.key_type.to_string().as_bytes());
        h.update([0u8]);
        h.update(s.private_key_multibase.as_bytes());
    }
    hex::encode(h.finalize())
}
