//! The signing oracle: opaque payloads, SSHSIG, JWS, certificate requests,
//! Data Integrity documents, and signing as a delegated identity
//! (`derive-and-sign*`).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use super::*;

/// Sign a payload using a VTA-managed key.
///
/// For derived keys, re-derives from BIP-32 seed. For imported keys,
/// decrypts from the imported_secrets keyspace. Key material is zeroized
/// after signing.
///
/// `audit` is required rather than optional: this is the one chokepoint every
/// transport reaches the signing oracle through, so a caller who could opt out
/// of the trail could sign unrecorded. See the audit call at the tail.
#[allow(clippy::too_many_arguments)]
pub async fn sign_payload(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    payload: &[u8],
    algorithm: &SignAlgorithm,
    domain: SigningDomain,
    channel: &str,
) -> Result<SignResultBody, AppError> {
    sign_payload_recorded(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        payload,
        algorithm,
        domain,
        channel,
        SignAuditRow::GENERIC,
    )
    .await
}

/// The audit row a successful signature writes: the action, and a detail line
/// for an operation that knows what it signed.
#[derive(Debug, Clone, Copy)]
pub(super) struct SignAuditRow<'a> {
    action: &'a str,
    detail: Option<&'a str>,
}

impl SignAuditRow<'_> {
    /// The generic oracle's row. It records no detail: the payload is the
    /// caller's bytes and the VTA cannot say what they are.
    const GENERIC: SignAuditRow<'static> = SignAuditRow {
        action: "keys.sign",
        detail: None,
    };
}

/// [`sign_payload`], recording the success under `row`.
///
/// Every gate, the key-type check and the zeroization are the same; only the
/// audit row differs, so an operation that built the bytes itself
/// ([`sign_sshsig`]) can say what it signed without a second row.
#[allow(clippy::too_many_arguments)]
pub(super) async fn sign_payload_recorded(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    payload: &[u8],
    algorithm: &SignAlgorithm,
    domain: SigningDomain,
    channel: &str,
    row: SignAuditRow<'_>,
) -> Result<SignResultBody, AppError> {
    let signature = sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        payload,
        algorithm,
        domain,
        channel,
        row,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
    )
    .await?;
    Ok(SignResultBody {
        key_id: key_id.to_string(),
        signature: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature),
        algorithm: algorithm.clone(),
    })
}

/// One proof of an attestation artefact's proof set (`vta/dids/attest/0.1`,
/// VTI-VTA-009): the bytes `vta_signing::di::prepare_proof_set` built for
/// `key_id`, signed through the oracle's every gate as
/// [`vta_key_roles::key_use::KeyUse::AttestationArtefact`] for `did`, so only
/// an `attestation` key of that one identity serves, and recorded as
/// `did.attest.sign` with `detail` (no row, no signature: VTI-VTA-006).
///
/// The only door by which an `attestation` key signs: reached from
/// `operations::did_attest` alone, which has parsed the artefact and checked
/// the caller's `sign-attestation` before it builds the bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sign_attestation_bytes(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    did: &str,
    payload: &[u8],
    algorithm: &SignAlgorithm,
    channel: &str,
    detail: &str,
) -> Result<Vec<u8>, AppError> {
    sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        payload,
        algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "did.attest.sign",
            detail: Some(detail),
        },
        vta_key_roles::key_use::KeyUse::AttestationArtefact { did },
    )
    .await
}

/// [`sign_payload_recorded`], returning the signature's bytes rather than its
/// wire form, for an operation that puts them into a format of its own (a
/// JWS, a CSR, a Data Integrity proof).
#[allow(clippy::too_many_arguments)]
pub(super) async fn sign_payload_bytes(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    payload: &[u8],
    algorithm: &SignAlgorithm,
    domain: SigningDomain,
    channel: &str,
    row: SignAuditRow<'_>,
    key_use: vta_key_roles::key_use::KeyUse<'_>,
) -> Result<Vec<u8>, AppError> {
    // Gate 0 — the generic oracle needs `Sign` (VTI-VTA-003, VTI-VTA-007).
    // Only for `Opaque`: those bytes came from a caller, which is the generic
    // signing request `Sign` names. `ProtocolDefined` input is built inside the
    // VTA by an operation that has already applied the constrained capability
    // its own task requires (`credential-write` for a room's credentials, for
    // instance) — and VTI-VTA-007 is precisely that such a grant must not have
    // to carry the general one. Before any lookup, so a refused caller learns
    // nothing about which key ids exist.
    let gate0_caller = if domain == SigningDomain::Opaque {
        Some(ensure_may_sign_caller(acl_ks, auth, "keys/sign").await?)
    } else {
        None
    };

    // Scope before existence: an out-of-scope caller gets the same refusal for
    // a key that exists and one that does not.
    let record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();

    // A key bound to a role of an identity is held to its role (VTI-KEY-110,
    // VTI-KEY-113, VTI-VTA-009). `key_use` is what the operation that built
    // the bytes says they are: every `keys/sign*` door and a room's
    // credentials say `GeneralSigning`, so an `attestation`, `update` or
    // `messaging` key is refused there whatever the caller's authority; only
    // the key-role log append ([`sign_history_entry`]) says `HistoryEntry`,
    // which an `update` key of that one identity alone may serve. After the
    // scope check, so a caller learns this only of a key it could already
    // reach.
    //
    // This is also the one refusal of a key that is not `Active` (VTI-KEY-125):
    // `require_key_use` holds every key, bound or not, to its record's status,
    // audited and alerted, and the `keys/sign*` doors answer it as their
    // declared `failedPrecondition` ("the named key exists but its `status` is
    // not `active`"). Never refuse it here first as a validation error, which
    // reaches the wire as `malformedRequest` and is not audited.
    crate::operations::key_custody::require_key_use(
        keys_ks, audit, &auth.did, key_id, key_use, channel,
    )
    .await?;

    // The caller's row for gate 4: the one gate 0 read, or read now. Either
    // way it is read once per signature.
    let caller = match gate0_caller {
        Some(caller) => caller,
        None => CallerAcl::read(acl_ks, auth).await?,
    };

    // The key's context as key custody reads it: the policy below and the
    // custody base path come from this one read.
    let mut custody_context = None;
    if let Some(ref ctx) = record.context_id {
        auth.require_context(ctx)?;
        // Gate 4 (#818) — the caller's own ACL row may narrow which key ids
        // it can invoke the oracle on. Runs strictly AFTER `require_context`,
        // so a caller can never reach (or learn about) a key outside its
        // contexts by naming it here — the filter intersects with the context
        // scope, never widens it. Placed BEFORE the policy quota so a refused
        // call burns none of the context's daily sign budget.
        require_key_in_caller_scope(&caller, vta_keys::owner::wire_name(&record))?;
        // Context policy is a resource-bound guardrail: it constrains the key's
        // context regardless of the actor — even the super-admin. This is what
        // lets a higher authority (e.g. a VTC/fleet-pushed policy) or the
        // owner's own policy bind every signer; the owner relaxes it via policy
        // CRUD, never by bypassing it here. Resolved across the whole ancestor
        // chain, so a child context can only narrow the set, never widen it. An
        // unscoped key (no context) has no policy and is naturally unrestricted
        // (and super-admin-only, gated below).
        let context = crate::operations::key_custody::load_sign_context(contexts_ks, ctx).await?;
        let policy = context.policy();
        if !policy.allows_signing_key(vta_keys::owner::wire_name(&record)) {
            return Err(AppError::Forbidden(format!(
                "signing key {key_id} is not permitted by the policy of context {ctx}"
            )));
        }
        if let Some(limit) = policy.quota_for("sign") {
            crate::contexts::enforce_daily_quota(contexts_ks, ctx, "sign", limit).await?;
        }
        custody_context = Some(context);
    } else {
        if !auth.is_super_admin() {
            return Err(AppError::Forbidden(
                "only super admin can use unscoped keys".into(),
            ));
        }
        // Gate 4 applies to unscoped keys too: the filter can only ever
        // *narrow* whatever the context dimension allowed, and a super-admin
        // whose entry names specific keys asked to be bound to them.
        require_key_in_caller_scope(&caller, vta_keys::owner::wire_name(&record))?;
    }

    // What gets signed, which is not always what was handed in: an opaque
    // payload is framed under its domain tag first. See `SigningDomain`.
    let to_sign = domain.signing_input(payload);
    let payload = to_sign.as_ref();

    let signature_bytes = match record.origin {
        // The one place internal key material is used. It never leaves this
        // call: `stored_secret::sign_internal` loads, signs, and zeroizes without
        // returning the secret to any caller.
        KeyOrigin::Internal => {
            let expected = signs_as(algorithm, &record.key_type);
            if !expected {
                return Err(AppError::Validation(format!(
                    "algorithm {} incompatible with key type {}",
                    algorithm, record.key_type
                )));
            }
            vta_keys::stored_secret::sign_internal(internal_ks, &record, payload).await?
        }
        KeyOrigin::Imported => {
            if !signs_as(algorithm, &record.key_type) {
                return Err(AppError::Validation(format!(
                    "algorithm {} incompatible with key type {}",
                    algorithm, record.key_type
                )));
            }
            // Unwrapped and signed inside the key engine: only the signature
            // comes back.
            engine
                .sign_with_imported(imported_ks, keys_ks, key_id, &record.key_type, payload)
                .await?
        }
        // Through key custody: a record whose path lies outside its context's
        // base is refused before anything is signed (`vta_keys::custody` rule 6).
        KeyOrigin::Derived => {
            if !signs_as(algorithm, &record.key_type) {
                return Err(AppError::Validation(format!(
                    "algorithm {} incompatible with key type {}",
                    algorithm, record.key_type
                )));
            }
            let key = crate::operations::key_custody::derive_record_key_in(
                contexts_ks,
                keys_ks,
                engine,
                audit,
                &auth.did,
                &record,
                custody_context.as_ref(),
                channel,
            )
            .await?;
            // Signed inside key custody's record key: only the signature
            // comes back.
            key.sign_message(payload)?
        }
    };

    // The key's force read again now that the signature exists: a key that
    // went out of force while it was being made — a room retirement's marks
    // (VTI-VTA-021: a credential signed after the room's final list would
    // escape it), a revocation, a retirement being published — signs nothing.
    // The gates above read the key before the signature; this read closes the
    // window between them and its release. Audited and alerted like the first.
    crate::operations::key_custody::require_key_in_force(
        keys_ks, audit, &auth.did, key_id, channel,
    )
    .await?;

    info!(channel, key_id = %key_id, "payload signed");

    // A signature is the most consequential thing this agent does with a key,
    // and it was the one key operation absent from the queryable trail.
    // `keys/create`, `keys/revoke`, `keys/secret` and `keys/derive-and-sign`
    // all record; the oracle that actually signs did not. An incident review
    // could establish that a key existed and that nobody exported it, and not
    // that it had signed four thousand times — which is the question asked
    // first when a key is suspected.
    //
    // Recorded here rather than in each transport's handler because this is the
    // chokepoint all four callers reach the oracle through (the Trust Task,
    // REST, DIDComm, and the rooms signer). A handler-level row would have to
    // be remembered four times and again for the fifth caller; here a new
    // caller is audited by construction.
    //
    // Success only, deliberately: a refusal returns from one of the gates
    // above, and for Trust Tasks the dispatch spine already records those as
    // `task.refused` with the URI. The REST and DIDComm refusal rows are a
    // separate gap, and belong wherever those two transports grow a spine of
    // their own rather than in eight early returns here.
    //
    // The payload is deliberately not recorded: it is the caller's bytes, may
    // carry anything, and the trail answers "which key signed, for whom, over
    // what transport", not "what did it say". The action name matches
    // `keys.derive-and-sign`, the sibling oracle, rather than this module's
    // older `key.*` rows.
    //
    // And the row is a precondition of the signature leaving (VTI-VTA-006: "A
    // VTA MUST record what it signed, for which caller, under which
    // authority"). Written best effort, a store that refused writes (a
    // poisoned fjall journal, a full disk) let signatures out with no row,
    // and a signature cannot be recalled: the trail then said the key had not
    // signed when it had. Nothing is committed before this point, so failing
    // here leaves nothing half done; the signature is dropped and the caller
    // gets a 503 to retry.
    audit::record_with_detail_or_withhold(
        audit,
        row.action,
        &auth.did,
        Some(key_id),
        "success",
        Some(channel),
        record.context_id.as_deref(),
        row.detail,
    )
    .await?;

    Ok(signature_bytes)
}

/// Sign `hash_data` — the `eddsa-jcs-2022` proof input of an entry in `did`'s
/// verifiable history, which the operation built — with the stored key
/// `key_id`, through the signing chokepoint (VTI-KEY-113, VTI-KEY-115).
///
/// Every gate of [`sign_payload`] applies — the caller's scope over the key,
/// the key's status, its context's signing policy and quota, key custody —
/// except the generic oracle's `Sign` capability, which a history entry is not
/// (the bytes are [`SigningDomain::ProtocolDefined`]: the operation built them,
/// and the authority is its task's). The key is held to its role as
/// [`KeyUse::HistoryEntry`](vta_key_roles::key_use::KeyUse::HistoryEntry) of
/// `did`: only an `update` key bound to `did` passes — an unbound key is
/// refused too (`key_custody::require_bound_key_use`, deny by default), then
/// the chokepoint checks the role again — and every refusal is audited and
/// alerted. The success is recorded as `keys.sign` with `detail`, before the
/// signature leaves.
#[allow(clippy::too_many_arguments)]
pub async fn sign_history_entry(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    did: &str,
    hash_data: &[u8],
    detail: &str,
    channel: &str,
) -> Result<Vec<u8>, AppError> {
    crate::operations::key_custody::require_bound_key_use(
        keys_ks,
        audit,
        &auth.did,
        key_id,
        vta_key_roles::key_use::KeyUse::HistoryEntry { did },
        channel,
    )
    .await?;
    sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        hash_data,
        &SignAlgorithm::EdDSA,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign",
            detail: Some(detail),
        },
        vta_key_roles::key_use::KeyUse::HistoryEntry { did },
    )
    .await
}

/// Why [`sign_sshsig`] refused, where `keys/sign-sshsig/0.1` declares a code for
/// it. Every other refusal is an [`AppError`], rendered as usual.
#[derive(Debug)]
#[non_exhaustive]
pub enum SshsigRefusal {
    /// `keys/sign-sshsig:failedPrecondition` — the key exists, is the caller's
    /// to use, and is not `active`.
    KeyNotActive(String),
    /// `keys:invalidArgument` — a digest that is not the length its algorithm
    /// produces, or an algorithm the key cannot perform.
    InvalidArgument(String),
    /// Anything else: the capability gate, scope, policy, quota, storage.
    App(AppError),
}

impl From<AppError> for SshsigRefusal {
    fn from(e: AppError) -> Self {
        SshsigRefusal::App(e)
    }
}

/// What let a caller through [`ensure_may_sign_sshsig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SshsigAuthority {
    /// [`Capability::SignSshsig`], the task's own.
    Own,
    /// [`Capability::Sign`] alone, for the transition. Holds the `--capabilities`
    /// value that keeps what the entry has and adds `sign-sshsig`.
    SignOnly { grant: String },
}

/// The SSHSIG gate: the caller must hold [`Capability::SignSshsig`], or, for a
/// transition period, [`Capability::Sign`].
///
/// Neither grant includes the other. `keys/sign` signs a caller's bytes behind
/// a fixed frame ([`SigningDomain::Opaque`]), so `sign` cannot yield an SSHSIG
/// signature there, and accepting it here widens it into one. `keys/sign-sshsig`
/// therefore says a custodian SHOULD NOT accept `sign`, and MAY while its
/// producers are granted `sign-sshsig`. An entry let through that way is warned
/// of ([`warn_sign_only`]) and its audit rows say so; a later release refuses it.
///
/// Requiring `sign` is forbidden: it would put the general oracle in every
/// commit signer's hands. An entry narrowed to `sign-sshsig` alone is the shape
/// a commit signer needs.
pub(crate) async fn ensure_may_sign_sshsig(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
) -> Result<SshsigAuthority, AppError> {
    let entry = entry_for_capability_gate(acl_ks, auth, "keys/sign-sshsig", "sign-sshsig").await?;
    if auth.holds(entry.as_ref(), Capability::SignSshsig) {
        return Ok(SshsigAuthority::Own);
    }
    if auth.holds(entry.as_ref(), Capability::Sign) {
        // Every role that derives `sign` derives `sign-sshsig`, so only an entry
        // narrowed to a list gets here.
        let grant = entry
            .as_ref()
            .and_then(|e| restated_narrowing(e, Capability::SignSshsig))
            .unwrap_or_else(|| "sign-sshsig".into());
        return Ok(SshsigAuthority::SignOnly { grant });
    }
    Err(AppError::Forbidden(format!(
        "keys/sign-sshsig denied: {} carries neither the sign-sshsig nor the sign capability",
        auth.did
    )))
}

/// How long a caller that signs SSHSIG with `sign` alone goes unmentioned after
/// it was warned of.
const SIGN_ONLY_WARN_SECS: u64 = 24 * 3_600;

/// Whether a warning about `key` is due at `now`, which it then counts as given.
/// `warned` holds one entry for each caller warned of within the window, so it
/// is bounded by the callers the VTA has.
fn warning_due(warned: &mut HashMap<String, u64>, key: &str, now: u64) -> bool {
    warned.retain(|_, at| now.saturating_sub(*at) < SIGN_ONLY_WARN_SECS);
    if warned.contains_key(key) {
        return false;
    }
    warned.insert(key.to_string(), now);
    true
}

/// Say that `did` signs SSHSIG with `sign` alone, and what to grant it: once
/// for each caller in [`SIGN_ONLY_WARN_SECS`], not once for each signature.
fn warn_sign_only(did: &str, grant: &str) {
    static WARNED: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Mutex::default);
    let now = vti_common::auth::session::now_epoch();
    if !warning_due(
        &mut WARNED.lock().unwrap_or_else(|p| p.into_inner()),
        did,
        now,
    ) {
        return;
    }
    tracing::warn!(
        %did,
        "this caller signs SSHSIG (git commits) with the general `sign` right alone. It still \
         works; a later release refuses it. Grant it `sign-sshsig`: `pnm acl update {did} \
         --capabilities {grant}` — or `--capabilities sign-sshsig` if signing commits is all it does"
    );
}

/// `keys/sign-sshsig/0.1`: an SSHSIG signature over `message_hash`.
///
/// The VTA builds the signed data itself
/// ([`vta_sdk::protocols::key_management::sign_sshsig::signed_data`]) and signs
/// that as [`SigningDomain::ProtocolDefined`] — never bytes the caller chose, so
/// the result verifies as an SSHSIG statement in `namespace` and as nothing
/// else. That is what makes the narrower capability safe to grant.
///
/// Order: capability, digest shape, then the key (scope before existence, as
/// everywhere), then the signing chokepoint, which re-applies scope, the
/// context's signing policy and its daily quota. The audit row names the
/// namespace and the digest — enough to answer "who signed this commit" after a
/// compromise, and nothing about the commit itself — and `capability=sign` where
/// the caller holds only that.
#[allow(clippy::too_many_arguments)]
pub async fn sign_sshsig(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    algorithm: &SignAlgorithm,
    namespace: &str,
    hash_algorithm: &str,
    expected_digest_len: usize,
    message_hash: &[u8],
    channel: &str,
) -> Result<SignResultBody, SshsigRefusal> {
    use vta_sdk::protocols::key_management::sign_sshsig::signed_data;

    let authority = ensure_may_sign_sshsig(acl_ks, auth).await?;

    if message_hash.len() != expected_digest_len {
        return Err(SshsigRefusal::InvalidArgument(format!(
            "messageHash is {} bytes; {hash_algorithm} produces {expected_digest_len}",
            message_hash.len()
        )));
    }

    let record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();
    if record.status != KeyStatus::Active {
        return Err(SshsigRefusal::KeyNotActive(format!(
            "key {key_id} is not active and cannot sign"
        )));
    }
    // SSHSIG's pinned algorithms are EdDSA and ES256 only (the handler maps
    // them from the generated enum), so an ML-DSA key never signs one.
    if !matches!(
        (algorithm, &record.key_type),
        (SignAlgorithm::EdDSA, KeyType::Ed25519) | (SignAlgorithm::ES256, KeyType::P256)
    ) {
        return Err(SshsigRefusal::InvalidArgument(format!(
            "algorithm {algorithm} incompatible with key type {}",
            record.key_type
        )));
    }

    let data = signed_data(namespace, hash_algorithm, message_hash);
    let mut detail = format!(
        "namespace={namespace} {hash_algorithm}={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(message_hash)
    );
    if matches!(authority, SshsigAuthority::SignOnly { .. }) {
        detail.push_str(" capability=sign");
    }
    let signed = sign_payload_recorded(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        &data,
        algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign-sshsig",
            detail: Some(&detail),
        },
    )
    .await?;
    if let SshsigAuthority::SignOnly { grant } = &authority {
        warn_sign_only(&auth.did, grant);
    }
    Ok(signed)
}

/// Why [`sign_jws`] or [`sign_csr`] refused, where its specification declares a
/// code for it. Every other refusal is an [`AppError`], rendered as usual.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProtocolSignRefusal {
    /// `…:failedPrecondition` — the key is the caller's to use and not
    /// `active`.
    KeyNotActive(String),
    /// `keys/sign-document:failedPrecondition` — the signer DID is longer than
    /// the response's `signerDid` admits at the version asked (2,048 characters
    /// through 0.4, which an ML-DSA-65 or -87 `did:key` exceeds; 4,096 at 0.5),
    /// refused before anything is signed (`keys/sign-document` item 6).
    SignerDidTooLong(String),
    /// `…:keyTypeUnsupported`, with the key's type.
    KeyTypeUnsupported(KeyType),
    /// A refusal of the request's own content.
    Format(crate::operations::sign_formats::FormatRefusal),
    /// Anything else: the capability gate, scope, policy, quota, storage.
    App(AppError),
}

impl From<AppError> for ProtocolSignRefusal {
    fn from(e: AppError) -> Self {
        ProtocolSignRefusal::App(e)
    }
}

impl From<crate::operations::sign_formats::FormatRefusal> for ProtocolSignRefusal {
    fn from(e: crate::operations::sign_formats::FormatRefusal) -> Self {
        ProtocolSignRefusal::Format(e)
    }
}

/// The gate of a protocol signing task: the caller must hold `cap` itself.
///
/// `sign` is **not** accepted in its place, as SSHSIG still does for a
/// transition period ([`ensure_may_sign_sshsig`]). `keys/sign-jws` and
/// `keys/sign-csr` say a custodian that frames `keys/sign` payloads under its
/// own signing domain — this one does, [`SigningDomain::Opaque`] — has made
/// `sign` a grant that cannot yield a JWS or a certificate request, and SHOULD
/// NOT widen it into one here. Every role that derives `sign` derives both, so
/// only an entry narrowed to `sign` alone is refused.
pub(super) async fn ensure_may_protocol_sign(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    task: &str,
    cap: Capability,
    cap_name: &str,
) -> Result<(), AppError> {
    let entry = entry_for_capability_gate(acl_ks, auth, task, cap_name).await?;
    if auth.holds(entry.as_ref(), cap) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "{task} denied: {} does not carry the {cap_name} capability",
        auth.did
    )))
}

/// Which `keys/_shared` vocabulary a `keys/*` version speaks: the key types and
/// signing algorithms its schemas list. `keys/_shared/0.3` added `mldsa87` and
/// `ML-DSA-87`, and `0.4` added `mlkem1024`, so a version before either can
/// not name such a key's type, and a door at that version refuses or leaves
/// out the key rather than answer with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeysVocabulary {
    /// `keys/_shared/0.1` or `0.2`: no `mldsa87`, no `ML-DSA-87`.
    Before0_3,
    /// `keys/_shared/0.3`: `mldsa87` and `ML-DSA-87` included; no `mlkem1024`.
    Shared0_3,
    /// `keys/_shared/0.4`: `mlkem1024` included; no `mlkem768x25519`.
    Shared0_4,
}

impl KeysVocabulary {
    /// Whether this vocabulary lists `key_type`.
    #[must_use]
    pub fn lists(self, key_type: &KeyType) -> bool {
        match self {
            Self::Before0_3 => key_type.listed_before_keys_shared_0_3(),
            Self::Shared0_3 => key_type.listed_before_keys_shared_0_4(),
            // `mlkem768x25519` arrived with `keys/_shared/0.5`; no `keys/*`
            // door speaks it yet, so none names such a key.
            Self::Shared0_4 => key_type.listed_before_keys_shared_0_5(),
        }
    }
}

/// The active record `key_id` names for a protocol signing task, the
/// algorithm the chokepoint signs it with, and its public key. A key whose type
/// `vocabulary` does not list is `keyTypeUnsupported`: the version asked cannot
/// carry what it would sign with.
pub(super) async fn protocol_signing_key(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    key_id: &str,
    vocabulary: KeysVocabulary,
) -> Result<(KeyRecord, SignAlgorithm, vta_sdk::jws::JwsKey), ProtocolSignRefusal> {
    let record = load_record_in_caller_scope(keys_ks, auth, key_id).await?;
    // From here on, the key as stored: a name the caller gave may have resolved
    // in its own namespace (VTI-B084).
    let stored_id = record.key_id.clone();
    let key_id = stored_id.as_str();
    if record.status != KeyStatus::Active {
        return Err(ProtocolSignRefusal::KeyNotActive(format!(
            "key {key_id} is not active and cannot sign"
        )));
    }
    // The key alone decides the algorithm (RFC 8725 §2.1). The chokepoint signs
    // Ed25519, P-256 and ML-DSA-44 / -65 / -87; anything else this custodian
    // does not implement, and ML-DSA-87 only at a version that lists it.
    let algorithm = SignAlgorithm::for_key_type(&record.key_type)
        .filter(|_| vocabulary.lists(&record.key_type))
        .ok_or_else(|| ProtocolSignRefusal::KeyTypeUnsupported(record.key_type.clone()))?;
    let public = vta_sdk::jws::JwsKey::from_did_key(&format!("did:key:{}", record.public_key))
        .map_err(|e| AppError::Internal(format!("key {key_id}'s public key: {e}")))?;
    Ok((record, algorithm, public))
}

/// `keys/sign-jws/0.1` – `0.3`: a compact JWS from a key that never leaves the
/// VTA. An ML-DSA-87 key signs only at `0.3`, whose `alg` lists `ML-DSA-87`
/// (`vocabulary`); an earlier version refuses it `keyTypeUnsupported`.
///
/// The VTA writes `alg` from the key, refuses the header members it sets or
/// never signs, checks an `x5c` names this key, and builds the signing input
/// itself ([`crate::operations::sign_formats`]) — signed as
/// [`SigningDomain::ProtocolDefined`], since a JWS signing input is its own
/// domain separation. Scope, the context's signing policy and its daily quota
/// apply through the same chokepoint as `keys/sign`. The audit row records
/// `alg`, `typ` and the SHA-256 of the signing input, never the payload.
#[allow(clippy::too_many_arguments)]
pub async fn sign_jws(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    header: &serde_json::Map<String, serde_json::Value>,
    payload: crate::operations::sign_formats::JwsPayload<'_>,
    vocabulary: KeysVocabulary,
    channel: &str,
) -> Result<(String, &'static str), ProtocolSignRefusal> {
    use sha2::{Digest, Sha256};
    ensure_may_protocol_sign(
        acl_ks,
        auth,
        "keys/sign-jws",
        Capability::SignJws,
        "sign-jws",
    )
    .await?;
    let (_, algorithm, public) = protocol_signing_key(keys_ks, auth, key_id, vocabulary).await?;
    // One name for the algorithm, used for the header, the audit row and the
    // answer alike, so none of them can describe a different signature.
    let core = algorithm.core();
    let input = vta_signing::jws::prepare_jws(
        core,
        header,
        payload,
        crate::operations::sign_formats::x5c_leaf_is_key(&public),
    )?;

    let typ = header
        .get("typ")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("-");
    let detail = format!(
        "alg={} typ={typ} sha256={}",
        core.jose_name(),
        hex::encode(Sha256::digest(input.bytes()))
    );
    let signature = sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        input.bytes(),
        &algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign-jws",
            detail: Some(&detail),
        },
        vta_key_roles::key_use::KeyUse::GeneralSigning,
    )
    .await?;
    Ok((
        vta_signing::jws::finish_jws(&input, &signature),
        core.jose_name(),
    ))
}

/// What a `keys/sign-http-message/0.1` request asks to be signed, past the
/// key: the message, its covered components and the parameters the producer
/// may choose.
#[derive(Debug, Clone)]
pub struct HttpMessageRequest<'a> {
    /// The key as the request named it, for the default `keyid`.
    pub named_key_id: &'a str,
    pub message_type: vta_signing::http_sig::MessageType,
    pub components: &'a [vta_signing::http_sig::Component],
    pub lifetime_secs: u64,
    pub label: &'a str,
    /// The request's `keyid`; absent, the key's DID URL.
    pub keyid: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub tag: Option<&'a str>,
}

/// A `keys/sign-http-message/0.1` signature: the two members, the base, the
/// algorithm's registry name and the times written into it.
#[derive(Debug, Clone)]
pub struct SignedHttpMessage {
    pub signed: vta_signing::http_sig::SignedHttpMessage,
    pub algorithm: &'static str,
    pub created: u64,
    pub expires: u64,
}

/// The `keyid` the custodian writes when the request names none: the key's DID
/// URL — the name the request used when that is a DID URL, else the `did:key`
/// DID URL of the key's public half (`keys/sign-http-message/0.1`, *Signature
/// parameters*).
fn default_keyid(named_key_id: &str, public: &vta_signing::PublicKey) -> String {
    if named_key_id.starts_with("did:") && named_key_id.contains('#') {
        named_key_id.to_string()
    } else {
        public.to_did_key_vm()
    }
}

/// `keys/sign-http-message/0.1`: an RFC 9421 HTTP message signature from a key
/// that never leaves the VTA.
///
/// The VTA checks every covered component, requires the origin to be covered,
/// writes `created` from its own clock and `expires`, `alg` and `keyid` itself,
/// and builds the signature base (`vta_signing::http_sig`) — signed as
/// [`SigningDomain::ProtocolDefined`], since a signature base is its own domain
/// separation (VTI-VTA-004: the VTA parses and constrains what it signs). Gated
/// on `sign-http-message` alone, for the reason [`ensure_may_protocol_sign`]
/// gives. Scope, the context's signing policy and its daily quota apply through
/// the same chokepoint as `keys/sign`. The audit row records the algorithm,
/// the covered component names, the origin, the tag, `created` and the SHA-256
/// of the base — never another component value, which may be a credential
/// (VTI-VTA-006).
#[allow(clippy::too_many_arguments)]
pub async fn sign_http_message(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    request: &HttpMessageRequest<'_>,
    channel: &str,
) -> Result<SignedHttpMessage, ProtocolSignRefusal> {
    use sha2::{Digest, Sha256};
    use vta_signing::http_sig;
    ensure_may_protocol_sign(
        acl_ks,
        auth,
        "keys/sign-http-message",
        Capability::SignHttpMessage,
        "sign-http-message",
    )
    .await?;
    let (record, algorithm, _) =
        protocol_signing_key(keys_ks, auth, key_id, KeysVocabulary::Shared0_3).await?;
    // The HTTP Signature Algorithms registry names Ed25519 and P-256 of the
    // keys this VTA holds; an ML-DSA key has no algorithm to sign as.
    let core = algorithm.core();
    let Some(alg) = http_sig::algorithm_name(core) else {
        return Err(ProtocolSignRefusal::KeyTypeUnsupported(record.key_type));
    };
    let public = vta_signing::PublicKey::from_did_key(&format!("did:key:{}", record.public_key))
        .map_err(|e| AppError::Internal(format!("key {key_id}'s public key: {e}")))?;
    let keyid = match request.keyid {
        Some(k) => k.to_string(),
        None => default_keyid(request.named_key_id, &public),
    };
    let created = u64::try_from(crate::clock::now_secs()).unwrap_or(0);
    let mut params = http_sig::SignatureParams::new(created, request.lifetime_secs, keyid)
        .with_label(request.label);
    if let Some(nonce) = request.nonce {
        params = params.with_nonce(nonce);
    }
    if let Some(tag) = request.tag {
        params = params.with_tag(tag);
    }
    let base =
        http_sig::prepare_http_message(core, request.message_type, request.components, &params)?;

    // The origin the signature names: `@authority`, or the authority of
    // `@target-uri` — what the audit line answers "where was this meant for"
    // with, without a header value.
    let origin = request
        .components
        .iter()
        .find_map(|c| match c.name.as_str() {
            "@authority" => Some(c.value.as_str()),
            "@target-uri" => c
                .value
                .split_once("://")
                .and_then(|(_, rest)| rest.split(['/', '?', '#']).next()),
            _ => None,
        })
        .unwrap_or("-");
    let names: Vec<&str> = request.components.iter().map(|c| c.name.as_str()).collect();
    let detail = format!(
        "alg={alg} origin={origin} components={} tag={} created={created} sha256={}",
        names.join(","),
        request.tag.unwrap_or("-"),
        hex::encode(Sha256::digest(base.bytes()))
    );
    let signature = sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        base.bytes(),
        &algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign-http-message",
            detail: Some(&detail),
        },
        vta_key_roles::key_use::KeyUse::GeneralSigning,
    )
    .await?;
    Ok(SignedHttpMessage {
        signed: http_sig::finish_http_message(&base, &signature),
        algorithm: alg,
        created: base.created(),
        expires: base.expires(),
    })
}

/// Whether a key of `key_type` signs as `algorithm`: the one algorithm the key
/// fixes (RFC 8725 §2.1), never one the caller picks for it.
fn signs_as(algorithm: &SignAlgorithm, key_type: &KeyType) -> bool {
    SignAlgorithm::for_key_type(key_type).as_ref() == Some(algorithm)
}

/// `keys/sign-csr/0.1`: a PKCS#10 certificate signing request (PEM) for a key
/// that never leaves the VTA, and that key's public half as its record
/// carries it.
///
/// The VTA builds the `CertificationRequestInfo` from the checked subject, the
/// requested alternative names and the key's own public key
/// ([`crate::operations::sign_formats`]), and signs that DER as
/// [`SigningDomain::ProtocolDefined`] through the same chokepoint as
/// `keys/sign`. The audit row records the subject, the alternative names and
/// the SHA-256 of the signed DER.
#[allow(clippy::too_many_arguments)]
pub async fn sign_csr(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
    subject: &[vta_sdk::protocols::key_management::sign_csr::SignCsrRdnAttribute],
    alt_names: Option<&vta_sdk::protocols::key_management::sign_csr::SignCsrSubjectAltNames>,
    channel: &str,
) -> Result<(String, String), ProtocolSignRefusal> {
    use crate::operations::sign_formats::{
        CsrKey, certification_request_info, certification_request_pem, check_csr_subject,
    };
    use sha2::{Digest, Sha256};
    ensure_may_protocol_sign(
        acl_ks,
        auth,
        "keys/sign-csr",
        Capability::SignCsr,
        "sign-csr",
    )
    .await?;
    // `keys/sign-csr` has no version over `keys/_shared/0.3`.
    let (record, algorithm, public) =
        protocol_signing_key(keys_ks, auth, key_id, KeysVocabulary::Before0_3).await?;
    let key = CsrKey::from_jws_key(&public)
        .ok_or_else(|| ProtocolSignRefusal::KeyTypeUnsupported(record.key_type.clone()))?;
    check_csr_subject(subject)?;
    let info = certification_request_info(subject, alt_names, &key);

    let subject_text = subject
        .iter()
        .map(|a| format!("{}={}", a.type_, a.value.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    let names_text = alt_names
        .map(|n| {
            n.dns
                .iter()
                .flatten()
                .map(|d| format!("dns:{}", d.as_str()))
                .chain(
                    n.uri
                        .iter()
                        .flatten()
                        .map(|u| format!("uri:{}", u.as_str())),
                )
                .chain(
                    n.email
                        .iter()
                        .flatten()
                        .map(|e| format!("email:{}", e.as_str())),
                )
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let detail = format!(
        "subject={subject_text} san={names_text} sha256={}",
        hex::encode(Sha256::digest(&info))
    );
    let signature = sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        &info,
        &algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign-csr",
            detail: Some(&detail),
        },
        vta_key_roles::key_use::KeyUse::GeneralSigning,
    )
    .await?;
    let pem = certification_request_pem(&info, &key, &signature).map_err(AppError::Internal)?;
    Ok((pem, record.public_key))
}

/// Refuse a document whose `expiresAt` is not an RFC 3339 time or has passed,
/// as `vault/sign-trust-task` does: a proof over an expired document serves
/// only a verifier that does not read times.
fn refuse_expired(document: &serde_json::Value) -> Result<(), String> {
    let Some(expires) = document.get("expiresAt") else {
        return Ok(());
    };
    let text = expires
        .as_str()
        .ok_or_else(|| "expiresAt is not an RFC 3339 time".to_string())?;
    let at = affinidi_time::parse_rfc3339(text)
        .map_err(|e| format!("expiresAt is not an RFC 3339 time: {e}"))?;
    if at < crate::clock::now() {
        return Err(format!("the document expired at {text}; it is not signed"));
    }
    Ok(())
}

/// What [`sign_document`] returns: the document with its proof, the proof on
/// its own, and the DID it was signed as.
#[derive(Debug, Clone)]
pub struct SignedDocument {
    pub document: serde_json::Value,
    pub proof: serde_json::Value,
    pub signer_did: String,
}

/// How far a `created` the producer names may be from this VTA's clock
/// (`keys/sign-document` item 10).
pub(super) const DOCUMENT_CREATED_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(5 * 60);

/// The `maxLength` of `keys/sign-document/0.6`'s response `signerDid`: 8,192
/// characters, the bound the registry sets for every DID member
/// (trust-tasks-tf #1648). A longer signer DID is refused before signing
/// (item 6); `signer_did_bounds_are_the_pinned_schemas` holds it to the pinned
/// bundle.
pub(crate) const SIGNER_DID_MAX_CHARS: usize = 8192;

/// The `maxLength` of `keys/sign-document/0.5`'s response `signerDid`: 4,096
/// characters, which every `did:key` of a key type that signs a document fits
/// (an ML-DSA-87 one, the longest, is at most 3,552). A request at 0.5 with a
/// longer signer DID is refused `failedPrecondition` before signing.
pub(crate) const SIGNER_DID_MAX_CHARS_0_5: usize = 4096;

/// The `maxLength` of `signerDid` in `keys/sign-document/0.1` – `0.4`'s
/// responses: 2,048 characters, which an ML-DSA-65 or -87 key's own `did:key`
/// exceeds. A request at one of those versions with a longer signer DID is
/// still refused `failedPrecondition` before signing — never answered with a
/// `signerDid` its schema cannot carry.
pub(crate) const SIGNER_DID_MAX_CHARS_THROUGH_0_4: usize = 2048;

/// `keys/sign-document/0.1` – `0.5`: a Data Integrity proof over a JSON
/// document — `eddsa-jcs-2022` for an Ed25519 key, at `0.3` (`vocabulary`)
/// `mldsa87-jcs-2024` for an ML-DSA-87 one, and from `0.4` (`suites`)
/// `mldsa44-jcs-2024` / `mldsa65-jcs-2024` for an ML-DSA-44 / -65 one, their
/// `proofValue` base64url: the key decides the suite — from a key that never
/// leaves the VTA, made **only as the DID
/// the document names** in `issuer` or `controller`, and only for a
/// relationship that DID's document grants the key. The signer DID may be at
/// most `signer_did_max_chars` long — the version's `signerDid` bound
/// (`SIGNER_DID_MAX_CHARS` at 0.6, `SIGNER_DID_MAX_CHARS_0_5` at 0.5,
/// `SIGNER_DID_MAX_CHARS_THROUGH_0_4` before).
///
/// The checks run in the specification's order — the document's own before the
/// key is looked up, the key's DID document after — so no refusal says
/// anything about a key the caller could not name. The signer DID's document
/// is never taken from the request: a `did:key`'s is read from the identifier,
/// a `did:peer`'s derived from it, a `did:webvh` this VTA minted read from its
/// own log, and anything else resolved. The VTA builds the proof configuration and the hash
/// data itself ([`crate::operations::sign_formats`]) and signs those bytes (64
/// for `eddsa-jcs-2022` and `mldsa44-jcs-2024`, 96 for `mldsa65-jcs-2024`, 128
/// for `mldsa87-jcs-2024`) as
/// [`SigningDomain::ProtocolDefined`] through the same chokepoint as
/// `keys/sign`, so scope, the context's signing policy and its daily quota
/// apply. The audit row names the signer, the method, the purpose, the
/// document's `id` and `type`, and the SHA-256 of the hash data — never the
/// document.
///
/// It never signs a document whose type
/// [`signing_classification`](crate::operations::signing_classification)
/// keeps to `vault/sign-trust-task` — an approval (`task-consent/decision`,
/// `auth/step-up/approve-response`, item 7a's user verification), a sign-in
/// (`auth/oob/identify`, `auth/oob/grant`, `auth/signing-key/authorize`) — nor
/// a registry type it does not classify (VTI-KEY-089). Refused as
/// `permissionDenied`, after the capability gate. Nor does it sign a document
/// whose `expiresAt` has passed.
#[allow(clippy::too_many_arguments)]
pub async fn sign_document(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    stores: crate::operations::persona::PersonaStores<'_>,
    resolver: Option<&affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    auth: &AuthClaims,
    key_id: &str,
    document: &serde_json::Value,
    proof_purpose: Option<&str>,
    created: Option<&str>,
    challenge: Option<&str>,
    domain: Option<&str>,
    vocabulary: KeysVocabulary,
    suites: vta_signing::di::DocumentSuites,
    signer_did_max_chars: usize,
    standing: &crate::operations::standing_documents::StandingGate<'_>,
    channel: &str,
) -> Result<SignedDocument, ProtocolSignRefusal> {
    use crate::operations::sign_formats::{
        FormatRefusal, did_key_methods, document_signer, signer_methods,
    };
    use sha2::{Digest, Sha256};

    // Items 1 – 2.
    ensure_may_protocol_sign(
        acl_ks,
        auth,
        "keys/sign-document",
        Capability::SignDocument,
        "sign-document",
    )
    .await?;
    // A document the signing classification keeps to `vault/sign-trust-task`
    // (an approval, a sign-in) or does not classify is never signed here
    // (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a).
    if let Some(refusal) =
        crate::operations::signing_classification::general_signer_refusal(document)
    {
        return Err(AppError::Forbidden(refusal.message("keys/sign-document")).into());
    }
    // An expired document is not signed, as `vault/sign-trust-task` refuses
    // one: a proof over it serves only a verifier that does not read times.
    refuse_expired(document).map_err(FormatRefusal::InvalidArgument)?;
    // Items 3 – 4: the document alone.
    let signer = document_signer(document)?;
    // A document that acts at this VTA as its signer is signed as another DID
    // only for a caller with authority over that DID's entry.
    crate::operations::standing_documents::require_authority_over_signer(
        standing,
        auth,
        &signer,
        document,
        "keys/sign-document",
        channel,
    )
    .await?;
    // Items 5 – 7: the key — in scope and active (item 5); a signer DID the
    // version's response can name (item 6, failedPrecondition, before any
    // signing: 4,096 characters at 0.5, 2,048 before); and
    // a key whose suite this version defines (item 7): Ed25519 signs
    // `eddsa-jcs-2022`, at 0.3 ML-DSA-87 signs `mldsa87-jcs-2024`, and at 0.4
    // ML-DSA-44 / -65 sign `mldsa44-jcs-2024` / `mldsa65-jcs-2024` (`suites`).
    // The key alone decides the suite; the version, whether it may answer.
    let (record, algorithm, _) = protocol_signing_key(keys_ks, auth, key_id, vocabulary).await?;
    if signer.chars().count() > signer_did_max_chars {
        return Err(ProtocolSignRefusal::SignerDidTooLong(format!(
            "the signer DID is {} characters, longer than the {signer_did_max_chars} this \
             version's keys/sign-document response admits; ask keys/sign-document/0.5, or \
             sign as a DID whose identifier does not carry the key, such as a did:webvh",
            signer.chars().count()
        )));
    }
    let Some(suite) = suites.for_algorithm(algorithm.core()) else {
        return Err(ProtocolSignRefusal::KeyTypeUnsupported(record.key_type));
    };
    let key = vta_signing::PublicKey::from_did_key(&record.public_key)
        .map_err(|e| AppError::Internal(format!("key {key_id}'s public key: {e}")))?;

    // Item 6, for a key bound to another protocol: a key that authorizes the
    // log of a `did:webvh` this VTA holds is bound to that log, and does not
    // sign as its own `did:key`. A webvh log entry's proof is exactly an
    // `eddsa-jcs-2022` proof by `did:key:<update key>`, so signing a caller's
    // document that way would let any holder of `sign-document` in the context
    // write the DID's next entry. It still signs as the `did:webvh` it serves,
    // whose proofs name that DID's own method — which a log verifier never
    // accepts. (That one key is both, against VTI-KEY-093, is registered in the
    // specification's divergence register.) Read from the logs themselves
    // (`did_webvh::log_authority`), so an update that declares no keys, a DID
    // older than the key-handle index, or an update key that is also a method
    // is covered alike.
    #[cfg(feature = "webvh")]
    if signer.starts_with("did:key:")
        && let Some(did) = crate::operations::did_webvh::log_authority::log_authorized_by(
            stores.webvh_ks,
            &record.public_key,
        )
        .await?
    {
        let reason = format!(
            "{key_id} authorizes the log of {did}, so it signs only as that DID, never as its \
             own did:key"
        );
        tracing::error!(
            audit = true,
            security_alert = true,
            did = %auth.did,
            key_id,
            log_did = %did,
            channel,
            "sign-document refused: the key authorizes a did:webvh log",
        );
        audit::record_with_detail_best_effort(
            audit,
            crate::operations::key_custody::CUSTODY_VIOLATION_ACTION,
            &auth.did,
            Some(key_id),
            "denied",
            Some(channel),
            record.context_id.as_deref(),
            Some(&reason),
        )
        .await;
        return Err(ProtocolSignRefusal::KeyNotActive(reason));
    }

    // Item 8: the signer DID's own document, never one from the request.
    let own = match did_key_methods(&signer) {
        Some(m) => Some(m),
        None => crate::operations::persona::own_document(stores, &signer)
            .await?
            .map(|doc| signer_methods(&signer, &doc)),
    };
    let methods = match own {
        Some(m) => m,
        None => {
            let Some(resolver) = resolver else {
                return Err(ProtocolSignRefusal::KeyNotActive(format!(
                    "this VTA resolves no DID documents, so it cannot tell whether {key_id} is                      a verification method of {signer}"
                )));
            };
            let resolved = resolver.resolve(&signer).await.map_err(|e| {
                ProtocolSignRefusal::KeyNotActive(format!(
                    "the document of {signer} could not be resolved: {e}"
                ))
            })?;
            crate::auth::standing::recheck(auth).await?;
            let doc = serde_json::to_value(&resolved.doc)
                .map_err(|e| AppError::Internal(format!("resolved document: {e}")))?;
            signer_methods(&signer, &doc)
        }
    };
    let named_by = if document.get("issuer").is_some() {
        "issuer"
    } else {
        "controller"
    };
    let keyed: Vec<_> = methods.into_iter().filter(|m| m.key == key).collect();
    if keyed.is_empty() {
        return Err(FormatRefusal::IssuerMismatch(named_by).into());
    }
    // Item 9: the first method the DID lists the key under for this purpose.
    let purpose: &'static str = match proof_purpose.unwrap_or("assertionMethod") {
        "assertionMethod" => "assertionMethod",
        "authentication" => "authentication",
        other => {
            return Err(AppError::Validation(format!("proofPurpose {other} is not served")).into());
        }
    };
    let Some(method) = keyed.iter().find(|m| m.purposes.contains(&purpose)) else {
        return Err(FormatRefusal::PurposeNotAuthorized(purpose).into());
    };
    crate::operations::standing_documents::require_own_method(&signer, &method.id)?;

    // Item 10: the key's signature dates the proof, so the producer cannot
    // back- or forward-date it beyond the window.
    let now = crate::clock::now();
    let created = match created {
        Some(c) => {
            let at = affinidi_time::parse_rfc3339(c)
                .map_err(|e| FormatRefusal::InvalidArgument(format!("created: {e}")))?;
            let offset = at.duration_since(now).unwrap_or_else(|e| e.duration());
            if offset > DOCUMENT_CREATED_WINDOW {
                return Err(FormatRefusal::InvalidArgument(format!(
                    "created {c} is more than five minutes from this VTA's clock"
                ))
                .into());
            }
            c.to_string()
        }
        None => crate::clock::rfc3339_secs(now),
    };

    // Item 11: the proof is built here, and the suite's hash data is all that
    // is signed.
    let input = vta_signing::di::prepare_document(
        suite, document, &method.id, purpose, &created, challenge, domain,
    )?;
    let hash_data = input.bytes();
    let detail = format!(
        "signer={signer} vm={} purpose={purpose} id={} type={} sha256={}",
        method.id,
        document
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-"),
        document
            .get("type")
            .map(|t| t.to_string())
            .unwrap_or_else(|| "-".into()),
        hex::encode(Sha256::digest(hash_data))
    );
    let signature = sign_payload_bytes(
        keys_ks,
        imported_ks,
        internal_ks,
        contexts_ks,
        acl_ks,
        engine,
        audit,
        auth,
        key_id,
        hash_data,
        &algorithm,
        SigningDomain::ProtocolDefined,
        channel,
        SignAuditRow {
            action: "keys.sign-document",
            detail: Some(&detail),
        },
        vta_key_roles::key_use::KeyUse::GeneralSigning,
    )
    .await?;

    // Item 12.
    let secured = vta_signing::di::finish_document(input, &signature);
    Ok(SignedDocument {
        document: secured.document,
        proof: secured.proof,
        signer_did: signer,
    })
}

/// Ephemeral derive-and-sign: derive an Ed25519 key at `derivation_path` from
/// the VTA's seed, sign `payload`, and return `{ public_key, signature }`
/// **without persisting a `KeyRecord`**.
///
/// This is the signing oracle that lets a fleet manager (whose fleet seed *is*
/// this VTA's seed, ideally TEE-sealed) act as any derived child identity — e.g.
/// a per-VTA super-admin at `m/26'/9'/<idx>'` — so the seed never leaves the
/// VTA.
///
/// **Super-admin only, and only inside `m/26'/9'`**
/// ([`vta_keys::custody::DELEGATED_IDENTITY_ROOT`]). The caller picks the
/// identity it signs as, so a role-only gate let a context-scoped admin sign as
/// any key the VTA holds, including its own `did:webvh` update key. The subtree
/// confinement holds even for a super-admin: this oracle never signs as a key
/// a record exists for. Every signature is audited with the path and a digest
/// of what was signed (VTI-VTA-006).
///
/// The payload is bytes this VTA cannot inspect, so the signature is over
/// `opaque_signing_input(payload)`, as `keys/sign` makes one: it answers no
/// protocol's question. A Trust Task or a credential is signed with
/// [`derive_and_sign_document`], which reads what it signs.
#[allow(clippy::too_many_arguments)]
pub async fn derive_and_sign(
    keys_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    auth: &AuthClaims,
    audit: &vta_audit::SharedAuditSink,
    key_type: &KeyType,
    derivation_path: &str,
    payload: &[u8],
    algorithm: &SignAlgorithm,
    channel: &str,
) -> Result<DeriveAndSignResultBody, AppError> {
    // The same `Sign` gate as the stored-key oracle: this signs caller-supplied
    // bytes too, and a super-admin narrowed without `sign` asked not to.
    ensure_may_derive_and_sign(acl_ks, auth, "keys/derive-and-sign").await?;
    let signing_bytes = crate::operations::key_custody::derive_delegated_identity(
        keys_ks,
        engine,
        auth,
        derivation_path,
        "keys.derive-and-sign",
        audit,
        channel,
    )
    .await?;

    if !matches!(
        (algorithm, key_type),
        (SignAlgorithm::EdDSA, KeyType::Ed25519)
    ) {
        return Err(AppError::Validation(format!(
            "derive-and-sign currently supports only EdDSA/Ed25519 (got {algorithm}/{key_type:?})"
        )));
    }

    let signing_key = vta_signing::SigningSecret::ed25519_from_slice(signing_bytes.as_slice())
        .map_err(|e| AppError::Internal(format!("invalid Ed25519 key: {e}")))?;
    let public_key = encode_public_multibase(
        &KeyType::Ed25519,
        vta_signing::Signer::public_key(&signing_key).as_bytes(),
    );

    let signature_bytes = signing_key
        .sign_message(&vta_sdk::protocols::key_management::sign::opaque_signing_input(payload));
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature_bytes);

    info!(
        channel,
        derivation_path = %derivation_path,
        "ephemeral derive-and-sign (no key record persisted)"
    );
    record_delegated_signature(
        audit,
        auth,
        "keys.derive-and-sign",
        derivation_path,
        &format!("keyType={key_type} alg={algorithm}"),
        payload,
        channel,
    )
    .await?;

    Ok(DeriveAndSignResultBody {
        public_key,
        signature,
        algorithm: algorithm.clone(),
    })
}

/// Derive an Ed25519 key at `derivation_path` and attach an `eddsa-jcs-2022`
/// Data-Integrity proof to `document`, signed **as the derived key**, persisting
/// no key record. The DI-signing counterpart of [`derive_and_sign`].
///
/// Uses the same `DataIntegrityProof::sign` the VTA uses to issue VCs, so the
/// proof is correct-by-construction for any `affinidi-data-integrity` verifier.
/// This is how a fleet manager has its fleet VTA sign an `auth/authenticate/0.3`
/// document as a per-VTA super-admin (`m/26'/9'/<idx>'`) — the seed never leaves
/// the VTA. **Super-admin only, inside `m/26'/9'`**, for the reasons given on
/// [`derive_and_sign`]. Audited with a digest of the signed document.
#[allow(clippy::too_many_arguments)]
pub async fn derive_and_sign_document(
    keys_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    auth: &AuthClaims,
    audit: &vta_audit::SharedAuditSink,
    key_type: &KeyType,
    derivation_path: &str,
    mut document: serde_json::Value,
    proof_purpose: Option<&str>,
    standing: &crate::operations::standing_documents::StandingGate<'_>,
    channel: &str,
) -> Result<DeriveAndSignDocumentResultBody, AppError> {
    // `Sign`, as for `derive_and_sign`: the document is the caller's, and any
    // JSON object is accepted, so this is a general signing request.
    ensure_may_derive_and_sign(acl_ks, auth, "keys/derive-and-sign-document").await?;
    // Never a document the signing classification keeps to
    // `vault/sign-trust-task` or does not classify (see [`sign_document`]),
    // whatever key signs it.
    if let Some(refusal) =
        crate::operations::signing_classification::general_signer_refusal(&document)
    {
        return Err(AppError::Forbidden(
            refusal.message("keys/derive-and-sign-document"),
        ));
    }
    refuse_expired(&document).map_err(AppError::Validation)?;
    // A proof no verifier accepts is refused before any key is derived: the
    // purpose must name a signing relationship (VTI-KEY-022), never
    // `keyAgreement` or an arbitrary string. A did:key's key is listed under
    // all four, so any of them verifies.
    let proof_purpose =
        vti_common::auth::ProofPurpose::parse(proof_purpose.unwrap_or("assertionMethod"))
            .map_err(|e| AppError::Validation(format!("proofPurpose: {e}")))?
            .as_str();
    let signing_bytes = crate::operations::key_custody::derive_delegated_identity(
        keys_ks,
        engine,
        auth,
        derivation_path,
        "keys.derive-and-sign-document",
        audit,
        channel,
    )
    .await?;

    if !matches!(key_type, KeyType::Ed25519) {
        return Err(AppError::Validation(format!(
            "derive-and-sign-document currently supports only Ed25519 (got {key_type:?})"
        )));
    }
    if !document.is_object() {
        return Err(AppError::Validation(
            "document must be a JSON object".into(),
        ));
    }

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&signing_bytes);

    // The derived identity's did:key + its verification method (did:key:zX#zX),
    // and a Secret built from the derived private key — identical to how the VTA
    // builds its issuer Secret.
    let pub_mb = encode_public_multibase(&KeyType::Ed25519, signing_key.verifying_key().as_bytes());
    let signer_did = format!("did:key:{pub_mb}");
    let priv_mb = encode_private_multibase(&KeyType::Ed25519, &signing_key.to_bytes());
    let mut secret = Secret::from_multibase(&priv_mb, None)
        .map_err(|e| AppError::Internal(format!("construct derived Secret: {e}")))?;
    secret.id = format!("{signer_did}#{pub_mb}");
    // The same rule as [`sign_document`]'s, for the derived identity.
    crate::operations::standing_documents::require_authority_over_signer(
        standing,
        auth,
        &signer_did,
        &document,
        "keys/derive-and-sign-document",
        channel,
    )
    .await?;
    crate::operations::standing_documents::require_own_method(&signer_did, &secret.id)?;

    // JCS is presence-sensitive — sign the proof-less shape (verifiers strip
    // `proof` too).
    if let Some(obj) = document.as_object_mut() {
        obj.remove("proof");
    }
    let proof = DataIntegrityProof::sign(
        &document,
        &secret,
        SignOptions::new()
            .with_proof_purpose(proof_purpose)
            .with_cryptosuite(CryptoSuite::EddsaJcs2022)
            .with_created(std::time::SystemTime::now()),
    )
    .await
    .map_err(|e| AppError::Internal(format!("DI-sign document: {e}")))?;
    document
        .as_object_mut()
        .expect("checked is_object above")
        .insert(
            "proof".to_string(),
            serde_json::to_value(&proof)
                .map_err(|e| AppError::Internal(format!("serialize proof: {e}")))?,
        );

    info!(
        channel,
        derivation_path = %derivation_path,
        "derive-and-sign-document (DI proof, no key record persisted)"
    );
    let signed_bytes = serde_json::to_vec(&document)
        .map_err(|e| AppError::Internal(format!("serialize signed document: {e}")))?;
    record_delegated_signature(
        audit,
        auth,
        "keys.derive-and-sign-document",
        derivation_path,
        &format!("keyType={key_type} proofPurpose={proof_purpose}"),
        &signed_bytes,
        channel,
    )
    .await?;
    Ok(DeriveAndSignDocumentResultBody {
        signer_did,
        document,
    })
}

/// Audit a delegated-identity signature: who, as which path, and a SHA-256 of
/// what was signed (VTI-VTA-006: record what was signed, for which caller). A
/// digest, not the payload, because the payload may carry personal data an
/// audit row must not embed (VTI-AUD-005).
///
/// An error means the row was not written, and the caller must drop the
/// signature rather than return it: see [`sign_payload_recorded`].
pub(super) async fn record_delegated_signature(
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    action: &str,
    derivation_path: &str,
    detail: &str,
    signed: &[u8],
    channel: &str,
) -> Result<(), AppError> {
    use sha2::Digest;
    let digest = hex::encode(sha2::Sha256::digest(signed));
    audit::record_with_detail_or_withhold(
        audit,
        action,
        &auth.did,
        Some(derivation_path),
        "success",
        Some(channel),
        None,
        Some(&format!("{detail} sha256:{digest}")),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthClaims;
    use crate::operations::keys::test_support::*;
    use vti_common::acl::Role;

    /// VTI-KEY-032 (found alongside FTL-29904): a context-scoped admin must not
    /// make the VTA derive a key outside its own context's subtree. The target
    /// here is the VTA's own `did:webvh` update-key path. Before the fix
    /// `create_key` accepted it, recorded the key under the caller's context,
    /// and `get_key_secret`'s scope check, which reads that context, then
    /// released the VTA's private key.
    #[tokio::test]
    async fn vti_key_032_context_admin_cannot_derive_outside_its_context() {
        let h = TestHarness::new().await;
        let super_admin = h.super_admin_auth();
        let tenant = h.context_admin_auth();

        let victim = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &super_admin,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: Some("m/26'/0'/0'/0'".into()),
                key_id: Some("vta-update-key".into()),
                mnemonic: None,
                label: None,
                context_id: None,
            },
            "test",
        )
        .await
        .expect("super-admin creates the VTA's own key");

        let attempt = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &tenant,
            CreateKeyParams {
                owner_handle: None,
                internal: false,
                key_type: KeyType::Ed25519,
                derivation_path: Some("m/26'/0'/0'/0'".into()),
                key_id: Some("innocuous".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await;
        assert!(
            matches!(attempt, Err(AppError::Forbidden(_))),
            "a context admin must not choose a derivation path, got {:?}",
            attempt.map(|c| c.public_key == victim.public_key)
        );

        // Defence in depth (custody rule 6): a record already planted this way,
        // by a build before the fix or through a restore, is inert. It can be
        // neither exported nor used to sign, even by its own context's admin.
        let now = crate::clock::now();
        let planted = KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: "planted".into(),
            derivation_path: "m/26'/0'/0'/0'".into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: victim.public_key.clone(),
            label: None,
            context_id: Some("test-ctx".into()),
            exportable: None,
            seed_id: None,
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: now,
            updated_at: now,
        };
        h.keys_ks
            .insert(keys::store_key("planted"), &planted)
            .await
            .unwrap();
        let export = get_key_secret(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.acl_ks,
            h.stores(),
            &h.engine,
            &h.audit,
            &tenant,
            "planted",
            ExportChannel::Local("test"),
        )
        .await;
        assert!(
            matches!(export, Err(AppError::Forbidden(_))),
            "export: {export:?}"
        );
        let sign = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &tenant,
            "planted",
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(sign, Err(AppError::Forbidden(_))),
            "sign: {sign:?}"
        );
    }

    /// `keys/derive-and-sign` lets the caller pick the identity it signs as, so
    /// it is super-admin only and confined to the delegated subtree: a tenant
    /// admin cannot sign as the VTA (or anyone else) through it.
    #[tokio::test]
    async fn derive_and_sign_refuses_a_context_admin_and_foreign_paths() {
        let h = TestHarness::new().await;
        let sign = async |auth: &AuthClaims, path: &str| {
            derive_and_sign(
                &h.keys_ks,
                &h.acl_ks,
                &h.engine,
                auth,
                &h.audit,
                &KeyType::Ed25519,
                path,
                b"x",
                &SignAlgorithm::EdDSA,
                "test",
            )
            .await
        };
        let tenant = h.context_admin_auth();
        let admin = h.super_admin_auth();
        assert!(matches!(
            sign(&tenant, "m/26'/9'/0'").await,
            Err(AppError::Forbidden(_))
        ));
        // The VTA's did:webvh update-key path: refused even for a super-admin.
        assert!(matches!(
            sign(&admin, "m/26'/0'/0'/0'").await,
            Err(AppError::Forbidden(_))
        ));
        assert!(sign(&admin, "m/26'/9'/0'").await.is_ok());
    }

    #[tokio::test]
    async fn test_sign_and_verify_ed25519() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();

        // First create a key
        let key = create_key(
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
                key_id: Some("sign-test-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create_key should succeed");

        // Sign a payload
        let payload = b"hello world";
        let result = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &auth,
            &key.key_id,
            payload,
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("sign_payload should succeed");

        assert_eq!(result.key_id, "sign-test-key");
        assert_eq!(result.algorithm, SignAlgorithm::EdDSA);
        // Verify the signature is valid base64url
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&result.signature)
            .expect("signature should be valid base64url");
        assert!(!decoded.is_empty(), "decoded signature must be non-empty");
        // Ed25519 signatures are 64 bytes
        assert_eq!(decoded.len(), 64, "Ed25519 signature should be 64 bytes");
    }

    #[tokio::test]
    async fn derive_and_sign_is_ephemeral_admin_only_and_verifies() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        let payload = b"fleet super-admin auth challenge";

        let result = derive_and_sign(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &h.audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            payload,
            &SignAlgorithm::EdDSA,
            "test",
        )
        .await
        .expect("derive_and_sign should succeed for an admin");

        // The signature verifies against the returned (derived) public key.
        let (_, pk_bytes) = multibase::decode(&result.public_key).expect("multibase pubkey");
        assert_eq!(&pk_bytes[0..2], &[0xed, 0x01], "ed25519-pub multicodec");
        let vk = VerifyingKey::from_bytes(pk_bytes[2..].try_into().unwrap()).unwrap();
        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&result.signature)
            .unwrap();
        let sig = Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        vk.verify(
            &vta_sdk::protocols::key_management::sign::opaque_signing_input(payload),
            &sig,
        )
        .expect("signature must verify over the framed payload");
        // And answers for nothing else.
        assert!(vk.verify(payload, &sig).is_err());

        // Ephemeral: no key record was persisted.
        let listed = list_keys(
            &h.keys_ks,
            &auth,
            ListKeysParams {
                owner_handle: None,
                cursor: None,
                limit: None,
                status: None,
                context_id: None,
            },
            "test",
        )
        .await
        .expect("list keys");
        assert!(
            listed.keys.is_empty(),
            "derive_and_sign must not persist a key"
        );

        // A non-admin caller is rejected.
        let non_admin = AuthClaims {
            role: Role::Application,
            ..h.super_admin_auth()
        };
        assert!(
            derive_and_sign(
                &h.keys_ks,
                &h.acl_ks,
                &h.engine,
                &non_admin,
                &h.audit,
                &KeyType::Ed25519,
                "m/26'/9'/0'",
                payload,
                &SignAlgorithm::EdDSA,
                "test",
            )
            .await
            .is_err(),
            "non-admin must be rejected"
        );
    }

    #[tokio::test]
    async fn derive_and_sign_document_grafts_di_proof_as_derived_key() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        let doc = serde_json::json!({
            "type": "https://trusttasks.org/spec/auth/authenticate/0.3",
            "recipient": "did:web:member.example",
            "payload": { "challenge": "abc", "sessionId": "s1" },
        });

        let res = derive_and_sign_document(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &h.audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            doc.clone(),
            None,
            &h.standing(),
            "test",
        )
        .await
        .expect("derive_and_sign_document should succeed for an admin");

        // Signer is the derived super-admin did:key.
        assert!(
            res.signer_did.starts_with("did:key:z6Mk"),
            "{}",
            res.signer_did
        );
        // A proof was grafted, by the derived key, with a proofValue.
        let proof = res.document.get("proof").expect("proof grafted");
        assert!(
            proof.get("proofValue").and_then(|v| v.as_str()).is_some(),
            "proof has a proofValue"
        );
        let vm = proof
            .get("verificationMethod")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            vm.starts_with(&res.signer_did),
            "vm {vm} bound to signer {}",
            res.signer_did
        );

        // Deterministic: same path → same signer.
        let res2 = derive_and_sign_document(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &h.audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            doc,
            None,
            &h.standing(),
            "test",
        )
        .await
        .unwrap();
        assert_eq!(res.signer_did, res2.signer_did);

        // Non-admin rejected.
        let non_admin = AuthClaims {
            role: Role::Application,
            ..h.super_admin_auth()
        };
        assert!(
            derive_and_sign_document(
                &h.keys_ks,
                &h.acl_ks,
                &h.engine,
                &non_admin,
                &h.audit,
                &KeyType::Ed25519,
                "m/26'/9'/0'",
                serde_json::json!({"x": 1}),
                None,
                &h.standing(),
                "test",
            )
            .await
            .is_err(),
            "non-admin must be rejected"
        );
    }

    /// Context policy gates the signing oracle as a *resource-bound* guardrail:
    /// the key's context policy binds every signer — a context-scoped actor and
    /// the super-admin alike — while a key the policy permits still signs.
    #[tokio::test]
    async fn sign_payload_honours_context_policy_signable_keys() {
        use crate::contexts::{ContextRecord, store_context};
        use vta_sdk::context_policy::ContextPolicy;

        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

        // A context whose policy only permits a *different* key id.
        let now = crate::clock::now();
        store_context(
            &h.contexts_ks,
            &ContextRecord {
                id: "locked-ctx".into(),
                name: "locked".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/9'".into(),
                index: 9,
                created_at: now,
                updated_at: now,
                context_policy: Some(ContextPolicy {
                    signable_keys: Some(["allowed-key".to_string()].into_iter().collect()),
                    ..ContextPolicy::unrestricted()
                }),
            },
        )
        .await
        .expect("store locked-ctx");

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
                key_id: Some("blocked-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("locked-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create_key");

        // A context-scoped actor is denied: blocked-key is not in the allow-list.
        let scoped = AuthClaims {
            did: "did:key:z6MkScopedStaff".to_string(),
            role: Role::Admin,
            allowed_contexts: vec!["locked-ctx".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &scoped,
            &key.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "context-scoped sign of a non-allowed key must be Forbidden, got {denied:?}"
        );

        // Resource-bound: even the super-admin is gated by the key's context
        // policy. (The owner relaxes it via policy CRUD, not by bypassing here.)
        let denied_admin = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &admin,
            &key.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied_admin, Err(crate::error::AppError::Forbidden(_))),
            "super-admin is also bound by the key's context policy, got {denied_admin:?}"
        );

        // A key the policy *does* permit signs fine for the scoped actor.
        let allowed = create_key(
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
                key_id: Some("allowed-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("locked-ctx".into()),
            },
            "test",
        )
        .await
        .expect("create allowed-key");
        sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &scoped,
            &allowed.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("policy permits allowed-key");
    }

    /// Gate 4 (#818): the caller's own ACL row may narrow which key ids it
    /// can invoke the oracle on — the actor-scoped complement of the
    /// resource-bound `signable_keys` policy pinned above.
    #[tokio::test]
    async fn sign_payload_honours_acl_allowed_keys() {
        use vti_common::acl::{AclEntry, store_acl_entry};

        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

        // Two keys in the same context — the split gate 4 exists to express.
        for id in ["tenant-key-a", "tenant-key-b"] {
            create_key(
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
                    key_id: Some(id.into()),
                    mnemonic: None,
                    label: None,
                    context_id: Some("test-ctx".into()),
                },
                "test",
            )
            .await
            .expect("create key");
        }

        let caller_did = "did:key:z6MkFilteredSigner";
        let claims = AuthClaims {
            did: caller_did.to_string(),
            role: Role::Application,
            allowed_contexts: vec!["test-ctx".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        let sign = |key_id: &'static str| {
            let claims = claims.clone();
            let h = &h;
            async move {
                sign_payload(
                    &h.keys_ks,
                    &h.imported_ks,
                    &h.internal_ks,
                    &h.contexts_ks,
                    &h.acl_ks,
                    &h.engine,
                    &h.audit,
                    &claims,
                    key_id,
                    b"payload",
                    &SignAlgorithm::EdDSA,
                    SigningDomain::Opaque,
                    "test",
                )
                .await
            }
        };

        // No ACL filter (`allowed_keys: None`): every key in scope — the
        // pre-#818 behaviour, byte-identical.
        let entry = AclEntry::new(caller_did, Role::Application, "did:key:zSetup")
            .with_contexts(vec!["test-ctx".into()]);
        store_acl_entry(&h.acl_ks, &entry).await.unwrap();
        sign("tenant-key-a").await.expect("no filter: key-a signs");
        sign("tenant-key-b").await.expect("no filter: key-b signs");

        // A filter naming exactly key-a: key-b is refused, key-a still signs.
        // The narrowing bound the very next request — same claims, same live
        // "session", no revocation step in between (the gate reads the row).
        store_acl_entry(
            &h.acl_ks,
            &entry
                .clone()
                .with_allowed_keys(Some(["tenant-key-a".to_string()].into_iter().collect())),
        )
        .await
        .unwrap();
        sign("tenant-key-a").await.expect("filter names key-a");
        let denied = sign("tenant-key-b").await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "a key outside the caller's allowed_keys must be Forbidden, got {denied:?}"
        );

        // Trap 1: PRESENT-BUT-EMPTY is authorized on NO keys — the narrowest
        // grant, never a wildcard. If a bare `is_empty()` ever sneaks into
        // the gate, this is the assertion that catches it.
        store_acl_entry(
            &h.acl_ks,
            &entry.clone().with_allowed_keys(Some(Default::default())),
        )
        .await
        .unwrap();
        for key in ["tenant-key-a", "tenant-key-b"] {
            let denied = sign(key).await;
            assert!(
                matches!(denied, Err(crate::error::AppError::Forbidden(_))),
                "an EMPTY allowed_keys must refuse every key (got {denied:?} for {key})"
            );
        }
    }

    /// Gate 4 still binds when gate 0 does not run. A `ProtocolDefined`
    /// signature skips the `Sign` capability gate (VTI-VTA-007), so the row
    /// gate 4 judges is read on its own path. That is the case a "not loaded"
    /// state could have let through as "no row": [`CallerAcl`] has no such
    /// state, and this pins that the narrowing still refuses.
    #[tokio::test]
    async fn gate_4_binds_a_protocol_defined_signature_too() {
        use vti_common::acl::{AclEntry, store_acl_entry};

        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();
        for id in ["proto-key-a", "proto-key-b"] {
            create_key(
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
                    key_id: Some(id.into()),
                    mnemonic: None,
                    label: None,
                    context_id: Some("test-ctx".into()),
                },
                "test",
            )
            .await
            .expect("create key");
        }

        let caller_did = "did:key:z6MkProtocolSigner";
        let claims = AuthClaims {
            did: caller_did.to_string(),
            role: Role::Application,
            allowed_contexts: vec!["test-ctx".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        store_acl_entry(
            &h.acl_ks,
            &AclEntry::new(caller_did, Role::Application, "did:key:zSetup")
                .with_contexts(vec!["test-ctx".into()])
                .with_allowed_keys(Some(["proto-key-a".to_string()].into_iter().collect())),
        )
        .await
        .unwrap();

        let sign = |key_id: &'static str| {
            let claims = claims.clone();
            let h = &h;
            async move {
                sign_payload(
                    &h.keys_ks,
                    &h.imported_ks,
                    &h.internal_ks,
                    &h.contexts_ks,
                    &h.acl_ks,
                    &h.engine,
                    &h.audit,
                    &claims,
                    key_id,
                    b"payload",
                    &SignAlgorithm::EdDSA,
                    SigningDomain::ProtocolDefined,
                    "test",
                )
                .await
            }
        };
        sign("proto-key-a")
            .await
            .expect("the key the filter names signs");
        let denied = sign("proto-key-b").await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "gate 4 must refuse a key outside allowed_keys without gate 0, got {denied:?}"
        );
    }

    /// Gate 4 intersects — it never widens. A filter naming a key outside the
    /// caller's contexts does not grant it: the context gate still runs
    /// first, so the caller is refused before its key filter is even asked.
    /// And the filter binds the unscoped-key path too: a super-admin whose
    /// entry names specific keys asked to be bound to them.
    #[tokio::test]
    async fn sign_payload_allowed_keys_only_narrows_never_widens() {
        use crate::contexts::{ContextRecord, store_context};
        use vta_sdk::context_policy::ContextPolicy;
        use vti_common::acl::{AclEntry, store_acl_entry};

        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

        // A key in a context the caller does NOT hold.
        let now = crate::clock::now();
        store_context(
            &h.contexts_ks,
            &ContextRecord {
                id: "other-ctx".into(),
                name: "other".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/31'".into(),
                index: 31,
                created_at: now,
                updated_at: now,
                context_policy: Some(ContextPolicy::unrestricted()),
            },
        )
        .await
        .unwrap();
        let foreign = create_key(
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
                key_id: Some("foreign-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("other-ctx".into()),
            },
            "test",
        )
        .await
        .unwrap();

        // The caller's entry NAMES the foreign key — and must still be
        // refused, because the filter intersects with the context scope.
        let caller_did = "did:key:z6MkOverreach";
        store_acl_entry(
            &h.acl_ks,
            &AclEntry::new(caller_did, Role::Application, "did:key:zSetup")
                .with_contexts(vec!["test-ctx".into()])
                .with_allowed_keys(Some(["foreign-key".to_string()].into_iter().collect())),
        )
        .await
        .unwrap();
        let claims = AuthClaims {
            did: caller_did.to_string(),
            role: Role::Application,
            allowed_contexts: vec!["test-ctx".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &claims,
            &foreign.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "naming a key in allowed_keys must not reach past the context scope, got {denied:?}"
        );

        // Unscoped keys are gated too: a super-admin whose own row carries a
        // filter is bound by it even where no context policy exists.
        let unscoped = create_key(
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
                derivation_path: Some("m/26'/2'/77'/0'".into()),
                key_id: Some("unscoped-key".into()),
                mnemonic: None,
                label: None,
                context_id: None,
            },
            "test",
        )
        .await
        .unwrap();
        store_acl_entry(
            &h.acl_ks,
            &AclEntry::new(&admin.did, Role::Admin, "did:key:zSetup")
                .with_allowed_keys(Some(["some-other-key".to_string()].into_iter().collect())),
        )
        .await
        .unwrap();
        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &admin,
            &unscoped.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "a filtered super-admin is bound on unscoped keys too, got {denied:?}"
        );
    }

    /// A caller authorized in one context cannot sign with another context's
    /// key (#805).
    ///
    /// This is the property a declined proposal rests on. The VTA does not
    /// inspect what it signs, so "a multi-domain signer cannot sign as a domain
    /// it does not hold" is true *only* because the caller's context scope is
    /// checked against the key's. If this regressed, a compromised gateway
    /// holding one domain's session could sign as any domain whose key id it
    /// could name — and nothing about the request would look wrong.
    ///
    /// Note the granularity being pinned: **per context, not per key id**. A
    /// caller scoped to a context may sign with *every* key in it by default.
    /// Per-key narrowing exists in two opt-in forms — the resource-bound
    /// `signable_keys` policy and the actor-scoped `allowed_keys` ACL filter
    /// (#818), each covered above; separation between domains still comes
    /// from giving each its own context.
    #[tokio::test]
    async fn sign_payload_refuses_a_key_outside_the_callers_contexts() {
        use crate::contexts::{ContextRecord, store_context};
        use vta_sdk::context_policy::ContextPolicy;

        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

        // Two tenant contexts, both with an unrestricted policy — so the only
        // thing that can refuse below is the caller's context scope, not the
        // `signable_keys` guardrail (which has its own test above).
        let now = crate::clock::now();
        for (idx, id) in [(21u32, "domain-a"), (22, "domain-b")] {
            store_context(
                &h.contexts_ks,
                &ContextRecord {
                    id: id.into(),
                    name: id.into(),
                    did: None,
                    description: None,
                    parent: None,
                    base_path: format!("m/26'/2'/{idx}'"),
                    index: idx,
                    created_at: now,
                    updated_at: now,
                    context_policy: Some(ContextPolicy::unrestricted()),
                },
            )
            .await
            .unwrap_or_else(|e| panic!("store {id}: {e:?}"));
        }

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
                key_id: Some("domain-a-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("domain-a".into()),
            },
            "test",
        )
        .await
        .expect("create domain-a-key");

        // Authorized in `domain-b` only — a different tenant of the same VTA.
        let other_tenant = AuthClaims {
            did: "did:key:z6MkDomainB".to_string(),
            role: Role::Admin,
            allowed_contexts: vec!["domain-b".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };

        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &other_tenant,
            &key.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "signing another context's key must be Forbidden, got {denied:?}"
        );

        // ...and the same caller signs fine once the key is in *their* context,
        // so the refusal above is the scope check and not an unrelated failure.
        let own = create_key(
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
                key_id: Some("domain-b-key".into()),
                mnemonic: None,
                label: None,
                context_id: Some("domain-b".into()),
            },
            "test",
        )
        .await
        .expect("create domain-b-key");
        sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &other_tenant,
            &own.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("a caller signs with a key in their own context");
    }

    /// An **unscoped** key (no `context_id`) is super-admin-only (#805).
    ///
    /// Such a key has no context, so it has no context policy to constrain it —
    /// the resource-bound guardrail that binds even a super-admin simply does
    /// not apply. That makes the role floor the only thing standing between a
    /// scoped caller and an unconstrained signer, which is why it is asserted
    /// rather than assumed.
    #[tokio::test]
    async fn sign_payload_restricts_unscoped_keys_to_super_admin() {
        let h = TestHarness::new().await;
        let admin = h.super_admin_auth();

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
                derivation_path: Some("m/26'/2'/99'/0'".into()),
                key_id: Some("unscoped-key".into()),
                mnemonic: None,
                label: None,
                // No context — hence the explicit path (a context would
                // otherwise supply its own base path).
                context_id: None,
            },
            "test",
        )
        .await
        .expect("create unscoped-key");

        // A context-scoped admin is *not* a super-admin (its list is non-empty),
        // so it is refused — the `ActScope` distinction, not a role comparison.
        let scoped = AuthClaims {
            did: "did:key:z6MkScopedStaff".to_string(),
            role: Role::Admin,
            allowed_contexts: vec!["some-ctx".to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        };
        assert!(!scoped.is_super_admin());

        let denied = sign_payload(
            &h.keys_ks,
            &h.internal_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &scoped,
            &key.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(crate::error::AppError::Forbidden(_))),
            "a scoped caller must not sign with an unscoped key, got {denied:?}"
        );

        sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &admin,
            &key.key_id,
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("super-admin may use an unscoped key");
    }

    /// The other half: an internal key must actually be usable. A key nobody
    /// can export *and* nobody can sign with is just a liability.
    #[tokio::test]
    async fn an_internal_key_signs_through_the_oracle() {
        let h = TestHarness::new().await;
        let created = mint_internal(&h, "k-sign").await;
        assert_eq!(created.origin, keys::KeyOrigin::Internal);
        assert_eq!(
            created.derivation_path, "internal",
            "an internal key records no BIP-32 path — there is nothing to derive"
        );

        let sig = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &h.super_admin_auth(),
            "k-sign",
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("an internal key must be usable for signing");
        assert!(!sig.signature.is_empty());
    }

    /// VTI-VTA-006: a signature leaves only once its row is written. A sink
    /// that refuses the row (a poisoned store, a full disk) means no
    /// signature, and an error the caller can retry, not a signature the
    /// trail does not know about.
    #[tokio::test]
    async fn vti_vta_006_a_signature_that_cannot_be_recorded_is_withheld() {
        let h = TestHarness::new().await;
        mint_derived(&h, "k-unrecorded").await;
        let sink = recording_sink(true);
        let audit: vta_audit::SharedAuditSink = sink.clone();

        let err = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &audit,
            &h.super_admin_auth(),
            "k-unrecorded",
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect_err("an unrecorded signature must not leave");
        assert_audit_unavailable(&err);
        assert!(
            sink.rows.lock().await.is_empty(),
            "the refusing sink kept nothing"
        );

        // The same call signs once the sink records.
        sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &h.super_admin_auth(),
            "k-unrecorded",
            b"payload",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await
        .expect("signs when the row is written");
    }

    /// The narrower doors share the chokepoint, so they withhold too.
    #[tokio::test]
    async fn vti_vta_006_an_sshsig_that_cannot_be_recorded_is_withheld() {
        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;
        let audit: vta_audit::SharedAuditSink = recording_sink(true);

        let out = sshsig(&h, &audit, &auth, "git-key", &[7u8; 64]).await;
        match out {
            Err(SshsigRefusal::App(e)) => assert_audit_unavailable(&e),
            other => panic!("expected the signature withheld, got {other:?}"),
        }
    }

    /// Delegated identities record a digest of what they signed; that row is a
    /// precondition too, for both the bytes oracle and the document oracle.
    #[tokio::test]
    async fn vti_vta_006_a_delegated_signature_that_cannot_be_recorded_is_withheld() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        let audit: vta_audit::SharedAuditSink = recording_sink(true);

        let err = derive_and_sign(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            b"x",
            &SignAlgorithm::EdDSA,
            "test",
        )
        .await
        .expect_err("an unrecorded delegated signature must not leave");
        assert_audit_unavailable(&err);

        let err = derive_and_sign_document(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            serde_json::json!({
                "type": "https://trusttasks.org/spec/auth/authenticate/0.3",
                "recipient": "did:web:member.example",
                "payload": { "challenge": "abc", "sessionId": "s1" },
            }),
            None,
            &h.standing(),
            "test",
        )
        .await
        .expect_err("an unrecorded delegated document signature must not leave");
        assert_audit_unavailable(&err);
    }

    fn assert_audit_unavailable(err: &AppError) {
        assert!(
            matches!(
                err,
                AppError::ServiceError { status, message }
                    if status.as_u16() == 503
                        && message.contains("audit trail")
            ),
            "expected 503 audit unavailable, got {err:?}"
        );
    }

    /// An internal key has no derivation path, so it cannot be named after one.
    /// Refusing here beats minting an unrecoverable key under a generated id
    /// the operator never chose and may not record.
    #[tokio::test]
    async fn an_internal_key_requires_an_explicit_key_id() {
        let h = TestHarness::new().await;
        let err = create_key(
            &h.keys_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            &h.acl_ks,
            &h.super_admin_auth(),
            CreateKeyParams {
                owner_handle: None,
                internal: true,
                key_type: KeyType::Ed25519,
                derivation_path: None,
                key_id: None,
                mnemonic: None,
                label: None,
                context_id: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("explicit key_id")),
            "{err:?}"
        );
    }

    /// VTI-VTA-003 / VTI-VTA-007: `sign` is the capability to use a key through
    /// the generic oracle. An entry narrowed without it is refused opaque
    /// signing — which, before, the role floor let straight through.
    #[tokio::test]
    async fn vti_vta_007_opaque_signing_without_sign_is_refused() {
        let h = TestHarness::new().await;
        mint_derived(&h, "k-sign").await;
        let auth = h.context_admin_auth();

        sign_as(&h, &auth, "k-sign", SigningDomain::Opaque)
            .await
            .expect("an un-narrowed admin derives sign");

        store_narrowed(&h, &auth, vec![Capability::KeyExport]).await;
        let err = sign_as(&h, &auth, "k-sign", SigningDomain::Opaque)
            .await
            .expect_err("narrowed away, sign is gone");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("sign capability")),
            "{err:?}"
        );
        // Before the lookup: an id that does not exist is refused the same way.
        let absent = sign_as(&h, &auth, "k-none", SigningDomain::Opaque)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), absent.to_string());
    }

    /// VTI-VTA-007 the other way round: a constrained grant must not need the
    /// general one. Protocol-defined input is built inside the VTA by an
    /// operation that applied its own capability, so `sign` is not demanded.
    #[tokio::test]
    async fn vti_vta_007_protocol_defined_signing_does_not_need_sign() {
        let h = TestHarness::new().await;
        mint_derived(&h, "k-room").await;
        let auth = h.context_admin_auth();
        store_narrowed(&h, &auth, vec![Capability::CredentialWrite]).await;

        sign_as(&h, &auth, "k-room", SigningDomain::ProtocolDefined)
            .await
            .expect("a credential-write grant signs its own documents without sign");
    }

    /// The ephemeral oracles take caller bytes too, so they need `sign` — even
    /// from a super-admin, when its entry was narrowed without it.
    #[tokio::test]
    async fn derive_and_sign_without_sign_is_refused() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        store_narrowed(&h, &auth, vec![Capability::KeyExport]).await;

        let err = derive_and_sign(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &h.audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            b"hello",
            &SignAlgorithm::EdDSA,
            "test",
        )
        .await
        .expect_err("no sign");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("sign capability")),
            "{err:?}"
        );

        let err = derive_and_sign_document(
            &h.keys_ks,
            &h.acl_ks,
            &h.engine,
            &auth,
            &h.audit,
            &KeyType::Ed25519,
            "m/26'/9'/0'",
            serde_json::json!({ "a": 1 }),
            None,
            &h.standing(),
            "test",
        )
        .await
        .expect_err("no sign");
        assert!(
            matches!(&err, AppError::Forbidden(m) if m.contains("sign capability")),
            "{err:?}"
        );
    }

    /// A path has no key id to compare with the filter, so the filter refuses it.
    #[tokio::test]
    async fn derive_and_sign_is_refused_to_an_entry_with_a_key_filter() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        let mut entry =
            vti_common::acl::AclEntry::new(&auth.did, auth.role.clone(), "did:key:zRoot");
        // Whatever it lists, the path and nothing at all included.
        for keys in [vec![], vec!["m/26'/9'/0'".to_string()]] {
            entry.allowed_keys = Some(keys.into_iter().collect());
            vti_common::acl::store_acl_entry(&h.acl_ks, &entry)
                .await
                .unwrap();

            let err = derive_and_sign(
                &h.keys_ks,
                &h.acl_ks,
                &h.engine,
                &auth,
                &h.audit,
                &KeyType::Ed25519,
                "m/26'/9'/0'",
                b"hello",
                &SignAlgorithm::EdDSA,
                "test",
            )
            .await
            .expect_err("a key filter");
            assert!(
                matches!(&err, AppError::Forbidden(m) if m.contains("limited to named keys")),
                "{err:?}"
            );

            let err = derive_and_sign_document(
                &h.keys_ks,
                &h.acl_ks,
                &h.engine,
                &auth,
                &h.audit,
                &KeyType::Ed25519,
                "m/26'/9'/0'",
                serde_json::json!({ "a": 1 }),
                None,
                &h.standing(),
                "test",
            )
            .await
            .expect_err("a key filter");
            assert!(
                matches!(&err, AppError::Forbidden(m) if m.contains("limited to named keys")),
                "{err:?}"
            );
        }
    }

    /// The signature verifies over the SSHSIG signed data — and over nothing
    /// the caller sent. That is the property that makes `sign-sshsig` safe to
    /// grant where `sign` is not.
    #[tokio::test]
    async fn sign_sshsig_verifies_as_sshsig_and_as_nothing_else() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        use vta_sdk::protocols::key_management::sign_sshsig::signed_data;

        let h = TestHarness::new().await;
        let key = mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;
        let digest = [0x5Au8; 64];

        let out = sshsig(&h, &h.audit, &auth, "git-key", &digest)
            .await
            .expect("a sign-sshsig holder signs");
        assert_eq!(out.algorithm, SignAlgorithm::EdDSA);

        let (_, pk) = multibase::decode(&key.public_key).expect("multibase public key");
        let vk = VerifyingKey::from_bytes(pk[2..].try_into().unwrap()).unwrap();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&out.signature)
            .unwrap();
        let sig = Signature::from_slice(&sig).unwrap();
        vk.verify(&signed_data("git", "sha512", &digest), &sig)
            .expect("verifies over the SSHSIG signed data");
        assert!(
            vk.verify(&digest, &sig).is_err(),
            "not over the bare digest"
        );
        assert!(
            vk.verify(&signed_data("file", "sha512", &digest), &sig)
                .is_err(),
            "not under another namespace"
        );
    }

    /// The narrowing holds: a commit signer cannot reach the general oracle.
    #[tokio::test]
    async fn a_sign_sshsig_entry_cannot_use_the_generic_oracle() {
        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;
        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &auth,
            "git-key",
            b"anything at all",
            &SignAlgorithm::EdDSA,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(
            matches!(denied, Err(AppError::Forbidden(ref m)) if m.contains("sign capability")),
            "{denied:?}"
        );
    }

    /// `sign` is still accepted, for the transition the specification allows;
    /// an entry with neither is refused before any key is looked up.
    #[tokio::test]
    async fn sign_sshsig_takes_either_capability_and_refuses_neither() {
        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;

        store_narrowed(&h, &auth, vec![Capability::Sign]).await;
        sshsig(&h, &h.audit, &auth, "git-key", &[1u8; 64])
            .await
            .expect("sign is still accepted");

        store_narrowed(&h, &auth, vec![Capability::VaultRead]).await;
        let denied = sshsig(&h, &h.audit, &auth, "no-such-key", &[1u8; 64]).await;
        assert!(
            matches!(denied, Err(SshsigRefusal::App(AppError::Forbidden(ref m))) if m.contains("sign-sshsig")),
            "refused at the capability gate, before the key is looked up: {denied:?}"
        );
    }

    /// One warning for each caller, however often it signs, naming the right and
    /// the command that keeps what the entry has. Nothing changes the entry.
    #[tokio::test]
    async fn sign_sshsig_with_sign_alone_is_warned_of_once_and_recorded() {
        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(log.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // Keeps `tracing` asking every live subscriber, so a parallel test
        // without one cannot switch the warning off.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());

        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();
        // DIDs of this test alone: the warnings given are kept per process.
        let signer = |name: &str| AuthClaims {
            did: format!("did:key:z6MkTransition{name}"),
            ..git_auth()
        };

        let old = signer("Old");
        store_narrowed(&h, &old, vec![Capability::VaultRead, Capability::Sign]).await;
        for n in 0..3u8 {
            sshsig(&h, &audit, &old, "git-key", &[n; 64])
                .await
                .expect("still signs");
        }
        let new = signer("New");
        store_narrowed(&h, &new, vec![Capability::Sign, Capability::SignSshsig]).await;
        sshsig(&h, &audit, &new, "git-key", &[9u8; 64])
            .await
            .expect("signs");

        let said = log.text();
        assert_eq!(
            said.matches("a later release refuses it").count(),
            1,
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "pnm acl update {} --capabilities vault-read,sign,sign-sshsig",
                old.did
            )),
            "{said}"
        );
        assert!(!said.contains(&new.did), "{said}");
        let kept = vti_common::acl::get_acl_entry(&h.acl_ks, &old.did)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.capabilities, [Capability::VaultRead, Capability::Sign]);

        let rows = sink.rows.lock().await;
        let by_sign: Vec<bool> = rows
            .iter()
            .filter(|r| r.action == "keys.sign-sshsig")
            .map(|r| {
                r.detail
                    .as_deref()
                    .unwrap_or_default()
                    .ends_with(" capability=sign")
            })
            .collect();
        assert_eq!(by_sign, [true, true, true, false], "{rows:?}");
    }

    #[test]
    fn a_sign_only_caller_is_warned_of_again_after_a_day() {
        let mut warned = HashMap::new();
        assert!(warning_due(&mut warned, "a", 1_000));
        assert!(!warning_due(
            &mut warned,
            "a",
            1_000 + SIGN_ONLY_WARN_SECS - 1
        ));
        assert!(warning_due(
            &mut warned,
            "b",
            1_000 + SIGN_ONLY_WARN_SECS - 1
        ));
        assert!(warning_due(&mut warned, "a", 1_000 + SIGN_ONLY_WARN_SECS));
        assert_eq!(warned.len(), 2);
    }

    /// The two refusals the specification declares codes for.
    #[tokio::test]
    async fn sign_sshsig_declared_refusals() {
        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;

        let short = sshsig(&h, &h.audit, &auth, "git-key", &[1u8; 32]).await;
        assert!(
            matches!(short, Err(SshsigRefusal::InvalidArgument(_))),
            "a sha256-length digest under sha512: {short:?}"
        );

        let mut record: KeyRecord = h
            .keys_ks
            .get(keys::store_key("git-key"))
            .await
            .unwrap()
            .unwrap();
        record.status = KeyStatus::Revoked;
        h.keys_ks
            .insert(keys::store_key("git-key"), &record)
            .await
            .unwrap();
        let revoked = sshsig(&h, &h.audit, &auth, "git-key", &[1u8; 64]).await;
        assert!(
            matches!(revoked, Err(SshsigRefusal::KeyNotActive(_))),
            "{revoked:?}"
        );
    }

    /// One row per signature, under its own action, naming the namespace and
    /// the digest — what a post-compromise review asks for.
    #[tokio::test]
    async fn sign_sshsig_audits_namespace_and_digest() {
        let h = TestHarness::new().await;
        mint_derived(&h, "git-key").await;
        let auth = git_signer(&h).await;
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();

        sshsig(&h, &audit, &auth, "git-key", &[7u8; 64])
            .await
            .expect("signs");

        let rows = sink.rows.lock().await;
        let signed: Vec<_> = rows
            .iter()
            .filter(|r| r.action.starts_with("keys.sign"))
            .collect();
        assert_eq!(signed.len(), 1, "exactly one signing row: {rows:?}");
        assert_eq!(signed[0].action, "keys.sign-sshsig");
        assert_eq!(signed[0].resource.as_deref(), Some("git-key"));
        let detail = signed[0].detail.as_deref().unwrap_or_default();
        assert!(detail.starts_with("namespace=git sha512="), "{detail}");
    }

    /// A JWS from a P-256 and an Ed25519 key: `alg` from the key, the header
    /// the producer asked for, and a signature that verifies under the key.
    #[tokio::test]
    async fn sign_jws_signs_a_jws_that_verifies_under_the_key() {
        let h = TestHarness::new().await;
        let auth = verifier(&h, vec![Capability::SignJws]).await;
        for (key_id, key_type, want_alg) in [
            ("verifier-p256", KeyType::P256, "ES256"),
            ("verifier-ed", KeyType::Ed25519, "EdDSA"),
        ] {
            let record = mint_of_type(&h, key_id, key_type).await;
            let (token, alg) = jws(
                &h,
                &h.audit,
                &auth,
                key_id,
                serde_json::json!({ "typ": "oauth-authz-req+jwt", "kid": "did:example:v#key-1" }),
                serde_json::json!({ "nonce": "n-1", "iat": 1_791_709_200 }),
            )
            .await
            .expect("a sign-jws holder signs");
            assert_eq!(alg, want_alg);
            let claims = record_key(&record)
                .verify_compact(&token)
                .expect("verifies");
            assert_eq!(claims["nonce"], "n-1");
            let header: serde_json::Value = serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(token.split('.').next().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                header,
                serde_json::json!({ "alg": want_alg, "typ": "oauth-authz-req+jwt", "kid": "did:example:v#key-1" })
            );
        }
    }

    /// `sign` does not authorize either task here — this VTA frames
    /// `keys/sign` payloads, so `sign` is a grant that cannot yield a JWS or a
    /// certificate request — and each narrowed grant reaches only its own task.
    #[tokio::test]
    async fn protocol_signing_takes_its_own_capability_only() {
        let h = TestHarness::new().await;
        mint_of_type(&h, "verifier-p256", KeyType::P256).await;
        let subject = serde_json::json!({ "subject": [{ "type": "CN", "value": "Verifier" }] });

        let auth = verifier(&h, vec![Capability::Sign]).await;
        let denied = jws(
            &h,
            &h.audit,
            &auth,
            "verifier-p256",
            serde_json::json!({}),
            serde_json::json!({}),
        )
        .await;
        assert!(
            matches!(denied, Err(ProtocolSignRefusal::App(AppError::Forbidden(ref m))) if m.contains("sign-jws")),
            "{denied:?}"
        );
        let denied = csr(&h, &h.audit, &auth, "verifier-p256", subject.clone()).await;
        assert!(
            matches!(denied, Err(ProtocolSignRefusal::App(AppError::Forbidden(ref m))) if m.contains("sign-csr")),
            "{denied:?}"
        );

        let auth = verifier(&h, vec![Capability::SignJws]).await;
        let denied = csr(&h, &h.audit, &auth, "verifier-p256", subject.clone()).await;
        assert!(matches!(
            denied,
            Err(ProtocolSignRefusal::App(AppError::Forbidden(_)))
        ));
        let denied = sign_payload(
            &h.keys_ks,
            &h.imported_ks,
            &h.internal_ks,
            &h.contexts_ks,
            &h.acl_ks,
            &h.engine,
            &h.audit,
            &auth,
            "verifier-p256",
            b"anything at all",
            &SignAlgorithm::ES256,
            SigningDomain::Opaque,
            "test",
        )
        .await;
        assert!(matches!(denied, Err(AppError::Forbidden(_))), "{denied:?}");

        let auth = verifier(&h, vec![Capability::SignCsr]).await;
        csr(&h, &h.audit, &auth, "verifier-p256", subject)
            .await
            .expect("a sign-csr holder gets a request");
    }

    /// The refusals `keys/sign-jws/0.1` declares a code for.
    #[tokio::test]
    async fn sign_jws_declared_refusals() {
        use crate::operations::sign_formats::FormatRefusal;
        let h = TestHarness::new().await;
        let record = mint_of_type(&h, "verifier-p256", KeyType::P256).await;
        let other = mint_of_type(&h, "other-p256", KeyType::P256).await;
        mint_of_type(&h, "agreement", KeyType::X25519).await;
        let auth = verifier(&h, vec![Capability::SignJws]).await;
        let sign = |key: &'static str, header: serde_json::Value| {
            jws(
                &h,
                &h.audit,
                &auth,
                key,
                header,
                serde_json::json!({ "a": 1 }),
            )
        };

        let forbidden = sign("verifier-p256", serde_json::json!({ "alg": "none" })).await;
        assert!(
            matches!(forbidden, Err(ProtocolSignRefusal::Format(FormatRefusal::HeaderMemberForbidden(ref m))) if m == "alg"),
            "{forbidden:?}"
        );
        let wrong_cert = sign(
            "verifier-p256",
            serde_json::json!({ "x5c": [x5c_for(&other)] }),
        )
        .await;
        assert!(
            matches!(
                wrong_cert,
                Err(ProtocolSignRefusal::Format(FormatRefusal::InvalidArgument(
                    _
                )))
            ),
            "{wrong_cert:?}"
        );
        let (token, _) = sign(
            "verifier-p256",
            serde_json::json!({ "x5c": [x5c_for(&record)] }),
        )
        .await
        .expect("an x5c certifying the named key is signed");
        record_key(&record).verify_compact(&token).unwrap();

        let ka = sign("agreement", serde_json::json!({})).await;
        assert!(
            matches!(
                ka,
                Err(ProtocolSignRefusal::KeyTypeUnsupported(KeyType::X25519))
            ),
            "{ka:?}"
        );

        let mut revoked = record.clone();
        revoked.status = KeyStatus::Revoked;
        h.keys_ks
            .insert(keys::store_key("verifier-p256"), &revoked)
            .await
            .unwrap();
        let inactive = sign("verifier-p256", serde_json::json!({})).await;
        assert!(
            matches!(inactive, Err(ProtocolSignRefusal::KeyNotActive(_))),
            "{inactive:?}"
        );
    }

    /// The request names what was asked, carries the key's own public key, and
    /// its signature verifies — for P-256 (the EUDI access-certificate case)
    /// and Ed25519.
    #[tokio::test]
    async fn sign_csr_builds_a_request_a_ca_accepts() {
        use x509_parser::prelude::*;
        let h = TestHarness::new().await;
        let auth = verifier(&h, vec![Capability::SignCsr]).await;
        for (key_id, key_type) in [
            ("access-p256", KeyType::P256),
            ("access-ed", KeyType::Ed25519),
        ] {
            let record = mint_of_type(&h, key_id, key_type.clone()).await;
            let (pem, public_key) = csr(
                &h,
                &h.audit,
                &auth,
                key_id,
                serde_json::json!({
                    "subject": [
                        { "type": "C", "value": "DE" },
                        { "type": "O", "value": "Example Community e.V." },
                        { "type": "organizationIdentifier", "value": "LEIXG-5299000EXAMPLE000001" },
                        { "type": "CN", "value": "Example Community Verifier" }
                    ],
                    "subjectAltNames": {
                        "dns": ["verifier.community.example"],
                        "uri": ["https://verifier.community.example"]
                    }
                }),
            )
            .await
            .expect("a request");
            assert_eq!(public_key, record.public_key);
            assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
            assert!(pem.lines().all(|l| l.len() <= 64));

            let (_, der) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
            let (rest, req) = X509CertificationRequest::from_der(&der.contents).unwrap();
            assert!(rest.is_empty());
            req.verify_signature()
                .expect("the request's signature verifies");
            let info = &req.certification_request_info;
            assert_eq!(
                info.subject.to_string(),
                "C=DE, O=Example Community e.V., OID(2.5.4.97)=LEIXG-5299000EXAMPLE000001, CN=Example Community Verifier",
                "{key_type:?}"
            );
            let own = crate::operations::sign_formats::subject_public_key_info(
                &crate::operations::sign_formats::CsrKey::from_jws_key(&record_key(&record))
                    .unwrap(),
            );
            assert_eq!(
                info.subject_pki.raw,
                own.as_slice(),
                "the key's own public key"
            );
            let extensions: Vec<_> = req.requested_extensions().unwrap().collect();
            assert_eq!(extensions.len(), 1, "the subjectAltName alone");
            let ParsedExtension::SubjectAlternativeName(san) = extensions[0] else {
                panic!("{:?}", extensions[0]);
            };
            assert_eq!(
                san.general_names,
                vec![
                    GeneralName::DNSName("verifier.community.example"),
                    GeneralName::URI("https://verifier.community.example"),
                ]
            );
        }
    }

    /// A subject attribute that breaks the table is refused as it stands, and
    /// nothing is signed.
    #[tokio::test]
    async fn sign_csr_refuses_a_subject_it_would_have_to_repair() {
        use crate::operations::sign_formats::FormatRefusal;
        let h = TestHarness::new().await;
        mint_of_type(&h, "access-p256", KeyType::P256).await;
        let auth = verifier(&h, vec![Capability::SignCsr]).await;
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();
        let refused = csr(
            &h,
            &audit,
            &auth,
            "access-p256",
            serde_json::json!({ "subject": [{ "type": "CN", "value": "ok" }, { "type": "C", "value": "de" }] }),
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(ProtocolSignRefusal::Format(FormatRefusal::SubjectInvalid {
                    member: "subject",
                    index: Some(1),
                    ..
                }))
            ),
            "{refused:?}"
        );
        assert!(
            sink.rows
                .lock()
                .await
                .iter()
                .all(|r| !r.action.starts_with("keys.sign"))
        );
    }

    /// One row per signature, under each task's own action, carrying the
    /// digest of what was signed and never the payload.
    #[tokio::test]
    async fn protocol_signing_audits_the_digest_not_the_payload() {
        let h = TestHarness::new().await;
        mint_of_type(&h, "verifier-p256", KeyType::P256).await;
        let auth = verifier(&h, vec![Capability::SignJws, Capability::SignCsr]).await;
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();

        jws(
            &h,
            &audit,
            &auth,
            "verifier-p256",
            serde_json::json!({ "typ": "oauth-authz-req+jwt" }),
            serde_json::json!({ "nonce": "secret-nonce" }),
        )
        .await
        .unwrap();
        csr(
            &h,
            &audit,
            &auth,
            "verifier-p256",
            serde_json::json!({ "subject": [{ "type": "CN", "value": "Verifier" }] }),
        )
        .await
        .unwrap();

        let rows = sink.rows.lock().await;
        let signed: Vec<_> = rows
            .iter()
            .filter(|r| r.action.starts_with("keys.sign"))
            .collect();
        assert_eq!(signed.len(), 2, "{rows:?}");
        assert_eq!(signed[0].action, "keys.sign-jws");
        let detail = signed[0].detail.as_deref().unwrap_or_default();
        assert!(
            detail.starts_with("alg=ES256 typ=oauth-authz-req+jwt sha256="),
            "{detail}"
        );
        assert!(!detail.contains("secret-nonce"));
        assert_eq!(signed[1].action, "keys.sign-csr");
        let detail = signed[1].detail.as_deref().unwrap_or_default();
        assert!(
            detail.starts_with("subject=CN=Verifier san= sha256="),
            "{detail}"
        );
    }

    /// `keys/sign` through the audited chokepoint with an ML-DSA-44 and an
    /// ML-DSA-65 key the VTA minted: the signature is over the framed opaque
    /// input, verifies under the key the record publishes, and is answered as
    /// the algorithm the pinned `keys/sign` schemas name.
    #[tokio::test]
    async fn keys_sign_signs_with_an_ml_dsa_key_it_minted() {
        use vta_sdk::protocols::key_management::sign::opaque_signing_input;
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        for (key_id, key_type, algorithm, len) in [
            ("pq-44", KeyType::MlDsa44, SignAlgorithm::MlDsa44, 2420),
            ("pq-65", KeyType::MlDsa65, SignAlgorithm::MlDsa65, 3309),
        ] {
            let record = mint_of_type(&h, key_id, key_type).await;
            let body = sign_payload(
                &h.keys_ks,
                &h.imported_ks,
                &h.internal_ks,
                &h.contexts_ks,
                &h.acl_ks,
                &h.engine,
                &h.audit,
                &auth,
                key_id,
                b"post-quantum payload",
                &algorithm,
                SigningDomain::Opaque,
                "test",
            )
            .await
            .unwrap_or_else(|e| panic!("{key_id} signs: {e}"));
            assert_eq!(body.algorithm, algorithm);
            assert_eq!(
                serde_json::to_value(&body.algorithm).unwrap(),
                serde_json::json!(algorithm.core().jose_name())
            );
            let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&body.signature)
                .unwrap();
            assert_eq!(signature.len(), len, "{key_id}");
            let key = record_key(&record);
            key.verify_signature(&opaque_signing_input(b"post-quantum payload"), &signature)
                .unwrap_or_else(|e| panic!("{key_id} verifies: {e}"));
            assert!(
                key.verify_signature(b"post-quantum payload", &signature)
                    .is_err(),
                "{key_id}: the signature is over the framed input, not the raw bytes"
            );
        }
    }

    /// RFC 8725 §2.1: the key fixes the algorithm. An ML-DSA key is not asked
    /// to sign as EdDSA, ES256 or the other parameter set, and an Ed25519 key
    /// is not asked to sign as ML-DSA; each is refused before anything is
    /// signed.
    #[tokio::test]
    async fn keys_sign_refuses_an_algorithm_the_key_does_not_fix() {
        let h = TestHarness::new().await;
        let auth = h.super_admin_auth();
        mint_of_type(&h, "pq-44", KeyType::MlDsa44).await;
        mint_of_type(&h, "pq-65", KeyType::MlDsa65).await;
        mint_of_type(&h, "classic", KeyType::Ed25519).await;
        for (key_id, algorithm) in [
            ("pq-44", SignAlgorithm::MlDsa65),
            ("pq-44", SignAlgorithm::EdDSA),
            ("pq-65", SignAlgorithm::MlDsa44),
            ("pq-65", SignAlgorithm::ES256),
            ("classic", SignAlgorithm::MlDsa44),
        ] {
            let refused = sign_payload(
                &h.keys_ks,
                &h.imported_ks,
                &h.internal_ks,
                &h.contexts_ks,
                &h.acl_ks,
                &h.engine,
                &h.audit,
                &auth,
                key_id,
                b"payload",
                &algorithm,
                SigningDomain::Opaque,
                "test",
            )
            .await;
            assert!(
                matches!(refused, Err(AppError::Validation(ref m)) if m.contains("incompatible")),
                "{key_id} as {algorithm}: {refused:?}"
            );
        }
    }

    /// `keys/sign-jws` with an ML-DSA key: `alg` is written from the key
    /// (RFC 9964's `ML-DSA-44` / `ML-DSA-65`), the token verifies under the
    /// key through `vta_sdk::jws`, and it is refused under the other set.
    #[tokio::test]
    async fn sign_jws_signs_an_ml_dsa_jws_with_alg_from_the_key() {
        let h = TestHarness::new().await;
        let auth = verifier(&h, vec![Capability::SignJws]).await;
        let mut records = Vec::new();
        for (key_id, key_type, want_alg) in [
            ("pq-44", KeyType::MlDsa44, "ML-DSA-44"),
            ("pq-65", KeyType::MlDsa65, "ML-DSA-65"),
        ] {
            let record = mint_of_type(&h, key_id, key_type).await;
            let (token, alg) = jws(
                &h,
                &h.audit,
                &auth,
                key_id,
                serde_json::json!({ "typ": "JWT" }),
                serde_json::json!({ "sub": "pq" }),
            )
            .await
            .unwrap_or_else(|e| panic!("{key_id} signs a JWS: {e:?}"));
            assert_eq!(alg, want_alg);
            let claims = record_key(&record).verify_compact(&token).unwrap();
            assert_eq!(claims["sub"], "pq");
            records.push((record, token));
        }
        let (r44, t44) = &records[0];
        let (r65, t65) = &records[1];
        assert!(matches!(
            record_key(r65).verify_compact(t44),
            Err(vta_sdk::jws::JwsError::AlgMismatch { .. })
        ));
        assert!(matches!(
            record_key(r44).verify_compact(t65),
            Err(vta_sdk::jws::JwsError::AlgMismatch { .. })
        ));
    }

    /// `keys/sign-csr` has no ML-DSA form in its pinned versions: an ML-DSA
    /// key, which now passes the protocol-signing key check, is still refused
    /// as `keyTypeUnsupported` rather than certified under a wrong SPKI.
    #[tokio::test]
    async fn sign_csr_refuses_an_ml_dsa_key() {
        let h = TestHarness::new().await;
        mint_of_type(&h, "pq-65", KeyType::MlDsa65).await;
        let auth = verifier(&h, vec![Capability::SignCsr]).await;
        let refused = csr(
            &h,
            &h.audit,
            &auth,
            "pq-65",
            serde_json::json!({ "subject": [{ "type": "CN", "value": "PQ" }] }),
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(ProtocolSignRefusal::KeyTypeUnsupported(KeyType::MlDsa65))
            ),
            "{refused:?}"
        );
    }

    // ── keys/sign-http-message ─────────────────────────────────────

    /// An RFC 9421 signature from an Ed25519 and a P-256 key: the registry's
    /// algorithm name for the key, `keyid` the key's DID URL, `expires` the
    /// lifetime after `created`, and a signature that verifies under the key.
    #[tokio::test]
    async fn sign_http_message_signs_what_verifies_under_the_key() {
        let h = TestHarness::new().await;
        let auth = verifier(&h, vec![Capability::SignHttpMessage]).await;
        let components = http_request_components();
        for (key_id, key_type, want_alg) in [
            ("agent-ed", KeyType::Ed25519, "ed25519"),
            ("agent-p256", KeyType::P256, "ecdsa-p256-sha256"),
        ] {
            let record = mint_of_type(&h, key_id, key_type).await;
            let signed = http_message(&h, &h.audit, &auth, key_id, &components)
                .await
                .expect("a sign-http-message holder signs");
            assert_eq!(signed.algorithm, want_alg);
            assert_eq!(signed.expires, signed.created + 300);
            let public =
                vta_signing::PublicKey::from_did_key(&format!("did:key:{}", record.public_key))
                    .unwrap();
            vta_signing::http_sig::verify_http_message(&signed.signed, &public)
                .expect("verifies under the key");
            let input = &signed.signed.signature_input;
            assert!(input.contains(&format!("alg=\"{want_alg}\"")), "{input}");
            assert!(
                input.contains(&format!("keyid=\"{}\"", public.to_did_key_vm())),
                "{input}"
            );
            assert!(input.ends_with(";tag=\"web-bot-auth\""), "{input}");
        }
    }

    /// `sign` does not authorize it, nor does another narrow signing grant.
    #[tokio::test]
    async fn sign_http_message_takes_its_own_capability_only() {
        let h = TestHarness::new().await;
        mint_of_type(&h, "agent-ed", KeyType::Ed25519).await;
        let components = http_request_components();
        for held in [Capability::Sign, Capability::SignJws] {
            let auth = verifier(&h, vec![held]).await;
            let denied = http_message(&h, &h.audit, &auth, "agent-ed", &components).await;
            assert!(
                matches!(denied, Err(ProtocolSignRefusal::App(AppError::Forbidden(ref m))) if m.contains("sign-http-message")),
                "{held:?}: {denied:?}"
            );
        }
    }

    /// The refusals `keys/sign-http-message/0.1` declares, each before a
    /// signature is made.
    #[tokio::test]
    async fn sign_http_message_declared_refusals() {
        use vta_signing::FormatRefusal;
        use vta_signing::http_sig::Component;
        let h = TestHarness::new().await;
        mint_of_type(&h, "agent-ed", KeyType::Ed25519).await;
        mint_of_type(&h, "pq-65", KeyType::MlDsa65).await;
        let auth = verifier(&h, vec![Capability::SignHttpMessage]).await;

        let r = http_message(&h, &h.audit, &auth, "pq-65", &http_request_components()).await;
        assert!(
            matches!(
                r,
                Err(ProtocolSignRefusal::KeyTypeUnsupported(KeyType::MlDsa65))
            ),
            "{r:?}"
        );

        let no_origin = [
            Component::new("@method", "POST"),
            Component::new("@path", "/"),
        ];
        let r = http_message(&h, &h.audit, &auth, "agent-ed", &no_origin).await;
        assert!(
            matches!(
                r,
                Err(ProtocolSignRefusal::Format(FormatRefusal::OriginNotCovered))
            ),
            "{r:?}"
        );

        let response_only = [
            Component::new("@authority", "example.com"),
            Component::new("@status", "200"),
        ];
        let r = http_message(&h, &h.audit, &auth, "agent-ed", &response_only).await;
        assert!(
            matches!(
                r,
                Err(ProtocolSignRefusal::Format(
                    FormatRefusal::ComponentInvalid { index: 1, .. }
                ))
            ),
            "{r:?}"
        );
    }

    /// One row per signature naming the algorithm, the origin, the component
    /// names, the tag and the base's digest — and no component value.
    #[tokio::test]
    async fn sign_http_message_audits_names_never_values() {
        let h = TestHarness::new().await;
        mint_of_type(&h, "agent-ed", KeyType::Ed25519).await;
        let auth = verifier(&h, vec![Capability::SignHttpMessage]).await;
        let sink = recording_sink(false);
        let audit: vta_audit::SharedAuditSink = sink.clone();

        http_message(&h, &audit, &auth, "agent-ed", &http_request_components())
            .await
            .expect("signs");

        let rows = sink.rows.lock().await;
        let signed: Vec<_> = rows
            .iter()
            .filter(|r| r.action.starts_with("keys.sign"))
            .collect();
        assert_eq!(signed.len(), 1, "exactly one signing row: {rows:?}");
        assert_eq!(signed[0].action, "keys.sign-http-message");
        let detail = signed[0].detail.as_deref().unwrap_or_default();
        assert!(
            detail.starts_with(
                "alg=ed25519 origin=example.com components=@method,@authority,@path,x-secret tag=web-bot-auth created="
            ),
            "{detail}"
        );
        assert!(detail.contains(" sha256="), "{detail}");
        assert!(!detail.contains("do-not-audit-me"), "{detail}");
        assert!(!detail.contains("POST"), "{detail}");
    }
}

/// What [`sign_raise_entry`] signs with: a level-1 identity's update key,
/// held by its webvh handle rather than a key record.
#[derive(Debug, Clone)]
pub struct RaiseKey<'a> {
    /// The identity's context, whose base path the key's derivation must lie
    /// under (key custody rule 6).
    pub context_id: &'a str,
    /// The key's `publicKeyMultibase`.
    pub public_key: &'a str,
    /// Its derivation path, from the handle.
    pub derivation_path: &'a str,
    /// The seed generation it was derived from, from the handle.
    pub seed_id: Option<u32>,
}

/// Sign `hash_data` — the `eddsa-jcs-2022` proof input of the one entry that
/// raises `head.did` from key assurance level 1 to level 2, which the
/// operation built — with the level-1 head's own update key (`vta/dids/upgrade`,
/// CONVENTIONS §3.5).
///
/// The key is admitted by `key_custody::require_raise_key_use` as
/// [`KeyUse::RaiseEntry`](vta_key_roles::key_use::KeyUse::RaiseEntry): bound to
/// no role, the head at level 1, the head's own update authority, and never
/// before — the admission is recorded once, so a second call for the same key
/// is refused whatever became of the first signature. Only a super-admin
/// raises an identity, and only through the raise's operation, which holds the
/// identity's update lock. The key is derived through key custody, under the
/// identity's context base, from a transient record that is never stored;
/// the signature is made inside the derived key, and recorded as `keys.sign`
/// with `detail` before it leaves (VTI-VTA-006).
#[allow(clippy::too_many_arguments)]
pub async fn sign_raise_entry(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    plans_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    head: crate::operations::key_custody::RaiseHead<'_>,
    key: &RaiseKey<'_>,
    preview_id: &str,
    hash_data: &[u8],
    detail: &str,
    channel: &str,
) -> Result<Vec<u8>, AppError> {
    if !auth.is_super_admin() {
        return Err(AppError::Forbidden(
            "only a super-admin raises an identity's key assurance level".into(),
        ));
    }
    // The admission serves one entry: the raise of a claimed
    // `vta/dids/upgrade` plan of this identity, on this head, that has not
    // signed yet. Anything else asking for the level-1 key is refused before
    // the key is admitted (#3238 review).
    let plan = crate::operations::dids::plans::PlanStore::new(plans_ks)
        .get(preview_id)
        .await?;
    let upgrade = |uri: &str| {
        uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_1
            || uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_2
            || uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3
            || uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5
    };
    let fits = plan.as_ref().is_some_and(|p| {
        matches!(&p.subject, vta_key_roles::plan::PlanSubject::Identity { did } if did == head.did)
            && upgrade(&p.type_uri)
            && matches!(p.state, vta_key_roles::plan::PlanState::Applying { .. })
            && p.base_version_id.as_deref() == Some(head.version_id)
            && p.prepared.is_none()
    });
    if !fits {
        let reason = format!(
            "no claimed vta/dids/upgrade plan {preview_id} of {} on {} awaits its raise",
            head.did, head.version_id
        );
        tracing::error!(
            audit = true,
            security_alert = true,
            actor = %auth.did,
            did = head.did,
            preview_id,
            channel,
            reason = %reason,
            "a level-1 update key was asked to sign outside a raise",
        );
        audit::record_with_detail_best_effort(
            audit,
            crate::operations::key_custody::KEY_ROLE_USE_REFUSED_ACTION,
            &auth.did,
            Some(head.did),
            "denied",
            Some(channel),
            Some(key.context_id),
            Some(&format!(
                "raiseEntry publicKey={}: {reason}",
                key.public_key
            )),
        )
        .await;
        return Err(AppError::Forbidden(format!("key role: {reason}")));
    }
    crate::operations::key_custody::require_raise_key_use(
        keys_ks,
        plans_ks,
        audit,
        &auth.did,
        head,
        key.public_key,
        preview_id,
        channel,
    )
    .await?;
    let key_id = format!("{}#raise-{}", head.did, key.public_key);
    let now = crate::clock::now();
    // Transient: names the handle's path for key custody, never stored.
    let record = KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: key_id.clone(),
        derivation_path: key.derivation_path.to_string(),
        key_type: vta_sdk::keys::KeyType::Ed25519,
        status: KeyStatus::Active,
        public_key: key.public_key.to_string(),
        label: None,
        context_id: Some(key.context_id.to_string()),
        seed_id: key.seed_id,
        exportable: None,
        origin: KeyOrigin::Derived,
        purpose: None,
        created_at: now,
        updated_at: now,
    };
    let derived = crate::operations::key_custody::derive_record_key(
        contexts_ks,
        keys_ks,
        engine,
        audit,
        &auth.did,
        &record,
        channel,
    )
    .await?;
    // The derived key must be the handle's key: a handle whose path derives
    // another key would sign as something the head never named.
    let derived_public = derived
        .ed25519_secret()?
        .get_public_keymultibase()
        .map_err(|e| AppError::Internal(format!("read a derived key: {e}")))?;
    if derived_public != key.public_key {
        tracing::error!(
            audit = true,
            security_alert = true,
            actor = %auth.did,
            did = head.did,
            public_key = key.public_key,
            channel,
            "a level-1 update key's handle derives another key; the raise is not signed",
        );
        return Err(AppError::Forbidden(format!(
            "key role: the handle of {}'s update key derives another key",
            head.did
        )));
    }
    let signature = derived.sign_message(hash_data)?;
    audit::record_with_detail_or_withhold(
        audit,
        "keys.sign",
        &auth.did,
        Some(&key_id),
        "success",
        Some(channel),
        Some(key.context_id),
        Some(detail),
    )
    .await?;
    Ok(signature)
}
