//! Holder-side credential-exchange operations (Phase 3, spec §6) — the VTA's
//! side of `credential-exchange/*`: receiving issued credentials and answering
//! a verifier's DCQL query against the held vault.
//!
//! - [`receive_issued_credential`] (task 3.3) — the **credential vault's first
//!   wire exposure**: a `credential-exchange/issue` message
//!   ([`vta_sdk::protocols::credential_exchange`]) carries an OID4VCI credential
//!   response, and this infers the format and stores it through the
//!   format-agnostic [`crate::vault::receive`] (SD-JWT-VC + W3C Data-Integrity,
//!   tasks 3.1a/3.1b).
//! - [`match_vault`] / [`match_held`] (task 3.5, query→match) — run a verifier's
//!   DCQL query locally over the held credentials ([`match_vault`] gathers them
//!   from the live vault via the type index, no enumeration; [`match_held`]
//!   matches an explicit set), returning which satisfy it and the claim paths to
//!   disclose.
//! - [`present_query`] (tasks 3.5c/3.5d) — the full holder `query → present`
//!   path: match, then under the holder's [`ConsentPolicy`] either present
//!   **every** matched credential ([`present_matched_set`], one consent record +
//!   ACL-gated holder key per credential, OID4VP DCQL `vp_token` keyed by
//!   credential-query id) for a **trusted** verifier, or defer with
//!   [`PresentOutcome::ConsentRequired`] for an out-of-band approval. What a
//!   verifier is told never says whether anything is held (see
//!   [`PresentOutcome`]).
//!
//! ## Scope of this slice
//! - **SD-JWT-VC** — fully wired (the issuer `did:key` is resolved inside
//!   `receive`).
//! - **W3C Data-Integrity** from a **`did:key`** issuer — fully wired (resolved
//!   locally, no I/O).
//! - **W3C Data-Integrity** from a **`did:webvh` / `did:web`** issuer — wired via
//!   the app-state DID resolver (the VTC issues under `did:webvh`). The proof's
//!   `verificationMethod` is resolved and **bound to the credential `issuer`**.
//! - A **`sealed`** bundle (the unknown-holder / invite case) is deferred to the
//!   sealed-issuance slice (3.6).

use std::collections::BTreeSet;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_openid4vp::{CandidateCredential, ClaimPathSegment, DcqlQuery, Oid4vpError};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use std::time::SystemTime;
use uuid::Uuid;
use vta_sdk::protocols::credential_exchange::Oid4vpSession;
use vta_sdk::protocols::credential_exchange::{IssueBody, PresentBody, QueryBody, RequestBody};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::auth::AuthClaims;
use crate::operations::accepted_credentials::Accepted;
use crate::operations::holder_keys::{resolve_holder_keys, resolve_mdoc_device_keys};
use crate::vault::consent::{self, ConsentGrant};
use crate::vault::model::{CredentialFormat, StoredCredential};
use crate::vault::query::CredentialQuery as VaultQuery;
use crate::vault::{self};
use vti_common::acl::ActScope;

/// Receive a credential delivered in a credential-exchange `issue` message into
/// the holder's `vault`. Infers the credential format from the body, resolves
/// the issuer key for the Data-Integrity path, and stores via the
/// format-agnostic [`vault::receive`]. Returns the persisted credential.
///
/// `did_resolver` resolves a `did:webvh` / `did:web` issuer's verification
/// method for the Data-Integrity path (`did:key` issuers resolve locally with no
/// I/O). Pass `None` for a resolver-less context — then only `did:key` DI
/// issuers (and all SD-JWT-VC) are accepted.
///
/// `source` is recorded as the stored credential's provenance (e.g. the exchange
/// thread id or the authenticated issuer DID). `now` anchors the temporal check.
pub async fn receive_issued_credential(
    vault_ks: &KeyspaceHandle,
    issue: &IssueBody,
    did_resolver: Option<&DIDCacheClient>,
    source: Option<String>,
    now: SystemTime,
) -> Result<StoredCredential, AppError> {
    if issue.sealed.is_some() {
        return Err(AppError::Validation(
            "this issue message carries a `sealed` bundle — open it with \
             `receive_sealed_issued_credential` (the holder's X25519 key is required)"
                .into(),
        ));
    }

    let credential = issue
        .credential_response
        .as_ref()
        .and_then(|r| r.credential.as_ref())
        .ok_or_else(|| AppError::Validation("issue message carries no credential".to_string()))?;

    store_issued_credential(vault_ks, credential, did_resolver, source, now).await
}

/// Store an issued credential value (the OID4VCI `credential` field shape) into
/// the holder's vault, inferring the format from the value: a JSON **string** is
/// an SD-JWT-VC compact serialization; a JSON **object** with a `proof` is a W3C
/// Data-Integrity VC. Shared by the plaintext over-DIDComm path
/// ([`receive_issued_credential`]) and the sealed invite path
/// ([`receive_sealed_issued_credential`]).
async fn store_issued_credential(
    vault_ks: &KeyspaceHandle,
    credential: &Value,
    did_resolver: Option<&DIDCacheClient>,
    source: Option<String>,
    now: SystemTime,
) -> Result<StoredCredential, AppError> {
    let id = format!("urn:uuid:{}", Uuid::new_v4());

    match credential {
        // A JSON string → SD-JWT-VC compact serialization. Its issuer — a
        // `did:key`, or a `did:web` / `did:webvh` issuer's `kid` method — is
        // resolved through this VTA's DID cache (#1988).
        Value::String(compact) => {
            let resolver =
                vti_common::auth::TrustTaskVmResolver::from_optional(did_resolver.cloned());
            vault::receive(
                vault_ks,
                &id,
                &CredentialFormat::SdJwtVc,
                compact.as_bytes(),
                vault::IssuerKey::Resolver(&resolver),
                source,
                now,
            )
            .await
        }
        // A JSON object with a `bbs-2023` proof → a BBS base-proof VC. Resolve the
        // issuer's G2 key (bound to the credential `issuer`) and store via the BBS
        // path. Behind the `bbs` feature; without it a bbs-2023 credential is
        // refused cleanly.
        Value::Object(_) if is_bbs_2023_credential(credential) => {
            #[cfg(feature = "bbs")]
            {
                let issuer_pub =
                    crate::vault::bbs::resolve_bbs_issuer_key(did_resolver, credential).await?;
                let body = serde_json::to_vec(credential)
                    .map_err(|e| AppError::Internal(format!("credential -> bytes: {e}")))?;
                vault::receive(
                    vault_ks,
                    &id,
                    &CredentialFormat::Bbs2023,
                    &body,
                    vault::IssuerKey::PublicKey(&issuer_pub),
                    source,
                    now,
                )
                .await
            }
            #[cfg(not(feature = "bbs"))]
            {
                let _ = did_resolver;
                Err(AppError::Validation(
                    "received a bbs-2023 credential but this VTA was built without the `bbs` \
                     feature"
                        .to_string(),
                ))
            }
        }
        // A JSON object carrying a `proof` → a W3C Data-Integrity VC — one proof,
        // or the proof set a multi-key issuer emits (VTI-44). The vault verifies
        // every proof, bound to the credential `issuer`, through a resolver over
        // this VTA's DID cache; the vault itself stays network-free.
        Value::Object(_) if credential.get("proof").is_some() => {
            let resolver =
                vti_common::auth::TrustTaskVmResolver::from_optional(did_resolver.cloned());
            let body = serde_json::to_vec(credential)
                .map_err(|e| AppError::Internal(format!("credential -> bytes: {e}")))?;
            vault::receive(
                vault_ks,
                &id,
                &CredentialFormat::EddsaJcs2022,
                &body,
                vault::IssuerKey::Resolver(&resolver),
                source,
                now,
            )
            .await
        }
        _ => Err(AppError::Validation(
            "unrecognised credential in issue message (expected an SD-JWT-VC string or a \
             W3C Data-Integrity VC object with a `proof`)"
                .to_string(),
        )),
    }
}

/// True iff `credential` is a `bbs-2023` VC — a JSON object whose
/// `proof.cryptosuite` is `bbs-2023`. Pure JSON inspection, so it routes to the
/// BBS path (or a clean error) even without the `bbs` feature.
fn is_bbs_2023_credential(credential: &Value) -> bool {
    credential
        .get("proof")
        .and_then(|p| p.get("cryptosuite"))
        .and_then(Value::as_str)
        == Some("bbs-2023")
}

/// Open a **sealed** issued credential (the invite / unknown-holder case, spec
/// §6 task 3.6) and receive it into the holder's vault.
///
/// The issuer minted the credential bound to this holder's `did:key` and sealed
/// it to the holder's X25519 derivation via [`vta_sdk::sealed_transfer`]. The
/// holder opens it with `holder_x25519_secret` (derived from the same key the
/// invite pinned) and stores the credential through the format-agnostic path.
///
/// `expect_digest` is the out-of-band SHA-256 digest pinning (mandatory in
/// practice — see the sealed-transfer invariants): we require a pinned digest so
/// a party that merely knows the holder pubkey cannot inject a bundle.
pub async fn receive_sealed_issued_credential(
    vault_ks: &KeyspaceHandle,
    armored: &str,
    holder_x25519_secret: &[u8; 32],
    expect_digest: Option<&str>,
    did_resolver: Option<&DIDCacheClient>,
    source: Option<String>,
    now: SystemTime,
) -> Result<StoredCredential, AppError> {
    use vta_sdk::sealed_transfer::{SealedPayloadV1, armor, open_bundle};

    let bundles = armor::decode(armored)
        .map_err(|e| AppError::Validation(format!("sealed issuance armor decode failed: {e}")))?;
    let bundle = bundles.into_iter().next().ok_or_else(|| {
        AppError::Validation("sealed issuance carried no armored bundle".to_string())
    })?;

    let opened = open_bundle(holder_x25519_secret, &bundle, expect_digest)
        .map_err(|e| AppError::Validation(format!("sealed issuance open failed: {e}")))?;

    let credential_bundle = match opened.payload {
        SealedPayloadV1::IssuedCredential(boxed) => *boxed,
        other => {
            return Err(AppError::Validation(format!(
                "sealed bundle is not an issued credential (got {other:?})"
            )));
        }
    };

    // Provenance: the sealed issuer DID, unless the caller supplied one.
    let source = source.or(Some(credential_bundle.issuer_did.clone()));
    store_issued_credential(
        vault_ks,
        &credential_bundle.credential,
        did_resolver,
        source,
        now,
    )
    .await
}

/// Seal a freshly-issued credential for an invite / unknown holder (spec §6 task
/// 3.6, the **issuer** half). Mints an HPKE-sealed, armored bundle the holder
/// opens with [`receive_sealed_issued_credential`].
///
/// `holder_did` is the holder's `did:key` from the invite — the credential was
/// minted bound to it, and the bundle is sealed to its X25519 derivation.
/// `bundle_id` is the single-use nonce; `producer` asserts who issued (typically
/// `DidSigned` by the issuer). Returns `(armored_text, sha256_digest)` — the
/// digest is communicated out-of-band for the holder's `expect_digest` pin.
pub async fn seal_issued_credential(
    holder_did: &str,
    credential: Value,
    issuer_did: &str,
    label: Option<String>,
    bundle_id: [u8; 16],
    producer: vta_sdk::sealed_transfer::ProducerAssertion,
    nonce_store: &dyn vta_sdk::sealed_transfer::NonceStore,
) -> Result<(String, String), AppError> {
    use vta_sdk::sealed_transfer::{
        IssuedCredentialBundle, SealedPayloadV1, armor, bundle_digest, seal_payload,
    };

    // The holder's X25519 sealing target, derived from its Ed25519 `did:key`.
    let holder_ed = affinidi_crypto::did_key::did_key_to_ed25519_pub(holder_did)
        .map_err(|e| AppError::Validation(format!("holder DID is not an Ed25519 did:key: {e}")))?;
    let holder_x = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&holder_ed)
        .map_err(|e| AppError::Internal(format!("holder X25519 derivation failed: {e}")))?;

    let payload = SealedPayloadV1::IssuedCredential(Box::new(IssuedCredentialBundle {
        credential,
        issuer_did: issuer_did.to_string(),
        label,
    }));

    let bundle = seal_payload(&holder_x, bundle_id, producer, &payload, nonce_store)
        .await
        .map_err(|e| AppError::Internal(format!("sealing issued credential failed: {e}")))?;
    let digest = bundle_digest(&bundle);
    Ok((armor::encode(&bundle), digest))
}

/// Build a `credential-exchange/request` from a received OID4VCI **offer** — the
/// holder side of the issuance negotiation (spec §6, task 3.2). This is the
/// `offer → request` leg: the issuer offered a credential, and the holder asks
/// for it, proving control of the key the credential will bind to.
///
/// Resolves the **ACL-gated** VTA-managed holder key for `subject_did` (the same
/// derived-key model as the present path — `auth` gates which context's key may
/// be used), signs an `openid4vci-proof+jwt` key-binding proof — `iss` + `kid` =
/// the holder, `aud` = the offer's `credential_issuer`, `nonce` = the offer's
/// **pre-authorized code** (the issuer's freshness value the redeem path looks
/// up), `iat` = `now` — and wraps it in a `CredentialRequest`. The issued
/// credential binds to `subject_did`; the holder later presents it under the same
/// key.
pub async fn build_credential_request_for_offer(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    offer: &affinidi_openid4vci::CredentialOffer,
    subject_did: &str,
    now: SystemTime,
) -> Result<RequestBody, AppError> {
    use affinidi_sd_jwt::signer::JwtSigner;

    // The pre-authorized code is the issuer-issued freshness value the holder
    // commits to (the VTC redeem path looks the pending issuance up by it).
    let pre_auth_code = offer
        .grants
        .as_ref()
        .and_then(|g| g.pre_authorized_code.as_ref())
        .map(|c| c.pre_authorized_code.clone())
        .ok_or_else(|| {
            AppError::Validation("credential offer has no pre-authorized-code grant".into())
        })?;

    // The credential the offer advertises (its configuration id doubles as the
    // requested `vct` for the SD-JWT-VC format).
    let vct = offer
        .credential_configuration_ids
        .first()
        .cloned()
        .ok_or_else(|| {
            AppError::Validation("credential offer names no credential_configuration_ids".into())
        })?;

    // ACL-gated holder key for the subject the credential will bind to.
    let keys = resolve_holder_keys(keys_ks, contexts_ks, engine, audit, auth, subject_did).await?;
    let kid = keys.signer.key_id().unwrap_or(subject_did).to_string();

    let header = serde_json::json!({
        "typ": "openid4vci-proof+jwt",
        "alg": "EdDSA",
        "kid": kid,
    });
    let payload = serde_json::json!({
        "iss": subject_did,
        "aud": offer.credential_issuer,
        "iat": crate::clock::unix_secs(now),
        "nonce": pre_auth_code,
    });
    let proof_jwt = keys
        .signer
        .sign_jwt(&header, &payload)
        .map_err(|e| AppError::Internal(format!("signing key-binding proof failed: {e}")))?;

    let credential_request =
        affinidi_openid4vci::wallet::build_sd_jwt_vc_request(&vct, Some(proof_jwt));
    Ok(RequestBody { credential_request })
}

// ── Holder-side DCQL match (Phase 3, task 3.5: query → match) ──
//
// A verifier's `credential-exchange/query` carries a DCQL query; the holder
// runs it **locally** over its own vault and learns which held credentials
// satisfy it (and which claim paths the query asks to disclose). This is the
// read/match half — the consent gate + selectively-disclosed `present` that
// turns a match into a `vp_token` is the next slice.

/// One held credential that satisfied a credential query, with the claim paths
/// the query asked to disclose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldMatch {
    /// The DCQL `CredentialQuery.id` that matched.
    pub credential_query_id: String,
    /// The local vault id of the [`StoredCredential`] that satisfied it.
    pub credential_id: String,
    /// The claim paths to disclose, each rendered segment-by-segment
    /// (`Name` → the name, `Index` → `[i]`, `Wildcard` → `[*]`). **Empty** when
    /// the query named no `claims` (disclose per the holder's own policy).
    pub disclosed_paths: Vec<Vec<String>>,
    /// The issuer, shortened, where the holder has not accepted the credential
    /// ([`crate::operations::accepted_credentials`]).
    pub arrived_from: Option<String>,
}

/// Run a verifier's DCQL `query` over the holder's `held` credentials, returning
/// the matches (which credential satisfied which query, and the claim paths to
/// disclose). The query is validated first (it came off the wire). Credentials
/// in a format not yet presentable via DCQL are skipped, not errored.
///
/// An **empty** result means the holder has nothing that satisfies the query —
/// a legitimate outcome (the verifier gets a "no presentation" answer), distinct
/// from an `Err` (a malformed query or an unparseable stored body).
pub fn match_held(
    query: &DcqlQuery,
    held: &[StoredCredential],
    can_bind_mdoc: bool,
) -> Result<Vec<HeldMatch>, AppError> {
    query
        .validate()
        .map_err(|e| AppError::Validation(format!("invalid DCQL query: {e}")))?;

    let mut candidates = Vec::with_capacity(held.len());
    for stored in held {
        // Keep *matchable* and *presentable* the same set. An mdoc can only be
        // presented with a `DeviceAuth` bound to an OID4VP session transcript;
        // without that session it is unpresentable, so it must not become a
        // candidate either. Offering it would let it match and then fail in
        // `present_single`, bailing the entire `vp_token` — including every
        // other credential the verifier legitimately asked for.
        if stored.format == CredentialFormat::MsoMdoc && !can_bind_mdoc {
            continue;
        }
        match candidate_from_stored(stored) {
            Ok(Some(candidate)) => candidates.push(candidate),
            Ok(None) => {}
            // It cannot be presented, and is no reason to refuse the others.
            Err(e) => tracing::warn!(
                credential = %stored.id,
                error = %e,
                "a held credential cannot be read; it is passed over"
            ),
        }
    }

    let matched = match query.match_credentials(&candidates) {
        Ok(matched) => matched,
        // "Nothing the holder holds satisfies the request" — not an error here.
        Err(Oid4vpError::NoMatchingCredentials(_)) => return Ok(Vec::new()),
        Err(e) => return Err(AppError::Validation(format!("DCQL match failed: {e}"))),
    };

    Ok(matched
        .matches
        .into_iter()
        .map(|m| HeldMatch {
            credential_query_id: m.credential_query_id,
            credential_id: m.candidate_id,
            disclosed_paths: m.disclosed_paths.into_iter().map(render_path).collect(),
            arrived_from: None,
        })
        .collect())
}

/// Build a DCQL [`CandidateCredential`] from a stored credential by parsing its
/// body for the claims tree. Returns `None` for formats not yet presentable via
/// DCQL (`Zkp` / `Other`).
fn candidate_from_stored(
    stored: &StoredCredential,
) -> Result<Option<CandidateCredential>, AppError> {
    let Some(format) = dcql_format(&stored.format) else {
        return Ok(None);
    };

    let (claims, vct, supports_holder_binding) = match stored.format {
        CredentialFormat::SdJwtVc => {
            let compact = std::str::from_utf8(&stored.body).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not UTF-8: {e}", stored.id))
            })?;
            let hasher = affinidi_sd_jwt::hasher::Sha256Hasher;
            let sd = affinidi_sd_jwt::SdJwt::parse(compact, &hasher).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not SD-JWT-VC: {e}", stored.id))
            })?;
            let payload = sd.payload().map_err(|e| {
                AppError::Validation(format!("credential `{}` payload: {e}", stored.id))
            })?;
            let claims = affinidi_sd_jwt::holder::resolve_claims(&payload, &sd.disclosures)
                .map_err(|e| {
                    AppError::Validation(format!("credential `{}` claims: {e}", stored.id))
                })?;
            let vct = payload
                .get("vct")
                .and_then(Value::as_str)
                .map(str::to_string);
            // SD-JWT-VC carries holder binding via the `cnf` confirmation claim.
            let holder_binding = payload.get("cnf").is_some();
            (claims, vct, holder_binding)
        }
        CredentialFormat::EddsaJcs2022 | CredentialFormat::Bbs2023 => {
            // The claims tree is the whole VC object — a verifier path walks it
            // (e.g. `["credentialSubject","givenName"]`). Our DI present builds a
            // holder-bound VP, so holder binding is supported.
            let vc: Value = serde_json::from_slice(&stored.body).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not JSON: {e}", stored.id))
            })?;
            (vc, None, true)
        }
        CredentialFormat::MsoMdoc => {
            // Structure-only decode; this credential was verified at receive.
            // What matters is that the claims tree and `doctype` come from the
            // **signed** MSO rather than any outer member — the codec
            // guarantees that.
            let issued =
                affinidi_mdoc::IssuerSigned::from_cbor_bytes(&stored.body).map_err(|e| {
                    AppError::Validation(format!(
                        "credential `{}` is not a decodable mdoc: {e}",
                        stored.id
                    ))
                })?;

            // DCQL addresses an mdoc claim as [namespace, elementIdentifier]
            // (OpenID4VP §6.4.1), so the tree is namespace → {element → value},
            // not the flat object the JSON formats use.
            let mut claims = serde_json::Map::new();
            for (ns, items) in &issued.namespaces {
                let mut elements = serde_json::Map::new();
                for item in items {
                    elements.insert(
                        item.inner.element_identifier.clone(),
                        affinidi_mdoc::cbor_to_json(&item.inner.element_value),
                    );
                }
                claims.insert(ns.clone(), Value::Object(elements));
            }

            // An mdoc always proves holder binding through the MSO's mandatory
            // `deviceKey`, unlike SD-JWT-VC's optional `cnf` — and #990 refuses
            // at receive any mdoc whose device key this VTA does not hold, so a
            // stored one is always presentable in that respect.
            (Value::Object(claims), None, true)
        }
        // Unreachable: `dcql_format` returned `Some` only for the arms above
        // (`CredentialFormat` is `#[non_exhaustive]`).
        _ => {
            return Ok(None);
        }
    };

    // `doctype` is the mdoc counterpart of `vct`: DCQL narrows an `mso_mdoc`
    // query with `meta.doctype_value`, and a candidate leaving it `None`
    // silently fails to match every doctype-qualified query.
    let doctype = match stored.format {
        CredentialFormat::MsoMdoc => stored.types.first().cloned(),
        _ => None,
    };

    Ok(Some(CandidateCredential {
        id: stored.id.clone(),
        format: format.to_string(),
        claims,
        vct,
        doctype,
        supports_holder_binding,
    }))
}

/// Run a verifier's DCQL `query` over the **live vault**: gather candidate
/// credentials via the type index (no enumeration), then [`match_held`] them.
///
/// This is [`match_held`] against the holder's own store. It says what is held,
/// not what may be disclosed: a query is answered from `presentable_matches`.
pub async fn match_vault(
    vault: &KeyspaceHandle,
    query: &DcqlQuery,
    session: Option<&Oid4vpSession>,
) -> Result<Vec<HeldMatch>, AppError> {
    let held = gather_for_query(vault, query).await?;
    match_held(query, &held, session.is_some())
}

/// Collect held credentials whose `type` / `vct` index matches a discriminator
/// in the DCQL query's per-credential `meta` (`vct_values` / `type_values`).
///
/// The vault has **no enumeration primitive** (`vti-credential-architecture` §14),
/// so a credential query carrying no such discriminator contributes no
/// candidates — a privacy property: the holder never blind-scans its whole
/// wallet to answer a query.
async fn gather_for_query(
    vault: &KeyspaceHandle,
    query: &DcqlQuery,
) -> Result<Vec<StoredCredential>, AppError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for cq in &query.credentials {
        for type_value in meta_type_values(cq.meta.as_ref()) {
            let descriptors = vault::search(
                vault,
                &VaultQuery {
                    r#type: Some(type_value),
                    // Presentation candidate search: active credentials only —
                    // archived / soft-deleted rows must never be offered to a
                    // verifier (the include_* opt-ins are management-only).
                    ..Default::default()
                },
                // Unrestricted **deliberately**: this is the holder presenting
                // its own store to a verifier, not an operator reading the
                // credential-vault API. Disclosure here is governed by the
                // context-policy guardrail in `present_query` (which verifier,
                // which types) plus consent — a different question from "may
                // this caller read this context's credentials". Narrowing it to
                // the caller's scope would change which credentials are
                // presentable, which is not this fix's business; `match_vault`
                // would need `auth` threaded through first.
                &ActScope::All,
            )
            .await?;
            for descriptor in descriptors {
                if seen.insert(descriptor.id.clone())
                    && let Some(stored) = vault::storage::get(vault, &descriptor.id).await?
                {
                    out.push(stored);
                }
            }
        }
    }
    Ok(out)
}

/// Whether `query` names a type of credential in any of its parts. One that
/// does not is never answered (`gather_for_query`).
pub fn names_a_type(query: &DcqlQuery) -> bool {
    query
        .credentials
        .iter()
        .any(|cq| !meta_type_values(cq.meta.as_ref()).is_empty())
}

/// Type discriminators from a credential query's `meta`: `vct_values`
/// (SD-JWT-VC) and `type_values` (W3C), flattened to owned strings.
fn meta_type_values(meta: Option<&serde_json::Map<String, Value>>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(meta) = meta else {
        return out;
    };
    for key in ["vct_values", "type_values"] {
        if let Some(array) = meta.get(key).and_then(Value::as_array) {
            out.extend(array.iter().filter_map(|v| v.as_str().map(str::to_string)));
        }
    }
    // mdoc discriminates on `doctype_value` — a single string, not an array.
    // `receive_mdoc` stores the MSO's docType as the credential's only `type`,
    // so it lands in the same index the other formats are gathered from and
    // needs no second lookup path.
    if let Some(doctype) = meta.get("doctype_value").and_then(Value::as_str) {
        out.push(doctype.to_string());
    }
    out
}

/// Present **one** matched credential into an OID4VP presentation value,
/// consent-gated by `consent_record_id`. Format-agnostic:
///
/// - **SD-JWT-VC** → a compact string (with the mandatory `kb-jwt` holder
///   binding, signed by `holder_signer`).
/// - **W3C Data-Integrity** → a holder-bound VP **object** (signed by
///   `holder_di_signer`).
///
/// Both signers are the same custody-held holder key
/// ([`HolderSigner`](crate::operations::holder_keys::HolderSigner)) under the
/// two libraries' traits. The gate enforces consent (disclose exactly the consented claims, refuse
/// a revoked/expired credential).
#[allow(clippy::too_many_arguments)]
async fn present_single(
    vault: &KeyspaceHandle,
    stored: &StoredCredential,
    consent_record_id: &str,
    holder_signer: &dyn affinidi_sd_jwt::signer::JwtSigner,
    holder_di_signer: &dyn affinidi_data_integrity::signer::Signer,
    nonce: &str,
    verifier_aud: &str,
    iat_unix: u64,
    status_resolver: Option<&dyn crate::vault::status::StatusListResolver>,
    now: SystemTime,
) -> Result<Value, AppError> {
    match &stored.format {
        CredentialFormat::SdJwtVc => {
            let compact = vault::present_sd_jwt_vc_as_read(
                vault,
                &stored.id,
                consent_record_id,
                holder_signer,
                nonce,
                verifier_aud,
                iat_unix,
                status_resolver,
                now,
                Some(&stored.body),
            )
            .await?;
            Ok(Value::String(compact))
        }
        CredentialFormat::EddsaJcs2022 => {
            // The DI VP is a JSON object, not a compact string — carry it through
            // as structured JSON.
            let vp = vault::present_di_vc_as_read(
                vault,
                &stored.id,
                consent_record_id,
                holder_di_signer,
                nonce,
                verifier_aud,
                status_resolver,
                now,
                Some(&stored.body),
            )
            .await?;
            Ok(serde_json::from_str(&vp).unwrap_or(Value::String(vp)))
        }
        other => Err(AppError::Validation(format!(
            "presenting {other:?} via DCQL is a follow-up slice (SD-JWT-VC and W3C \
             Data-Integrity are wired)"
        ))),
    }
}

/// Present an **ISO mdoc** as an OID4VP `vp_token` entry: base64url-no-pad CBOR
/// of a `DeviceResponse`, **not** a W3C VP object like every other format here.
///
/// The holder binding is a `DeviceAuth` COSE_Sign1 over the OpenID4VP 1.0 session
/// transcript, which is why this needs an [`Oid4vpSession`] the other formats
/// have no use for: three of the handover's four members (`client_id`,
/// `jwk_thumbprint`, `response_uri`) exist only in an OID4VP exchange. A transcript built from
/// invented values would produce a signature no verifier can reconstruct — and,
/// worse, one that *looks* like holder binding.
/// The OID4VP 1.0 client-identifier prefix naming a verifier by its DID.
const DID_CLIENT_ID_PREFIX: &str = "decentralized_identifier:";

/// Longest `client_id` accepted into a session transcript: a verifier named by
/// a DID of the convention's length (4,096, trust-tasks-tf #1541) behind its
/// prefix. Other prefixes name a certificate and are far shorter.
const MAX_CLIENT_ID_LEN: usize = DID_CLIENT_ID_PREFIX.len() + vta_sdk::identifier::MAX_DID_LEN;

/// Check the OID4VP session a query carries before anything is signed over it
/// (VTI-B070, VTI-B071).
///
/// Every member is signed into the mdoc `DeviceAuth` transcript, and all of
/// them come from the requesting party. So:
///
/// - `response_uri` must be an absolute `https` URL. OpenID4VP sends the
///   response there, and nothing else is a place a verifier receives one.
/// - `jwk_thumbprint`, when present, must be base64url of a 32-byte SHA-256
///   thumbprint (RFC 7638). A malformed one used to fail only when the mdoc was
///   presented, after any other credential in the same `vp_token` had already
///   been consented to.
/// - A `client_id` naming a verifier by DID (`decentralized_identifier:`) must
///   name the verifier asking. Otherwise a verifier could have the holder's
///   device key sign a transcript bound to another verifier's session and
///   relay it there. Other prefixes (`x509_hash:`, `x509_san_dns:`) name a
///   certificate this agent cannot check, so only their shape is checked.
fn validate_oid4vp_session(session: &Oid4vpSession, verifier_did: &str) -> Result<(), AppError> {
    let client_id = session.client_id.as_str();
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID_LEN
        || client_id.chars().any(char::is_control)
    {
        return Err(AppError::Validation(
            "oid4vp_session.client_id is empty, too long or has control characters".into(),
        ));
    }
    if let Some(did) = client_id.strip_prefix(DID_CLIENT_ID_PREFIX)
        && did != verifier_did
    {
        return Err(AppError::Validation(
            "oid4vp_session.client_id names a DID other than the verifier's".into(),
        ));
    }

    let https = url::Url::parse(&session.response_uri)
        .ok()
        .is_some_and(|u| u.scheme() == "https" && u.host().is_some());
    if !https {
        return Err(AppError::Validation(
            "oid4vp_session.response_uri must be an absolute https URL".into(),
        ));
    }

    if let Some(t) = &session.jwk_thumbprint
        && !URL_SAFE_NO_PAD.decode(t).is_ok_and(|b| b.len() == 32)
    {
        return Err(AppError::Validation(
            "oid4vp_session.jwk_thumbprint is not a base64url SHA-256 thumbprint".into(),
        ));
    }
    Ok(())
}

/// Whether an mdoc match names at least one `[namespace, element]` path, the
/// only shape an mdoc disclosure can take.
fn mdoc_paths_presentable(paths: &[Vec<String>]) -> bool {
    paths.iter().any(|p| p.len() == 2)
}

#[allow(clippy::too_many_arguments)]
async fn present_mdoc(
    stored: &StoredCredential,
    disclosed_paths: &[Vec<String>],
    device_signer: &dyn affinidi_mdoc::CoseSigner,
    session: &Oid4vpSession,
    nonce: &str,
) -> Result<Value, AppError> {
    let issued = affinidi_mdoc::IssuerSigned::from_cbor_bytes(&stored.body).map_err(|e| {
        AppError::Validation(format!(
            "stored mdoc `{}` no longer decodes: {e}",
            stored.id
        ))
    })?;

    // DCQL claim paths for an mdoc are [namespace, elementIdentifier], so the
    // disclosure set is grouped by namespace rather than being a flat claim
    // list. Anything the query did not ask for is simply not included — that
    // omission *is* the selective disclosure.
    let mut requested: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for path in disclosed_paths {
        if let [namespace, element] = path.as_slice() {
            requested
                .entry(namespace.clone())
                .or_default()
                .push(element.clone());
        }
    }
    if requested.is_empty() {
        return Err(AppError::Validation(format!(
            "no [namespace, element] claim path matched mdoc `{}`",
            stored.id
        )));
    }

    let jwk_thumbprint = session
        .jwk_thumbprint
        .as_deref()
        .map(|t| {
            URL_SAFE_NO_PAD.decode(t).map_err(|_| {
                AppError::Validation("oid4vp_session.jwk_thumbprint is not base64url".into())
            })
        })
        .transpose()?;
    let transcript = affinidi_mdoc::SessionTranscript::new_oid4vp(
        &session.client_id,
        nonce,
        jwk_thumbprint,
        &session.response_uri,
    );

    let response = affinidi_mdoc::DeviceResponse::create_with_device_auth(
        &issued,
        &requested,
        &transcript,
        device_signer,
        None,
    )
    .map_err(|e| AppError::Internal(format!("build mdoc DeviceResponse: {e}")))?;

    let bytes = response
        .to_cbor_bytes()
        .map_err(|e| AppError::Internal(format!("encode mdoc DeviceResponse: {e}")))?;

    Ok(Value::String(URL_SAFE_NO_PAD.encode(bytes)))
}

/// Present **every** credential that satisfied the query, building the OID4VP
/// DCQL `vp_token`: a JSON object keyed by DCQL `credential_query_id`. Each match
/// is presented under its own ACL-gated holder key and its own freshly-minted,
/// query-scoped consent record (consent is per-credential, §13) — so a query
/// spanning several credentials in different contexts is answered correctly.
///
/// When a credential query asked for `multiple` candidates and more than one
/// satisfied it, that id maps to an **array** of presentations; otherwise to the
/// single presentation value.
#[allow(clippy::too_many_arguments)]
async fn present_matched_set(
    vault: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    matches: &[HeldMatch],
    approved: Option<&pending::Bodies>,
    query: &QueryBody,
    verifier_did: &str,
    status_resolver: Option<&dyn crate::vault::status::StatusListResolver>,
    now: SystemTime,
) -> Result<PresentBody, AppError> {
    // Everything the requesting party supplied that the mdoc path signs over
    // is checked here, before the loop mints any consent or signs anything:
    // a request that cannot be answered whole is refused whole, up front,
    // rather than partway through (VTI-B070, VTI-B071).
    if let Some(session) = &query.oid4vp_session {
        validate_oid4vp_session(session, verifier_did)?;
    }
    for m in matches {
        let stored = vault::storage::get(vault, &m.credential_id)
            .await?
            .ok_or_else(|| {
                AppError::Internal(format!("matched credential `{}` is gone", m.credential_id))
            })?;
        if stored.format == CredentialFormat::MsoMdoc && !mdoc_paths_presentable(&m.disclosed_paths)
        {
            return Err(AppError::Validation(format!(
                "credential query `{}` matched an mdoc but names no [namespace, element] claim \
                 path to disclose",
                m.credential_query_id
            )));
        }
    }

    // Accumulate per credential-query id; collapse to a value (1) or array (>1).
    let mut grouped: std::collections::BTreeMap<String, Vec<Value>> =
        std::collections::BTreeMap::new();

    for m in matches {
        let stored = vault::storage::get(vault, &m.credential_id)
            .await?
            .ok_or_else(|| {
                AppError::Internal(format!("matched credential `{}` is gone", m.credential_id))
            })?;
        // What was approved is what is presented: `stored` is the read that the
        // presentation is built from.
        if approved.is_some_and(|bodies| !bodies.has(&stored)) {
            return Err(AppError::Conflict(format!(
                "credential `{}` was replaced since it was listed for approval, so nothing was \
                 presented; deny the request, and let the verifier ask again to review it",
                stored.id
            )));
        }
        // The claims the query asks to disclose — the leaf of each disclosed path.
        let claims: Vec<String> = m
            .disclosed_paths
            .iter()
            .filter_map(|path| path.last().cloned())
            .collect();
        let valid_until = now + std::time::Duration::from_secs(5 * 60);

        // Holder identity is format-shaped, not universal. Every other format
        // names its holder as a subject DID; an mdoc names a device *key*, so
        // the two resolve their signing material differently and sign the
        // consent receipt under different cryptosuites (eddsa-jcs-2022 vs
        // ecdsa-jcs-2019). The receipt's subject must be the DID whose key
        // signs it either way — `verify_proof` binds the two.
        let presentation = if stored.format == CredentialFormat::MsoMdoc {
            let device_key_id = stored
                .tags
                .get(vta_vault::model::MDOC_DEVICE_KEY_TAG)
                .ok_or_else(|| {
                    AppError::Internal(format!(
                        "stored mdoc `{}` has no device-key binding; it predates the \
                         binding recorded at receive and cannot be presented",
                        stored.id
                    ))
                })?;
            let keys =
                resolve_mdoc_device_keys(keys_ks, contexts_ks, engine, audit, auth, device_key_id)
                    .await?;

            let consent = consent::create(
                vault,
                &ConsentGrant {
                    holder: vta_vault::consent::HolderIdentity::DeviceKey(&keys.device_did),
                    credential_id: &m.credential_id,
                    verifier_did,
                    purpose: &query.purpose,
                    claims,
                    valid_until,
                },
                &keys.signer,
            )
            .await?;
            let _ = &consent;

            // Unwrap is safe: `match_held` only admits an mdoc candidate when
            // the session is present, so a matched mdoc always has one.
            let session = query.oid4vp_session.as_ref().ok_or_else(|| {
                AppError::Internal(
                    "an mdoc matched without an OID4VP session — the match gate and the \
                     present path disagree"
                        .into(),
                )
            })?;

            present_mdoc(
                &stored,
                &m.disclosed_paths,
                &keys.signer,
                session,
                &query.nonce,
            )
            .await?
        } else {
            let subject = stored.subject_did.as_deref().ok_or_else(|| {
                AppError::Validation("matched credential has no subject DID to present".into())
            })?;

            // ACL-gated holder key for this credential's subject — resolved per
            // match so credentials in different contexts each present under the
            // right key.
            let keys =
                resolve_holder_keys(keys_ks, contexts_ks, engine, audit, auth, subject).await?;

            let consent = consent::create(
                vault,
                &ConsentGrant {
                    holder: vta_vault::consent::HolderIdentity::Subject(subject),
                    credential_id: &m.credential_id,
                    verifier_did,
                    purpose: &query.purpose,
                    claims,
                    valid_until,
                },
                &keys.signer,
            )
            .await?;

            present_single(
                vault,
                &stored,
                &consent.identifier,
                &keys.signer,
                &keys.signer,
                &query.nonce,
                verifier_did,
                crate::clock::unix_secs(now) as u64,
                status_resolver,
                now,
            )
            .await?
        };

        grouped
            .entry(m.credential_query_id.clone())
            .or_default()
            .push(presentation);
    }

    // A status list may have been fetched for each. What was signed since is
    // dropped here if whoever approved it has lost its access meanwhile.
    crate::auth::standing::recheck(auth).await?;

    let vp_token = Value::Object(
        grouped
            .into_iter()
            .map(|(id, mut presentations)| {
                let value = if presentations.len() == 1 {
                    presentations.pop().unwrap()
                } else {
                    Value::Array(presentations)
                };
                (id, value)
            })
            .collect(),
    );
    Ok(PresentBody { vp_token })
}

/// How the holder decides consent when a verifier's query arrives.
///
/// Default behaviour is **deferred** — a query the holder hasn't pre-approved
/// returns [`PresentOutcome::ConsentRequired`] for an out-of-band approval. A
/// verifier on [`trusted_verifiers`](Self::trusted_verifiers) is auto-consented:
/// the holder mints a query-scoped consent and presents immediately (the
/// frictionless join flow, bounded to verifiers the operator trusts).
#[derive(Debug, Clone, Default)]
pub struct ConsentPolicy {
    /// Verifier DIDs the holder auto-consents to. Everything else defers.
    pub trusted_verifiers: BTreeSet<String>,
}

impl ConsentPolicy {
    /// A policy that auto-consents to the given verifier DIDs.
    pub fn trusting<I, S>(verifiers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            trusted_verifiers: verifiers.into_iter().map(Into::into).collect(),
        }
    }
}

/// One held credential a query asked for — what an out-of-band approver sees and
/// authorizes, and what the deferral persists for a faithful re-present.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RequestedCredential {
    /// The DCQL `credential_query_id` this credential satisfied.
    pub credential_query_id: String,
    /// The held credential that would satisfy it.
    pub credential_id: String,
    /// The claims the query asks to disclose (what the approver authorizes).
    pub claims: Vec<String>,
    /// [`HeldMatch::arrived_from`], for the approver to see.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arrived_from: Option<String>,
}

/// The outcome of [`present_query`].
///
/// # What the verifier may learn
///
/// `credential-exchange/query/0.1` (Conformance): "`noMatch` and \"held but not
/// consented\" MUST be indistinguishable to the verifier, or refusal itself
/// becomes an enumeration primitive." So the outcome is decided by **who is
/// asking** first and by what is held only where the answer cannot show it:
///
/// - An **untrusted** verifier always gets [`ConsentRequired`](Self::ConsentRequired)
///   — whether the query matched, matched nothing, or matched only credentials
///   their context withholds from this verifier. `requested` is empty in the
///   last two cases; the caller persists a deferral only when it is not, and
///   answers the same way either way.
/// - A **trusted** verifier gets [`Presented`](Self::Presented),
///   [`ConsentRequired`](Self::ConsentRequired) where only a credential that the
///   holder has not accepted would answer, or `NotFound` carrying [`NO_PRESENTABLE_MATCH`] for both "nothing matched" and
///   "context policy permits none of the matches" — one error, no reason that
///   tells them apart. The wire layer answers the last two alike.
#[derive(Debug)]
pub enum PresentOutcome {
    /// A consent-gated, selectively-disclosed presentation was produced.
    Presented(PresentBody),
    /// The verifier is not trusted, or the holder has not accepted a credential
    /// that would answer, so nothing is disclosed without an out-of-band approval (which mints the consent records, after which the
    /// holder re-presents). Returned for **every** untrusted query, matched or
    /// not: an empty `requested` means there is nothing to defer.
    ConsentRequired {
        /// The verifier asking for the presentation.
        verifier_did: String,
        /// Every held credential the query would disclose (what the approver
        /// authorizes — a multi-credential query lists each). Empty when nothing
        /// this verifier may be shown satisfies the query.
        requested: Vec<RequestedCredential>,
        /// The verifier's stated purpose (shown to the approver).
        purpose: String,
    },
}

/// The one reason [`present_query`] gives a trusted verifier when nothing will
/// be presented to it — whether nothing matched or context policy withholds
/// every match. Fixed, so the two cannot be told apart.
pub const NO_PRESENTABLE_MATCH: &str = "no credential this holder can present satisfies the query";

/// The full holder `query → present` path, end to end: match the verifier's
/// query over the vault and, under the consent [`ConsentPolicy`], either present
/// **every** matched credential or defer.
///
/// For a **trusted** verifier it mints a query-scoped consent record per matched
/// credential and presents each under its own ACL-gated holder key
/// ([`present_matched_set`]) — answering a multi-credential query in one
/// `vp_token`. For any other verifier it returns
/// [`PresentOutcome::ConsentRequired`] listing every credential the query would
/// disclose (the wire layer persists this for an out-of-band approval) — or an
/// empty list when nothing matched, so the two answers cannot be told apart. No
/// holder key is resolved on the defer path. A trusted verifier gets `NotFound`
/// with [`NO_PRESENTABLE_MATCH`] when nothing it may be shown satisfies the query.
///
/// `auth` gates holder-key access — the autonomous wire flow passes the VTA's own
/// authority; an operator-initiated path passes the operator's claims.
#[allow(clippy::too_many_arguments)]
pub async fn present_query(
    vault: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    query: &QueryBody,
    verifier_did: &str,
    policy: &ConsentPolicy,
    status_resolver: Option<&dyn crate::vault::status::StatusListResolver>,
    now: SystemTime,
) -> Result<PresentOutcome, AppError> {
    // A malformed session is refused before anything is matched or deferred,
    // so a pending record never carries one (VTI-B071).
    if let Some(session) = &query.oid4vp_session {
        validate_oid4vp_session(session, verifier_did)?;
    }

    // No early return on an empty match: the same work runs, and the same
    // decision below is reached, whether or not anything is held.
    let matched = presentable_matches(vault, keys_ks, contexts_ks, query, verifier_did).await?;

    if !policy.trusted_verifiers.contains(verifier_did)
        || matched.iter().any(|m| m.arrived_from.is_some())
    {
        // Defer — list every credential the query would disclose for the
        // approver. Possibly none: the verifier is answered the same way.
        return Ok(PresentOutcome::ConsentRequired {
            verifier_did: verifier_did.to_string(),
            requested: requested_from_matches(matched),
            purpose: query.purpose.clone(),
        });
    }
    if matched.is_empty() {
        return Err(AppError::NotFound(NO_PRESENTABLE_MATCH.to_string()));
    }

    let present = present_matched_set(
        vault,
        keys_ks,
        contexts_ks,
        engine,
        audit,
        auth,
        &matched,
        None,
        query,
        verifier_did,
        status_resolver,
        now,
    )
    .await?;
    Ok(PresentOutcome::Presented(present))
}

/// The held credentials that satisfy `query` and that context policy lets
/// `verifier_did` see: what a query may disclose, whether it is shown to an
/// operator or presented.
///
/// Those that a client deposited answer it, the newest first. Only where they
/// do not are the membership and role credentials considered of a community
/// that the holder asked to join, and only then one that merely arrived, marked
/// ([`HeldMatch::arrived_from`]), the one that has been here longest first: a
/// later arrival then changes no approval that waits. One about a subject whose
/// key this VTA does not hold is never considered.
async fn presentable_matches(
    vault: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    query: &QueryBody,
    verifier_did: &str,
) -> Result<Vec<HeldMatch>, AppError> {
    // Before anything is read: the answer to a query that is not well formed
    // must not depend on what is held.
    query
        .dcql_query
        .validate()
        .map_err(|e| AppError::Validation(format!("invalid DCQL query: {e}")))?;

    let (mut deposited, mut asked, mut arrived) = (Vec::new(), Vec::new(), Vec::new());
    for stored in gather_for_query(vault, &query.dcql_query).await? {
        // An mdoc names a device key, which was checked when it was received.
        if stored.format != CredentialFormat::MsoMdoc {
            let Some(subject) = stored.subject_did.as_deref() else {
                continue;
            };
            if !super::holder_keys::holds_key_of(keys_ks, subject).await? {
                continue;
            }
        }
        // Context-policy guardrail (resource-bound, actor-independent): the
        // credential's owning context governs *to whom* and *which types* it
        // may be disclosed. Unscoped credentials (no context_id) carry no
        // policy, but one that a community sent is governed by the context of
        // the DID that asked for it. This applies regardless of caller, so the autonomous flow
        // (which runs as super-admin) is governed too — the owner relaxes it
        // via policy CRUD, not by bypassing it here.
        let accepted = super::accepted_credentials::accepted(vault, &stored).await?;
        let context = match &accepted {
            Some(Accepted::Asked { context }) => context.as_deref(),
            _ => None,
        };
        let permitted = match stored.context_id.as_deref().or(context) {
            None => true,
            Some(ctx) => {
                let pol = crate::contexts::effective_context_policy(contexts_ks, ctx).await?;
                pol.allows_verifier(verifier_did)
                    && (pol.presentable_types.is_none()
                        || stored.types.iter().any(|t| pol.allows_presentable_type(t)))
            }
        };
        let received = received_at(&stored);
        let list = match accepted {
            Some(Accepted::Deposited) => &mut deposited,
            Some(Accepted::Asked { .. }) => &mut asked,
            None => &mut arrived,
        };
        list.push((permitted, received, stored));
    }
    // The first that matches is taken: a permitted one before a withheld one.
    for newest_first in [&mut deposited, &mut asked] {
        newest_first
            .sort_by_key(|(permitted, received, _)| std::cmp::Reverse((*permitted, *received)));
    }
    arrived.sort_by_key(|(permitted, received, _)| (!*permitted, *received));

    let mut held = Vec::new();
    let mut about = std::collections::HashMap::new();
    for (list, asks_first) in [(deposited, false), (asked, false), (arrived, true)] {
        if list.is_empty() {
            continue;
        }
        for (permitted, _, stored) in list {
            let issuer = asks_first.then(|| shown_issuer(stored.issuer_did.as_deref()));
            about.insert(stored.id.clone(), (permitted, issuer));
            held.push(stored);
        }
        let mut matched = match_held(&query.dcql_query, &held, query.oid4vp_session.is_some())?;
        // One that is withheld is left out of what is disclosed.
        matched.retain_mut(|m| {
            let Some((permitted, issuer)) = about.get(&m.credential_id) else {
                return false;
            };
            m.arrived_from.clone_from(issuer);
            *permitted
        });
        if !matched.is_empty() {
            return Ok(matched);
        }
    }
    Ok(Vec::new())
}

/// When `stored` came here; the epoch where its record does not say.
fn received_at(stored: &StoredCredential) -> SystemTime {
    crate::clock::parse(&stored.received_at).unwrap_or(SystemTime::UNIX_EPOCH)
}

/// `issuer` as it is shown to an approver: short, and with nothing in it that
/// could change how the text around it reads.
fn shown_issuer(issuer: Option<&str>) -> String {
    const SHOWN: usize = 160;
    let issuer = issuer.unwrap_or("an unnamed issuer");
    let mut shown: String = issuer
        .chars()
        .take(SHOWN)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if issuer.chars().count() > SHOWN {
        shown.push_str("...");
    }
    shown
}

/// The approver-facing view of `matches`, in one fixed order so that two of
/// them compare.
fn requested_from_matches(matches: Vec<HeldMatch>) -> Vec<RequestedCredential> {
    let mut requested: Vec<_> = matches.into_iter().map(requested_from_match).collect();
    sort_requested(&mut requested);
    requested
}

fn sort_requested(requested: &mut [RequestedCredential]) {
    requested.sort_by(|a, b| {
        (&a.credential_query_id, &a.credential_id, &a.claims).cmp(&(
            &b.credential_query_id,
            &b.credential_id,
            &b.claims,
        ))
    });
}

/// Project a [`HeldMatch`] into the approver-facing [`RequestedCredential`] (the
/// disclosed-claim leaves are what consent authorizes).
fn requested_from_match(m: HeldMatch) -> RequestedCredential {
    let claims = m
        .disclosed_paths
        .iter()
        .filter_map(|path| path.last().cloned())
        .collect();
    RequestedCredential {
        credential_query_id: m.credential_query_id,
        credential_id: m.credential_id,
        claims,
        arrived_from: m.arrived_from,
    }
}

/// Deferred-approval store (task 3.5d, the defer half) — when
/// [`present_query`] returns [`PresentOutcome::ConsentRequired`] for an
/// untrusted verifier, the wire layer persists a [`PendingPresentation`] here.
/// An out-of-band approval ([`approve_pending_presentation`]) mints the
/// query-scoped consent and re-presents; a denial ([`deny_pending_presentation`])
/// records the refusal. The holder's own [`pending::list`] is the approval
/// surface a UI drives.
///
/// Records live in the `vault` keyspace under the disjoint `pending-present:`
/// namespace (alongside `cred:` / `consent:` / `vault:`), encrypted at rest by
/// the keyspace wrapper.
pub mod pending {
    use super::*;

    /// Primary-key prefix. Disjoint from `cred:` / `idx:` / `consent:` / `vault:`.
    const PREFIX: &str = "pending-present:";

    fn key(id: &str) -> Vec<u8> {
        format!("{PREFIX}{id}").into_bytes()
    }

    /// The row beside a record that has the rest of what its id is made from
    /// ([`Basis`]), keyed by the same id. A record from before these rows has
    /// none.
    const THREAD_PREFIX: &str = "pending-present-thread:";

    fn thread_key(id: &str) -> Vec<u8> {
        format!("{THREAD_PREFIX}{id}").into_bytes()
    }

    /// What an approval id is a digest of, so it is never taken for another.
    const ID_DOMAIN: &str = "vta/credential-exchange/pending-presentation/v1";

    /// How many deferrals one verifier may have waiting.
    pub const MAX_PER_VERIFIER: usize = 16;
    /// How many deferrals may wait altogether. A security limit, beside the one
    /// for each verifier.
    pub const MAX_TOTAL: usize = 1_000;
    /// How large a deferral may be as it is stored. [`MAX_TOTAL`] of these stay
    /// below 16 MiB, the most that a store returns in one read. So do their
    /// [`Basis`] rows, which are read apart: for each credential one has the id
    /// and a digest, little more than the record has for it.
    pub const MAX_RECORD_BYTES: usize = 12 * 1024;
    // 512 for a row's key, the approval id and what encryption adds.
    const _: () = assert!(MAX_TOTAL * (MAX_RECORD_BYTES + 512) < 16 * 1024 * 1024);
    /// How long the thread id of a deferral may be.
    pub const MAX_THREAD_BYTES: usize = 256;

    fn require_size(what: &str, bytes: usize, most: usize) -> Result<(), AppError> {
        if bytes <= most {
            return Ok(());
        }
        Err(AppError::Conflict(format!(
            "the {what} is too large to defer: {bytes} bytes, at most {most}"
        )))
    }

    /// Held while deferrals are counted and one is added, and while they are
    /// swept.
    static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The records an approval of this process works on. A taken record that is
    /// not here lost its approval, to a restart for one.
    static IN_HAND: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::LazyLock::new(Default::default);

    fn in_hand() -> std::sync::MutexGuard<'static, std::collections::HashSet<String>> {
        IN_HAND
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A record's place in [`IN_HAND`], given up when the approval ends in
    /// whatever way.
    struct InHand(String);

    impl InHand {
        fn new(id: &str) -> Option<Self> {
            in_hand()
                .insert(id.to_string())
                .then(|| Self(id.to_string()))
        }
    }

    impl Drop for InHand {
        fn drop(&mut self) {
            in_hand().remove(&self.0);
        }
    }

    /// What an approval stands on beside the record's own members.
    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct Basis {
        verifier_did: String,
        /// The thread the verifier asked on.
        pub(super) thread: String,
        pub(super) bodies: Bodies,
        /// Random, so that each deferral has an id of its own.
        salt: String,
    }

    /// The SHA-256 of each listed credential's stored body, by its id:
    /// what an approval covers beside the list.
    #[derive(serde::Serialize, serde::Deserialize)]
    pub(super) struct Bodies(std::collections::BTreeMap<String, String>);

    impl Bodies {
        async fn read(
            vault: &KeyspaceHandle,
            requested: &[RequestedCredential],
        ) -> Result<Self, AppError> {
            let mut bodies = std::collections::BTreeMap::new();
            for one in requested {
                if let Some(cred) = vault::storage::get(vault, &one.credential_id).await? {
                    bodies.insert(cred.id.clone(), digest_of(&cred));
                }
            }
            Ok(Self(bodies))
        }

        /// Whether `cred` is as it was when it was listed.
        pub(super) fn has(&self, cred: &StoredCredential) -> bool {
            self.0.get(&cred.id) == Some(&digest_of(cred))
        }
    }

    fn digest_of(cred: &StoredCredential) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&cred.body))
    }

    /// What is deferred: who asked, on which thread, what, and which
    /// credentials answer it. Two of these being equal is the same deferral.
    fn content_of(record: &PendingPresentation, basis: &Basis) -> Value {
        serde_json::json!({
            "verifierDid": record.verifier_did,
            "thread": basis.thread,
            "query": record.query,
            "requested": record.requested,
            "bodies": basis.bodies,
        })
    }

    /// The approval id of a deferral: a digest over its content and its salt.
    /// An approval names nothing but this id
    /// (`credential-exchange/pending/approve/0.1`), so it can only ever mean
    /// what the operator was shown under it, once.
    fn id_of(record: &PendingPresentation, basis: &Basis) -> Result<String, AppError> {
        use sha2::{Digest, Sha256};
        let bytes = serde_json_canonicalizer::to_vec(&serde_json::json!({
            "domain": ID_DOMAIN,
            "salt": basis.salt,
            "content": content_of(record, basis),
        }))
        .map_err(|e| AppError::Internal(format!("pending presentation id: {e}")))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    enum Admission {
        New,
        /// The same deferral is waiting already.
        Waiting(Box<PendingPresentation>),
        Refused(AppError),
    }

    async fn admit(
        vault: &KeyspaceHandle,
        record: &PendingPresentation,
        basis: &Basis,
        now: SystemTime,
    ) -> Result<Admission, AppError> {
        let (mut total, mut own) = (0, 0);
        for (k, raw) in vault.prefix_iter_raw(THREAD_PREFIX).await? {
            total += 1;
            let Ok(row) = serde_json::from_slice::<Basis>(&raw) else {
                continue;
            };
            if row.verifier_did != record.verifier_did {
                continue;
            }
            own += 1;
            if row.thread != basis.thread {
                continue;
            }
            let id = String::from_utf8_lossy(&k[THREAD_PREFIX.len()..]).into_owned();
            return Ok(match get(vault, &id).await? {
                Some(held)
                    if held.status == PendingStatus::Pending
                        && held.expires_at > now
                        && content_of(&held, &row) == content_of(record, basis) =>
                {
                    Admission::Waiting(Box::new(held))
                }
                _ => Admission::Refused(AppError::Conflict(
                    "a query of this verifier is waiting, or being decided, on this thread".into(),
                )),
            });
        }
        Ok(if own >= MAX_PER_VERIFIER || total >= MAX_TOTAL {
            Admission::Refused(AppError::Conflict(format!(
                "too many deferred queries are waiting ({own} of this verifier, {total} in all)"
            )))
        } else {
            Admission::New
        })
    }

    /// Store a new deferral of `thread`, under an id of its own. The same
    /// deferral again changes nothing and returns the one that waits.
    ///
    /// Refused while a different query of the same verifier waits on `thread`,
    /// while an approval works on the one that waited there, for one larger than
    /// [`MAX_RECORD_BYTES`] or on a thread longer than [`MAX_THREAD_BYTES`], and
    /// past [`MAX_PER_VERIFIER`] or [`MAX_TOTAL`]. A record is never
    /// replaced.
    pub(super) async fn open(
        vault: &KeyspaceHandle,
        mut record: PendingPresentation,
        thread: &str,
        now: SystemTime,
    ) -> Result<PendingPresentation, AppError> {
        // Before anything is read for it.
        require_size("thread id", thread.len(), MAX_THREAD_BYTES)?;
        require_size("query", encode(&record)?.len(), MAX_RECORD_BYTES)?;
        sort_requested(&mut record.requested);
        let basis = Basis {
            verifier_did: record.verifier_did.clone(),
            thread: thread.to_string(),
            bodies: Bodies::read(vault, &record.requested).await?,
            salt: hex::encode(rand::random::<[u8; 16]>()),
        };
        record.id = id_of(&record, &basis)?;
        let _guard = WRITE_LOCK.lock().await;
        let mut swept = false;
        loop {
            match admit(vault, &record, &basis, now).await? {
                Admission::New => break,
                Admission::Waiting(held) => return Ok(*held),
                Admission::Refused(e) if swept => return Err(e),
                // What stands in the way may only be waiting to be reclaimed.
                Admission::Refused(_) => {
                    sweep_locked(vault, now).await?;
                    swept = true;
                }
            }
        }
        let mut batch = Batch::new();
        batch.require_absent(key(&record.id));
        batch.insert(key(&record.id), &record)?;
        batch.insert(thread_key(&record.id), &basis)?;
        if !vault.apply_batch(batch).await?.is_applied() {
            return Err(AppError::Conflict("this query is already deferred".into()));
        }
        Ok(record)
    }

    /// A record as stored, for a write that must find it unchanged.
    pub(super) struct Read {
        raw: Vec<u8>,
        pub(super) record: PendingPresentation,
    }

    pub(super) async fn read(vault: &KeyspaceHandle, id: &str) -> Result<Option<Read>, AppError> {
        let Some(raw) = vault.get_raw(key(id)).await? else {
            return Ok(None);
        };
        let record = serde_json::from_slice(&raw)
            .map_err(|e| AppError::Internal(format!("pending record decode: {e}")))?;
        Ok(Some(Read { raw, record }))
    }

    /// What `record`'s id is made from, or `None` for a record of an
    /// earlier release.
    pub(super) async fn basis_of(
        vault: &KeyspaceHandle,
        record: &PendingPresentation,
    ) -> Result<Option<Basis>, AppError> {
        let Some(basis) = vault.get::<Basis>(thread_key(&record.id)).await? else {
            return Ok(None);
        };
        Ok((id_of(record, &basis)? == record.id).then_some(basis))
    }

    fn decided_elsewhere() -> AppError {
        AppError::Conflict("this deferred presentation is being decided by another request".into())
    }

    /// Take the record for one approval: of two decisions on one id, one gets
    /// it. While it is taken it is neither listed, decided again nor swept.
    ///
    /// Nothing may leave the VTA before [`Taken::finish`]. So a record that is
    /// still stored was not presented, and one whose approval was cut short can
    /// wait again ([`sweep`]).
    pub(super) async fn take(vault: &KeyspaceHandle, read: Read) -> Result<Taken, AppError> {
        let mut record = read.record;
        // Before the write, so a sweep that finds the record taken finds it here.
        let hand = InHand::new(&record.id).ok_or_else(decided_elsewhere)?;
        record.status = PendingStatus::Approved;
        let raw = encode(&record)?;
        let mut batch = Batch::new();
        batch
            .require_unchanged(key(&record.id), read.raw.clone())
            .insert_raw(key(&record.id), raw.clone());
        if !vault.apply_batch(batch).await?.is_applied() {
            return Err(decided_elsewhere());
        }
        Ok(Taken {
            hand,
            waiting: read.raw,
            taken: raw,
        })
    }

    fn encode(record: &PendingPresentation) -> Result<Vec<u8>, AppError> {
        serde_json::to_vec(record)
            .map_err(|e| AppError::Internal(format!("pending record encode: {e}")))
    }

    /// A record one approval holds ([`take`]).
    pub(super) struct Taken {
        hand: InHand,
        waiting: Vec<u8>,
        taken: Vec<u8>,
    }

    impl Taken {
        /// The process that took it is gone.
        #[cfg(test)]
        pub(super) fn forget(&mut self) {
            in_hand().remove(&self.hand.0);
        }

        /// Nothing was presented: the record waits again.
        pub(super) async fn give_back(self, vault: &KeyspaceHandle) {
            let id = &self.hand.0;
            let mut batch = Batch::new();
            batch
                .require_unchanged(key(id), self.taken)
                .insert_raw(key(id), self.waiting);
            let error = match vault.apply_batch(batch).await {
                Ok(done) if done.is_applied() => return,
                Ok(_) => "it is gone".to_string(),
                Err(e) => e.to_string(),
            };
            tracing::warn!(
                pending = %id,
                error,
                "a deferred presentation that failed could not be put back; if it is not listed \
                 again, the verifier must ask again"
            );
        }

        /// End the deferral, so that what was made for it may leave. Refused
        /// when this approval no longer holds the record.
        pub(super) async fn finish(&self, vault: &KeyspaceHandle) -> Result<(), AppError> {
            let id = &self.hand.0;
            let mut batch = Batch::new();
            batch
                .require_unchanged(key(id), self.taken.clone())
                .remove(key(id))
                .remove(thread_key(id));
            if vault.apply_batch(batch).await?.is_applied() {
                Ok(())
            } else {
                Err(decided_elsewhere())
            }
        }
    }

    /// Delete the record as it was read.
    pub(super) async fn remove_read(vault: &KeyspaceHandle, read: Read) -> Result<(), AppError> {
        let id = &read.record.id;
        let mut batch = Batch::new();
        batch
            .require_unchanged(key(id), read.raw)
            .remove(key(id))
            .remove(thread_key(id));
        if vault.apply_batch(batch).await?.is_applied() {
            Ok(())
        } else {
            Err(decided_elsewhere())
        }
    }

    /// Where a deferred presentation stands.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[non_exhaustive]
    pub enum PendingStatus {
        /// Awaiting the holder's out-of-band approval.
        Pending,
        /// An approval works on it. Nothing was sent while the record is stored
        /// so; it is deleted before the `vp_token` leaves.
        Approved,
        /// Denied by the holder; no presentation was made.
        Denied,
    }

    /// A verifier's query the holder deferred, persisted until an out-of-band
    /// approval mints consent and re-presents. Carries the **whole query** so the
    /// re-present is byte-faithful (same nonce, same claims).
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    pub struct PendingPresentation {
        /// The approval id, of this one deferral. The thread a present replies
        /// on is kept beside the record. A record of an earlier release can be
        /// denied, not approved.
        pub id: String,
        /// The verifier that asked (the authcrypt sender). The presentation, once
        /// approved, binds to this audience.
        pub verifier_did: String,
        /// Every held credential the query would disclose. What the approver
        /// sees and authorizes: approval refuses if the vault answers the query
        /// with anything else by then.
        pub requested: Vec<RequestedCredential>,
        /// The verifier's stated purpose, shown to the approver.
        pub purpose: String,
        /// The full query, stored so [`approve_pending_presentation`] re-presents
        /// faithfully (same nonce + claim set).
        pub query: QueryBody,
        /// Lifecycle state.
        pub status: PendingStatus,
        /// When the deferral was recorded.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        pub created_at: SystemTime,
        /// After this the deferral is stale — approval refuses (the verifier's
        /// nonce is no longer fresh).
        #[serde(with = "affinidi_time::serde_rfc3339")]
        pub expires_at: SystemTime,
    }

    /// Persist (or overwrite) a pending-presentation record as it is. Not how a
    /// query is deferred: that is [`super::defer_presentation`], and a record
    /// stored here cannot be approved.
    pub async fn put(vault: &KeyspaceHandle, record: &PendingPresentation) -> Result<(), AppError> {
        vault.insert(key(&record.id), record).await
    }

    /// Load one pending-presentation record.
    pub async fn get(
        vault: &KeyspaceHandle,
        id: &str,
    ) -> Result<Option<PendingPresentation>, AppError> {
        vault.get(key(id)).await
    }

    /// The holder's own local approval surface — every pending-presentation
    /// record. Scans only this VTA's `pending-present:` namespace; never a
    /// cross-trust-boundary enumeration.
    pub async fn list(vault: &KeyspaceHandle) -> Result<Vec<PendingPresentation>, AppError> {
        let raw = vault.prefix_iter_raw(PREFIX.as_bytes().to_vec()).await?;
        let mut out = Vec::with_capacity(raw.len());
        for (_k, v) in raw {
            out.push(
                serde_json::from_slice(&v)
                    .map_err(|e| AppError::Internal(format!("pending record decode: {e}")))?,
            );
        }
        Ok(out)
    }

    /// Delete a pending-presentation record by id. Idempotent — removing an
    /// absent id is a no-op.
    pub async fn remove(vault: &KeyspaceHandle, id: &str) -> Result<(), AppError> {
        let mut batch = Batch::new();
        batch.remove(key(id)).remove(thread_key(id));
        vault.apply_batch(batch).await?;
        Ok(())
    }

    /// Reclaim pending-presentation records that can no longer be acted on, so
    /// the namespace doesn't grow unbounded at DIDComm message rate (P0.12).
    /// A record is reclaimed when it is **terminal** (`Denied`, or `Approved` by
    /// an earlier release) or **stale** (`expires_at <= now` — its verifier nonce
    /// is no longer fresh, so approval would refuse anyway). Undecodable rows are
    /// garbage that can never be acted on, so they're reclaimed too (logged).
    /// Returns the count removed.
    ///
    /// A record an approval works on is left alone. One whose approval was cut
    /// short, by a restart for one, was not presented: it waits again, for the
    /// operator to decide.
    ///
    /// Tolerant by design (mirrors the steady-state list paths): one bad or
    /// stuck row never aborts the whole pass — a write that errors is left for
    /// the next pass rather than failing the sweep.
    pub async fn sweep(vault: &KeyspaceHandle, now: SystemTime) -> Result<usize, AppError> {
        let _guard = WRITE_LOCK.lock().await;
        sweep_locked(vault, now).await
    }

    /// [`sweep`], with [`WRITE_LOCK`] held.
    async fn sweep_locked(vault: &KeyspaceHandle, now: SystemTime) -> Result<usize, AppError> {
        let threads: std::collections::HashSet<Vec<u8>> = vault
            .prefix_keys(THREAD_PREFIX)
            .await?
            .into_iter()
            .map(|k| k[THREAD_PREFIX.len()..].to_vec())
            .collect();
        // Read after the thread rows, and none is added while the lock is held:
        // a thread row without a record here has none.
        let rows = vault.prefix_iter_raw(PREFIX.as_bytes().to_vec()).await?;
        let mut orphans = threads.clone();
        let mut removed = 0usize;
        for (k, v) in rows {
            let id = k.strip_prefix(PREFIX.as_bytes()).unwrap_or(&k).to_vec();
            orphans.remove(&id);
            // Every write below requires the row as it was read: a decision made
            // meanwhile stands.
            let mut batch = Batch::new();
            batch.require_unchanged(k.clone(), v.clone());
            let mut restores = false;
            match serde_json::from_slice::<PendingPresentation>(&v) {
                Ok(mut rec) => {
                    let taken = rec.status == PendingStatus::Approved && threads.contains(&id);
                    if taken && in_hand().contains(&rec.id) {
                        continue;
                    }
                    if taken && rec.expires_at > now {
                        restores = true;
                        rec.status = PendingStatus::Pending;
                        batch.insert_raw(k.clone(), encode(&rec)?);
                    } else if rec.status == PendingStatus::Pending && rec.expires_at > now {
                        continue;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "pending-present sweeper: reclaiming an undecodable record"
                    );
                }
            }
            if !restores {
                batch
                    .remove(k)
                    .remove([THREAD_PREFIX.as_bytes(), &id].concat());
            }
            match vault.apply_batch(batch).await {
                Ok(done) if !done.is_applied() => {}
                Ok(_) if restores => tracing::warn!(
                    pending = %String::from_utf8_lossy(&id),
                    "the approval of a deferred presentation was cut short before anything was \
                     sent; it waits for a decision again"
                ),
                Ok(_) => removed += 1,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "pending-present sweeper: write failed; retry next pass"
                    );
                }
            }
        }
        // A thread row whose record is gone: an earlier release removed only the
        // record.
        for id in orphans {
            vault
                .remove([THREAD_PREFIX.as_bytes(), &id].concat())
                .await?;
        }
        Ok(removed)
    }
}

/// Record a deferred presentation for later out-of-band approval. Called by the
/// wire layer when [`present_query`] returns [`PresentOutcome::ConsentRequired`].
/// `thread` is the thread the verifier asked on; `requested` is every credential
/// the query would disclose.
///
/// The returned record's `id`, which the operator approves, stands for the
/// verifier, the thread, the query, `requested` and the stored credentials those
/// name, in this one deferral. The same query again returns the record that waits
/// already; once that is decided, it gets another id. A different one from the
/// same verifier on the same thread is refused while that waits or is being
/// approved, and so is one that is too large ([`pending::MAX_RECORD_BYTES`],
/// [`pending::MAX_THREAD_BYTES`]) or past the number of deferrals kept
/// ([`pending::MAX_PER_VERIFIER`], [`pending::MAX_TOTAL`]).
pub async fn defer_presentation(
    vault: &KeyspaceHandle,
    thread: &str,
    verifier_did: &str,
    requested: Vec<RequestedCredential>,
    query: &QueryBody,
    now: SystemTime,
) -> Result<pending::PendingPresentation, AppError> {
    let record = pending::PendingPresentation {
        // Made when it is stored.
        id: String::new(),
        verifier_did: verifier_did.to_string(),
        requested,
        purpose: query.purpose.clone(),
        query: query.clone(),
        status: pending::PendingStatus::Pending,
        created_at: now,
        // The verifier's nonce ages out; keep the approval window bounded.
        expires_at: now + std::time::Duration::from_secs(24 * 3600),
    };
    pending::open(vault, record, thread, now).await
}

/// Approve a deferred presentation: mint the query-scoped consent the holder is
/// authorizing and **re-present**. ACL-gated via `auth` (the same holder-key
/// gate as [`present_query`]). On success the record is **deleted**
/// (delete-on-terminal, P0.12b) — the `vp_token` has been produced and there is
/// nothing left to act on, so no `Approved` tombstone is left for the sweeper.
///
/// Refuses a record that is absent (already approved/denied → deleted), whose
/// deferral window has lapsed (`expires_at` past — the verifier's nonce is
/// stale), that an earlier release recorded, or whose query the vault now
/// answers with other credentials than the operator was shown. Of several
/// decisions on one record at the same time, one succeeds. A record that was
/// not presented waits on, also when this future is dropped or the process ends
/// in the middle ([`pending::sweep`] puts it back).
#[allow(clippy::too_many_arguments)]
pub async fn approve_pending_presentation(
    vault: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    id: &str,
    status_resolver: Option<&dyn crate::vault::status::StatusListResolver>,
    now: SystemTime,
) -> Result<PresentBody, AppError> {
    approve_deferred_presentation(
        vault,
        keys_ks,
        contexts_ks,
        engine,
        audit,
        auth,
        id,
        status_resolver,
        now,
    )
    .await
    .map(|approved| approved.present)
}

/// An approved deferral, as [`approve_deferred_presentation`] returns it.
#[derive(Debug)]
#[non_exhaustive]
pub struct ApprovedPresentation {
    /// The verifier it was made for.
    pub verifier_did: String,
    /// The thread the verifier asked on.
    pub thread: String,
    pub present: PresentBody,
}

/// [`approve_pending_presentation`], with where the presentation goes.
///
/// The record is deleted before this returns, so a presentation that is not sent
/// then is lost. The audit log has a `started` row from before the deletion: one
/// without a later outcome is an approval that was cut short.
#[allow(clippy::too_many_arguments)]
pub async fn approve_deferred_presentation(
    vault: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    id: &str,
    status_resolver: Option<&dyn crate::vault::status::StatusListResolver>,
    now: SystemTime,
) -> Result<ApprovedPresentation, AppError> {
    let read = pending::read(vault, id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no pending presentation `{id}`")))?;
    let record = read.record.clone();

    // Another approval has it, or an earlier release left it `Approved` or
    // `Denied`.
    if record.status != pending::PendingStatus::Pending {
        return Err(AppError::Validation(format!(
            "pending presentation `{id}` is {:?}, not awaiting approval",
            record.status
        )));
    }
    if now >= record.expires_at {
        return Err(AppError::Validation(format!(
            "pending presentation `{id}` expired at {} — the verifier must re-ask",
            crate::clock::display(record.expires_at)
        )));
    }

    let Some(basis) = pending::basis_of(vault, &record).await? else {
        return Err(AppError::Validation(format!(
            "pending presentation `{id}` was recorded by an earlier release and can only be \
             denied; the verifier must ask again"
        )));
    };

    // What the stored query discloses now, by the rule that decided what the
    // operator was shown. Anything else than that was not approved.
    let matched = presentable_matches(
        vault,
        keys_ks,
        contexts_ks,
        &record.query,
        &record.verifier_did,
    )
    .await?;
    if matched.is_empty() {
        return Err(AppError::NotFound(
            "no held credential satisfies the deferred query".to_string(),
        ));
    }
    if requested_from_matches(matched.clone()) != record.requested {
        return Err(AppError::Conflict(format!(
            "the credentials that answer pending presentation `{id}` are no longer those it was \
             listed with, so nothing was presented; deny it, and let the verifier ask again to \
             review the new list"
        )));
    }

    let taken = pending::take(vault, read).await?;
    let present = match present_matched_set(
        vault,
        keys_ks,
        contexts_ks,
        engine,
        audit,
        auth,
        &matched,
        Some(&basis.bodies),
        &record.query,
        &record.verifier_did,
        status_resolver,
        now,
    )
    .await
    {
        Ok(present) => present,
        Err(e) => {
            taken.give_back(vault).await;
            return Err(e);
        }
    };

    // Delete-on-terminal (P0.12b), before anything leaves: a record that is
    // still stored was not presented.
    let ended = async {
        vta_audit::record_with_detail(
            audit,
            "credential-exchange.pending-approve",
            &auth.did,
            Some(id),
            "started",
            None,
            None,
            Some(&format!("verifier={}", record.verifier_did)),
        )
        .await?;
        taken.finish(vault).await
    };
    if let Err(e) = ended.await {
        taken.give_back(vault).await;
        return Err(e);
    }
    Ok(ApprovedPresentation {
        verifier_did: record.verifier_did,
        thread: basis.thread,
        present,
    })
}

/// Deny a deferred presentation — the holder refuses disclosure. No presentation
/// is made; the record is **deleted** (delete-on-terminal, P0.12b) and the
/// removed record (status `Denied`) is returned for the caller's response.
pub async fn deny_pending_presentation(
    vault: &KeyspaceHandle,
    id: &str,
) -> Result<pending::PendingPresentation, AppError> {
    let read = pending::read(vault, id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no pending presentation `{id}`")))?;
    let mut record = read.record.clone();
    if record.status != pending::PendingStatus::Pending {
        return Err(AppError::Validation(format!(
            "pending presentation `{id}` is {:?}, not awaiting approval",
            record.status
        )));
    }
    // Delete-on-terminal: nothing is left to act on after a denial, so remove
    // the record rather than leaving a `Denied` tombstone for the sweeper.
    pending::remove_read(vault, read).await?;
    record.status = pending::PendingStatus::Denied;
    Ok(record)
}

/// Map a stored credential format to its DCQL `format` selector, or `None` if
/// the format is not yet presentable via DCQL.
///
/// A format is admitted here **only if [`present_single`] can actually render
/// it** — the two must agree, or a held credential matches a verifier's query
/// and then fails in `present_single`'s catch-all, taking the *entire*
/// `vp_token` down with it (the loop bails on the first error). The
/// `formats_admitted_for_dcql_are_all_presentable` test enforces the
/// invariant.
///
/// `Bbs2023` is deliberately **not** admitted: `present_bbs` exists but needs
/// the issuer's BBS G2 public key, which `present_single` has no way to
/// resolve yet, and BBS itself is audit-gated (#294). Wiring full BBS DCQL
/// presentation is a follow-up tied to that audit — until then, not matching
/// is correct (better than matching-then-failing the whole token).
fn dcql_format(format: &CredentialFormat) -> Option<&'static str> {
    match format {
        CredentialFormat::SdJwtVc => Some("dc+sd-jwt"),
        CredentialFormat::EddsaJcs2022 => Some("ldp_vc"),
        CredentialFormat::MsoMdoc => Some("mso_mdoc"),
        // `CredentialFormat` is `#[non_exhaustive]`: a format not mapped here
        // does not match, as above.
        _ => None,
    }
}

/// Render a DCQL claim path's segments as strings for [`HeldMatch`].
fn render_path(path: Vec<ClaimPathSegment>) -> Vec<String> {
    path.into_iter()
        .map(|seg| match seg {
            ClaimPathSegment::Name(name) => name,
            ClaimPathSegment::Index(i) => format!("[{i}]"),
            ClaimPathSegment::Wildcard => "[*]".to_string(),
        })
        .collect()
}

// ─── vault/credentials/present ───────────────────────────────────────────────

/// Why `vault/credentials/present/0.1` refused — one variant per code the task
/// declares, plus the agent's own failures.
#[derive(Debug)]
#[non_exhaustive]
pub enum PresentToError {
    /// No credential under the id this caller may present, or no key of its
    /// subject this caller may use — indistinguishably (*Custody scope*).
    NotFound,
    /// Revoked, suspended, outside its validity period, archived or deleted.
    NotPresentable,
    /// A format this agent cannot present to a named verifier.
    FormatUnsupported,
    /// Claims the request names that the credential does not carry.
    ClaimNotHeld(Vec<String>),
    /// The credential cannot disclose less than all its claims, and these were
    /// left out of the request.
    WouldOverDisclose(Vec<String>),
    /// Anything else.
    App(AppError),
}

impl From<AppError> for PresentToError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A presentation made for a named verifier, and the claims it discloses.
#[derive(Debug)]
pub struct PresentedTo {
    /// A compact SD-JWT (string) or a Data Integrity VP (object).
    pub presentation: Value,
    /// Every subject claim the presentation discloses.
    pub disclosed: Vec<String>,
}

/// What a stored credential can disclose.
struct SubjectClaims {
    /// Claims a presentation can withhold.
    selective: BTreeSet<String>,
    /// Claims every presentation of it discloses.
    always: BTreeSet<String>,
}

/// JWT and SD-JWT-VC members that are not claims about the subject.
const SD_JWT_REGISTERED: &[&str] = &[
    "_sd",
    "_sd_alg",
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "cnf",
    "vct",
    "vct#integrity",
    "status",
];

fn subject_claims(stored: &StoredCredential) -> Result<SubjectClaims, AppError> {
    match stored.format {
        CredentialFormat::SdJwtVc => {
            let compact = std::str::from_utf8(&stored.body).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not UTF-8: {e}", stored.id))
            })?;
            let hasher = affinidi_sd_jwt::hasher::Sha256Hasher;
            let sd = affinidi_sd_jwt::SdJwt::parse(compact, &hasher).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not SD-JWT-VC: {e}", stored.id))
            })?;
            let payload = sd.payload().map_err(|e| {
                AppError::Validation(format!("credential `{}` payload: {e}", stored.id))
            })?;
            let selective = sd
                .disclosures
                .iter()
                .filter_map(|d| d.claim_name.clone())
                .collect();
            let always = payload
                .as_object()
                .map(|o| {
                    o.keys()
                        .filter(|k| !SD_JWT_REGISTERED.contains(&k.as_str()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            Ok(SubjectClaims { selective, always })
        }
        CredentialFormat::EddsaJcs2022 => {
            let vc: Value = serde_json::from_slice(&stored.body).map_err(|e| {
                AppError::Validation(format!("credential `{}` is not JSON: {e}", stored.id))
            })?;
            let always = vc
                .get("credentialSubject")
                .and_then(Value::as_object)
                .map(|o| o.keys().filter(|k| *k != "id").cloned().collect())
                .unwrap_or_default();
            Ok(SubjectClaims {
                selective: BTreeSet::new(),
                always,
            })
        }
        _ => Err(AppError::Validation(format!(
            "credential `{}` is not presentable to a named verifier",
            stored.id
        ))),
    }
}

/// Whether `stored` may be presented at `now`, before anything is recorded: its
/// lifecycle, its stored status and its validity period. A status list is
/// re-read later, by the presentation gate itself.
fn presentable_now(stored: &StoredCredential, now: SystemTime) -> bool {
    let within = |bound: Option<&str>, before: bool| {
        bound.is_none_or(|t| {
            crate::clock::parse(t).is_some_and(|t| if before { now >= t } else { now < t })
        })
    };
    stored.is_active()
        && stored.status == vta_vault::model::CredentialStatus::Valid
        && within(stored.valid_from.as_deref(), true)
        && within(stored.valid_until.as_deref(), false)
}

/// `vault/credentials/present/0.1`: present one held credential to `audience`,
/// bound to `nonce`, disclosing only `claims`, signed as the credential's
/// subject.
///
/// What presenting a vault credential may reach (§5.8.3 of the post-quantum design): the
/// vault, the holder's key records, the persona logs a `did:webvh` / `did:webs` holder's key
/// is found in, the contexts custody checks, the key engine, the audit sink and the status
/// list resolver. Nothing else of the service's state.
pub struct PresentDeps<'a> {
    vault_ks: &'a vti_common::store::KeyspaceHandle,
    keys_ks: &'a vti_common::store::KeyspaceHandle,
    contexts_ks: &'a vti_common::store::KeyspaceHandle,
    persona: crate::operations::persona::PersonaStores<'a>,
    key_engine: &'a crate::keys::engine::KeyEngine,
    audit_sink: &'a vta_audit::SharedAuditSink,
    status_list_resolver: Option<&'a dyn crate::vault::status::StatusListResolver>,
}

impl<'a> PresentDeps<'a> {
    /// The presentation path's share of the service's state.
    pub fn of(state: &'a crate::server::AppState) -> Self {
        Self {
            vault_ks: &state.vault_ks,
            keys_ks: &state.keys_ks,
            contexts_ks: &state.contexts_ks,
            persona: crate::operations::persona::PersonaStores::from_state(state),
            key_engine: &state.key_engine,
            audit_sink: &state.audit_sink,
            status_list_resolver: state.status_list_resolver.as_deref(),
        }
    }
}

/// The conformance items in order: custody (1), presentability (2), claims held
/// (3), no over-disclosure (4), then the disclosure is recorded — a consent
/// record signed by the subject, naming the credential, the audience and the
/// claims — before the presentation is built (6), which binds `audience` and
/// `nonce` (5).
#[allow(clippy::too_many_arguments)]
pub async fn present_to_audience(
    state: &PresentDeps<'_>,
    auth: &AuthClaims,
    credential_id: &str,
    audience: &str,
    nonce: &str,
    claims: &[String],
    purpose: Option<&str>,
    now: SystemTime,
) -> Result<PresentedTo, PresentToError> {
    present_named(
        state,
        auth,
        credential_id,
        audience,
        nonce,
        claims,
        purpose,
        now,
        false,
    )
    .await
}

/// [`present_to_audience`]; with `subject_only`, a presentation that discloses nothing about
/// its subject but who they are — `claims` is `["id"]`, recorded as the one thing disclosed.
#[allow(clippy::too_many_arguments)]
async fn present_named(
    state: &PresentDeps<'_>,
    auth: &AuthClaims,
    credential_id: &str,
    audience: &str,
    nonce: &str,
    claims: &[String],
    purpose: Option<&str>,
    now: SystemTime,
    subject_only: bool,
) -> Result<PresentedTo, PresentToError> {
    let stored = vault::storage::get(state.vault_ks, credential_id)
        .await?
        .filter(|c| {
            c.is_active()
                && vault::query::caller_may_access_custody(
                    &auth.act_scope(),
                    c.context_id.as_deref(),
                )
        })
        .ok_or(PresentToError::NotFound)?;
    if !matches!(
        stored.format,
        CredentialFormat::SdJwtVc | CredentialFormat::EddsaJcs2022
    ) {
        return Err(PresentToError::FormatUnsupported);
    }
    if !presentable_now(&stored, now) {
        return Err(PresentToError::NotPresentable);
    }
    let subject = stored.subject_did.clone().ok_or(PresentToError::NotFound)?;

    let held = subject_claims(&stored)?;
    let missing: Vec<String> = claims
        .iter()
        .filter(|c| !(subject_only && c.as_str() == "id"))
        .filter(|c| !held.selective.contains(*c) && !held.always.contains(*c))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(PresentToError::ClaimNotHeld(missing));
    }
    // A claim every presentation carries is disclosed whether or not it was
    // named; where those are claims the request left out, presenting would
    // disclose more than it asked (item 4).
    let undisclosed: Vec<String> = held
        .always
        .iter()
        .filter(|c| !claims.contains(c))
        .cloned()
        .collect();
    if !undisclosed.is_empty() {
        return Err(PresentToError::WouldOverDisclose(undisclosed));
    }

    // The holder key, in a context this caller acts in; anything short of that
    // is the same `notFound` as an unknown credential.
    let keys = if subject.starts_with("did:key:") {
        resolve_holder_keys(
            state.keys_ks,
            state.contexts_ks,
            state.key_engine,
            state.audit_sink,
            auth,
            &subject,
        )
        .await
    } else {
        crate::operations::holder_keys::resolve_persona_holder_keys(
            state.persona.reborrow(),
            state.contexts_ks,
            state.key_engine,
            state.audit_sink,
            auth,
            &subject,
        )
        .await
    }
    .map_err(|e| match e {
        AppError::NotFound(_) | AppError::Forbidden(_) | AppError::Validation(_) => {
            PresentToError::NotFound
        }
        other => PresentToError::App(other),
    })?;

    // Item 6: the record of the disclosure, before the presentation exists.
    let consent = consent::create(
        state.vault_ks,
        &ConsentGrant {
            holder: vta_vault::consent::HolderIdentity::Subject(&subject),
            credential_id,
            verifier_did: audience,
            purpose: purpose.unwrap_or("vault/credentials/present"),
            claims: claims.to_vec(),
            valid_until: now + std::time::Duration::from_secs(5 * 60),
        },
        &keys.signer,
    )
    .await?;

    let presentation = present_single(
        state.vault_ks,
        &stored,
        &consent.identifier,
        &keys.signer,
        &keys.signer,
        nonce,
        audience,
        crate::clock::unix_secs(now) as u64,
        state.status_list_resolver,
        now,
    )
    .await
    .map_err(|e| match e {
        // The status list, re-read now, says it is no longer usable.
        AppError::Forbidden(_) => PresentToError::NotPresentable,
        other => PresentToError::App(other),
    })?;
    // The status list may have been fetched. What was signed since is dropped
    // here if its caller has lost its access meanwhile.
    crate::auth::standing::recheck(auth).await?;

    let mut disclosed: BTreeSet<String> = held.always;
    disclosed.extend(
        claims
            .iter()
            .filter(|c| held.selective.contains(*c))
            .cloned(),
    );
    Ok(PresentedTo {
        presentation,
        disclosed: disclosed.into_iter().collect(),
    })
}

/// A held credential this caller may present as `subject`, usable now: in the vault, active,
/// in a context the caller acts in, about `subject`, of a format this agent presents to a named
/// verifier, and not revoked, suspended or outside its validity period by its stored record.
/// `vta/pcs/voter/register` item 9 and `vta/pcs/voter/read` item 5 check this before anything
/// is allocated or signed; the presentation itself re-reads the status list.
///
/// # Errors
/// [`PresentToError::NotFound`] for any of these failing, indistinguishably; a store failure as
/// [`PresentToError::App`].
pub async fn presentable_as(
    state: &PresentDeps<'_>,
    auth: &AuthClaims,
    credential_id: &str,
    subject: &str,
    now: SystemTime,
) -> Result<StoredCredential, PresentToError> {
    let stored = vault::storage::get(state.vault_ks, credential_id)
        .await?
        .filter(|c| {
            c.is_active()
                && vault::query::caller_may_access_custody(
                    &auth.act_scope(),
                    c.context_id.as_deref(),
                )
                && c.subject_did.as_deref() == Some(subject)
                && matches!(
                    c.format,
                    CredentialFormat::SdJwtVc | CredentialFormat::EddsaJcs2022
                )
                && presentable_now(c, now)
        })
        .ok_or(PresentToError::NotFound)?;
    Ok(stored)
}

/// Present `credential_id` to `audience`, bound to `nonce`, disclosing the least the
/// credential can: the claims every presentation of it carries, and none it could withhold.
/// A membership presentation (`vtc/elections/tickets/issue/0.3`, `vtc/elections/show/0.6`) is
/// checked by its issuer, subject, proof, validity and status, never by a claim, so nothing
/// selectively disclosable is disclosed. Recorded as a disclosure under `purpose` exactly as
/// [`present_to_audience`] records one.
///
/// # Errors
/// As [`present_to_audience`].
pub async fn present_least(
    state: &PresentDeps<'_>,
    auth: &AuthClaims,
    credential_id: &str,
    audience: &str,
    nonce: &str,
    purpose: &str,
    now: SystemTime,
) -> Result<PresentedTo, PresentToError> {
    let stored = vault::storage::get(state.vault_ks, credential_id)
        .await?
        .ok_or(PresentToError::NotFound)?;
    let claims: Vec<String> = subject_claims(&stored)
        .map_err(|_| PresentToError::FormatUnsupported)?
        .always
        .into_iter()
        .collect();
    // A credential that says nothing of its subject but who they are discloses exactly that;
    // the consent record names it, as a record of a disclosure names what it discloses.
    let subject_only = claims.is_empty();
    let claims = if subject_only {
        vec!["id".to_string()]
    } else {
        claims
    };
    present_named(
        state,
        auth,
        credential_id,
        audience,
        nonce,
        &claims,
        Some(purpose),
        now,
        subject_only,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Guard for the matchable ⇒ presentable invariant (P0.11). Every
    /// format `dcql_format` admits MUST have a real `present_single` arm;
    /// otherwise a held credential matches a verifier's DCQL query and
    /// then fails in `present_single`'s catch-all, which bails the whole
    /// `vp_token`. This test fails if anyone adds a format to
    /// `dcql_format` without also wiring it into `present_single` (the
    /// presentable set below mirrors `present_single`'s real arms).
    #[test]
    fn formats_admitted_for_dcql_are_all_presentable() {
        let all = [
            CredentialFormat::SdJwtVc,
            CredentialFormat::EddsaJcs2022,
            CredentialFormat::Bbs2023,
            CredentialFormat::Zkp,
            CredentialFormat::MsoMdoc,
            CredentialFormat::Other("vendor-thing".into()),
        ];
        // The set the present path can actually render today. `MsoMdoc` is
        // rendered by `present_mdoc` rather than `present_single`, and only
        // when an OID4VP session is present — which `match_held` enforces by
        // refusing to make it a candidate otherwise, so the two sets still
        // coincide at the point that matters.
        fn present_single_can_render(f: &CredentialFormat) -> bool {
            matches!(
                f,
                CredentialFormat::SdJwtVc
                    | CredentialFormat::EddsaJcs2022
                    | CredentialFormat::MsoMdoc
            )
        }
        for f in &all {
            if dcql_format(f).is_some() {
                assert!(
                    present_single_can_render(f),
                    "dcql_format admits {f:?} but present_single cannot render it — \
                     this matches-then-fails the entire vp_token"
                );
            }
        }
    }

    use affinidi_sd_jwt::error::SdJwtError;
    use affinidi_sd_jwt::signer::JwtSigner;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signature, Signer, SigningKey};
    use serde_json::json;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    fn fresh_vault() -> (tempfile::TempDir, Store, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::VAULT).unwrap();
        (dir, store, ks)
    }

    /// A contexts keyspace for present_query tests. Holds only `acme`, the
    /// context `holder_fixture`'s holder key is recorded under, with the base
    /// that key's path lies in. Key custody refuses to derive a key whose
    /// context does not exist or does not contain its path. The credentials
    /// themselves are unscoped (context_id = None), so the context-policy
    /// guardrail is a no-op.
    async fn fresh_contexts() -> (tempfile::TempDir, Store, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        crate::contexts::store_context(
            &ks,
            &crate::contexts::ContextRecord {
                id: "acme".into(),
                name: "Acme".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/0'".into(),
                index: 0,
                created_at: crate::clock::now(),
                updated_at: crate::clock::now(),
                context_policy: None,
            },
        )
        .await
        .unwrap();
        (dir, store, ks)
    }

    fn fresh_audit() -> (tempfile::TempDir, Store, vta_audit::SharedAuditSink) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let sink =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());
        (dir, store, sink)
    }

    /// Resource-bound present guardrail: a credential whose owning context
    /// forbids the verifier is excluded from the presentation (here it is the
    /// only match, so the result is `NotFound`, with the same reason as
    /// nothing matching at all); a verifier the context permits
    /// presents normally. Applies even though the caller is super-admin.
    #[tokio::test]
    async fn present_query_excludes_credentials_their_context_forbids_the_verifier() {
        use crate::acl::Role;

        let (_dir, vault, keys_ks, engine, _subject) = holder_fixture().await;
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();

        // holder_fixture stores exactly one membership credential (unscoped).
        // Bind it to context "staff", whose policy permits only a *different*
        // verifier.
        let existing = match_vault(&vault, &membership_query().dcql_query, None)
            .await
            .unwrap();
        assert_eq!(existing.len(), 1, "fixture stores exactly one credential");
        let mut stored = crate::vault::storage::get(&vault, &existing[0].credential_id)
            .await
            .unwrap()
            .unwrap();
        stored.context_id = Some("staff".into());
        crate::vault::storage::put(&vault, &stored).await.unwrap();
        crate::contexts::store_context(
            &contexts_ks,
            &crate::contexts::ContextRecord {
                id: "staff".into(),
                name: "Staff".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/7'".into(),
                index: 7,
                created_at: crate::clock::now(),
                updated_at: crate::clock::now(),
                context_policy: Some(vta_sdk::context_policy::ContextPolicy {
                    trusted_verifiers: Some(
                        ["did:web:approved.example".to_string()]
                            .into_iter()
                            .collect(),
                    ),
                    ..vta_sdk::context_policy::ContextPolicy::unrestricted()
                }),
            },
        )
        .await
        .unwrap();

        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(), // super-admin — still governed
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let query = membership_query();
        let now = crate::clock::now();

        // Forbidden verifier → the only match is excluded → NotFound.
        let forbidden = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            "did:web:stranger.example",
            &ConsentPolicy::trusting(["did:web:stranger.example"]),
            None,
            now,
        )
        .await;
        assert!(
            matches!(&forbidden, Err(AppError::NotFound(m)) if m == NO_PRESENTABLE_MATCH),
            "context policy must exclude the forbidden verifier, got {forbidden:?}"
        );

        // Verifier the context permits (and globally trusted) → presented.
        let approved = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            "did:web:approved.example",
            &ConsentPolicy::trusting(["did:web:approved.example"]),
            None,
            now,
        )
        .await
        .expect("approved verifier presents");
        assert!(matches!(approved, PresentOutcome::Presented(_)));
    }

    /// A minimal Ed25519 issuer whose DID is the `did:key` for its key.
    struct EddsaSigner {
        key: SigningKey,
        kid: String,
    }
    impl JwtSigner for EddsaSigner {
        fn algorithm(&self) -> &str {
            "EdDSA"
        }
        fn key_id(&self) -> Option<&str> {
            Some(&self.kid)
        }
        fn sign_jwt(&self, header: &Value, payload: &Value) -> Result<String, SdJwtError> {
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_string(header)?.as_bytes());
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_string(payload)?.as_bytes());
            let input = format!("{h}.{p}");
            let sig: Signature = self.key.sign(input.as_bytes());
            Ok(format!(
                "{input}.{}",
                URL_SAFE_NO_PAD.encode(sig.to_bytes())
            ))
        }
    }

    /// Build an `IssueBody` from JSON (avoids depending on the openid4vci crate
    /// in the test — the handler-side serde is what production exercises anyway).
    fn issue_body(credential: Value, sealed: Option<String>) -> IssueBody {
        let mut obj = serde_json::Map::new();
        match sealed {
            Some(s) => {
                obj.insert("sealed".into(), json!(s));
            }
            None => {
                obj.insert(
                    "credential_response".into(),
                    json!({ "credential": credential }),
                );
            }
        }
        serde_json::from_value(Value::Object(obj)).expect("build IssueBody")
    }

    #[tokio::test]
    async fn stores_an_issued_sd_jwt_vc() {
        let (_dir, _store, vault) = fresh_vault();

        // Mint a real SD-JWT-VC from a did:key issuer.
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(signing.verifying_key().as_bytes());
        let signer = EddsaSigner {
            key: signing,
            kid: format!("{did}#key-0"),
        };
        // The subject is a real did:key (the mint binds it as `cnf`).
        let subject = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            SigningKey::from_bytes(&[5u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: "https://openvtc.org/credentials/MembershipCredential",
                issuer_did: &did,
                subject_did: &subject,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &signer,
        )
        .expect("mint SD-JWT-VC");

        let body = issue_body(Value::String(compact), None);
        let cred = receive_issued_credential(
            &vault,
            &body,
            None,
            Some("thread-1".into()),
            crate::clock::now(),
        )
        .await
        .expect("receive issued SD-JWT-VC");
        assert_eq!(cred.format, CredentialFormat::SdJwtVc);
        assert_eq!(cred.subject_did.as_deref(), Some(subject.as_str()));
        assert!(
            crate::vault::storage::get(&vault, &cred.id)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn refuses_a_sealed_bundle_on_the_plaintext_path() {
        let (_dir, _store, vault) = fresh_vault();
        // The plaintext receive path now redirects a `sealed` bundle to the
        // dedicated opener rather than claiming it is unimplemented.
        let body = issue_body(Value::Null, Some("-----BEGIN VTA SEALED-----…".into()));
        let err = receive_issued_credential(&vault, &body, None, None, crate::clock::now())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("receive_sealed_issued_credential")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn seal_then_receive_an_issued_credential_round_trips() {
        use vta_sdk::sealed_transfer::{
            AssertionProof, InMemoryNonceStore, ProducerAssertion, ed25519_seed_to_x25519_secret,
        };

        let (_dir, _store, vault) = fresh_vault();

        // Issuer mints an SD-JWT-VC bound to the holder's did:key (seed [5;32]).
        let holder_seed = [5u8; 32];
        let holder_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            &SigningKey::from_bytes(&holder_seed)
                .verifying_key()
                .to_bytes(),
        );
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
        let issuer_signer = EddsaSigner {
            key: issuer,
            kid: format!("{issuer_did}#key-0"),
        };
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: MEMBERSHIP_VCT,
                issuer_did: &issuer_did,
                subject_did: &holder_did,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &issuer_signer,
        )
        .unwrap();

        // Issuer seals it to the holder (PinnedOnly + out-of-band digest).
        let nonce_store = InMemoryNonceStore::new();
        let producer = ProducerAssertion {
            producer_did: issuer_did.clone(),
            proof: AssertionProof::PinnedOnly,
        };
        let (armored, digest) = seal_issued_credential(
            &holder_did,
            Value::String(compact),
            &issuer_did,
            Some("Acme membership".into()),
            [7u8; 16],
            producer,
            &nonce_store,
        )
        .await
        .expect("seal issued credential");

        // Holder opens it with its X25519 derivation + the OOB digest pin.
        let holder_x = ed25519_seed_to_x25519_secret(&holder_seed);
        let stored = receive_sealed_issued_credential(
            &vault,
            &armored,
            &holder_x,
            Some(&digest),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .expect("receive sealed issued credential");

        assert_eq!(stored.format, CredentialFormat::SdJwtVc);
        assert_eq!(stored.subject_did.as_deref(), Some(holder_did.as_str()));
        // Provenance defaults to the sealed issuer DID.
        assert_eq!(stored.source.as_deref(), Some(issuer_did.as_str()));

        // A wrong out-of-band digest is rejected (no TOFU).
        let bad = receive_sealed_issued_credential(
            &vault,
            &armored,
            &holder_x,
            Some("deadbeef"),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert!(matches!(bad, AppError::Validation(_)), "{bad:?}");
    }

    #[tokio::test]
    async fn refuses_a_di_vc_from_a_did_web_issuer_without_a_resolver() {
        let (_dir, _store, vault) = fresh_vault();
        // A DI VC from a did:web issuer whose proof key is under the issuer DID
        // (binding holds), but no DID resolver is configured → graceful refusal.
        let vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": "did:web:issuer.example",
            "credentialSubject": { "id": "did:key:zMember" },
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": "2026-01-01T00:00:00Z",
                "verificationMethod": "did:web:issuer.example#key-0",
                "proofPurpose": "assertionMethod",
                "proofValue": "z2V1p3vLnQ8kZ9YbW3xJ5tR7mN4qS6dF8gH1jK2lM3nP"
            }
        });
        let err = receive_issued_credential(
            &vault,
            &issue_body(vc, None),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("DID resolver")),
            "expected a resolver-not-configured error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn refuses_a_di_vc_whose_signing_key_is_outside_the_issuer() {
        let (_dir, _store, vault) = fresh_vault();
        // Issuer-spoofing attempt: the credential claims `issuer` A but the proof
        // is signed by a key under a *different* DID B. Must be refused before any
        // resolution — the signing key has to belong to the stated issuer.
        let vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": "did:web:issuer.example",
            "credentialSubject": { "id": "did:key:zMember" },
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "verificationMethod": "did:web:attacker.example#key-0"
            }
        });
        let err = receive_issued_credential(
            &vault,
            &issue_body(vc, None),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("not under the credential issuer")),
            "expected an issuer-binding rejection, got {err:?}"
        );
    }

    #[tokio::test]
    async fn receives_a_di_vc_from_a_did_key_issuer() {
        use affinidi_data_integrity::{
            DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite,
        };
        use affinidi_secrets_resolver::secrets::Secret;

        let (_dir, _store, vault) = fresh_vault();

        // A real eddsa-jcs-2022 VC from a did:key issuer: the proof key is the
        // issuer DID itself, so the issuer-binding holds and resolution is local.
        let seed = [3u8; 32];
        let issuer_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            &SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        );
        let vm = format!(
            "{issuer_did}#{}",
            issuer_did.strip_prefix("did:key:").unwrap()
        );
        let secret = Secret::generate_ed25519(Some(&vm), Some(&seed));

        let mut vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": issuer_did,
            "validFrom": "2020-01-01T00:00:00Z",
            "credentialSubject": { "id": "did:key:zMember", "givenName": "Alice" }
        });
        let proof = DataIntegrityProof::sign(
            &vc,
            &secret,
            SignOptions::new()
                .with_proof_purpose("assertionMethod")
                .with_cryptosuite(CryptoSuite::EddsaJcs2022),
        )
        .await
        .expect("sign DI VC");
        vc["proof"] = serde_json::to_value(&proof).unwrap();

        // No resolver needed — did:key resolves locally.
        let cred = receive_issued_credential(
            &vault,
            &issue_body(vc, None),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .expect("receive did:key DI VC");
        assert_eq!(cred.format, CredentialFormat::EddsaJcs2022);
        assert_eq!(cred.issuer_did.as_deref(), Some(issuer_did.as_str()));
    }

    #[cfg(feature = "bbs")]
    #[tokio::test]
    async fn receives_a_bbs_vc_from_a_did_key_issuer() {
        use affinidi_bbs as bbs;
        use affinidi_data_integrity::bbs_2023_transform::sign_base_document;

        let (_dir, _store, vault) = fresh_vault();

        // A real bbs-2023 base-proof VC from a did:key (G2) issuer — the issuer
        // DID is the key, so the issuer-binding holds and resolution is local.
        let sk = bbs::keygen(b"ops-bbs-issuer-key-material-32by", b"").unwrap();
        let pk = bbs::sk_to_pk(&sk);
        let issuer_did = affinidi_crypto::bls12381::g2_pub_to_did_key(&pk.to_bytes());
        let vc = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://www.w3.org/ns/credentials/examples/v2"
            ],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": issuer_did,
            "validFrom": "2020-01-01T00:00:00Z",
            "credentialSubject": { "id": "did:key:zMember", "givenName": "Alice" }
        });
        let mandatory = ["/@context", "/type", "/issuer", "/credentialSubject/id"];
        let signed = sign_base_document(
            &vc,
            &mandatory,
            &format!("{issuer_did}#{}", issuer_did.trim_start_matches("did:key:")),
            "2020-01-01T00:00:00Z",
            &sk,
            &pk,
            b"ops-bbs-test-hmac-key-32-bytes!!",
        )
        .unwrap();

        // No resolver needed — the did:key G2 issuer resolves locally.
        let cred = receive_issued_credential(
            &vault,
            &issue_body(signed, None),
            None,
            None,
            crate::clock::now(),
        )
        .await
        .expect("receive did:key BBS VC over the issue path");
        assert_eq!(cred.format, CredentialFormat::Bbs2023);
        assert_eq!(cred.issuer_did.as_deref(), Some(issuer_did.as_str()));
    }

    #[tokio::test]
    async fn refuses_an_empty_issue() {
        let (_dir, _store, vault) = fresh_vault();
        let empty = IssueBody {
            credential_response: None,
            sealed: None,
        };
        let err = receive_issued_credential(&vault, &empty, None, None, crate::clock::now())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    // ── DCQL match (task 3.5) ──

    const MEMBERSHIP_VCT: &str = "https://openvtc.org/credentials/MembershipCredential";

    /// Mint a real SD-JWT-VC and store it in `vault`, returning the
    /// `StoredCredential` (the holder's vault entry).
    async fn mint_and_store(vault: &KeyspaceHandle) -> StoredCredential {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(signing.verifying_key().as_bytes());
        let signer = EddsaSigner {
            key: signing,
            kid: format!("{did}#key-0"),
        };
        let subject = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            SigningKey::from_bytes(&[5u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: MEMBERSHIP_VCT,
                issuer_did: &did,
                subject_did: &subject,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &signer,
        )
        .expect("mint SD-JWT-VC");
        let body = issue_body(Value::String(compact), None);
        let cred = receive_issued_credential(
            vault,
            &body,
            None,
            Some(vta_vault::model::DEPOSIT_SOURCE.to_string()),
            crate::clock::now(),
        )
        .await
        .expect("receive");
        crate::vault::storage::get(vault, &cred.id)
            .await
            .unwrap()
            .expect("stored")
    }

    #[tokio::test]
    async fn matches_a_held_sd_jwt_vc_by_vct_and_discloses_the_named_claim() {
        let (_dir, _store, vault) = fresh_vault();
        let stored = mint_and_store(&vault).await;

        let query = DcqlQuery::from_json(&json!({
            "credentials": [{
                "id": "membership",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [MEMBERSHIP_VCT] },
                "claims": [{ "path": ["givenName"] }]
            }]
        }))
        .unwrap();

        let matches = match_held(&query, std::slice::from_ref(&stored), true).expect("match");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].credential_query_id, "membership");
        assert_eq!(matches[0].credential_id, stored.id);
        assert_eq!(
            matches[0].disclosed_paths,
            vec![vec!["givenName".to_string()]]
        );
    }

    #[tokio::test]
    async fn does_not_match_a_different_vct() {
        let (_dir, _store, vault) = fresh_vault();
        let stored = mint_and_store(&vault).await;

        let query = DcqlQuery::from_json(&json!({
            "credentials": [{
                "id": "x",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["https://example.org/Other"] }
            }]
        }))
        .unwrap();

        assert!(match_held(&query, &[stored], true).unwrap().is_empty());
    }

    #[tokio::test]
    async fn skips_not_yet_presentable_formats_without_erroring() {
        let (_dir, _store, vault) = fresh_vault();
        let mut zkp = mint_and_store(&vault).await;
        // A ZKP credential isn't presentable via DCQL yet — it must be skipped,
        // not error the whole match.
        zkp.format = CredentialFormat::Zkp;

        let query = DcqlQuery::from_json(&json!({
            "credentials": [{
                "id": "membership",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [MEMBERSHIP_VCT] }
            }]
        }))
        .unwrap();

        // Skipped → no candidates → no match, but Ok (not Err).
        assert!(match_held(&query, &[zkp], true).unwrap().is_empty());
    }

    #[tokio::test]
    async fn match_vault_gathers_via_the_type_index_and_matches() {
        let (_dir, _store, vault) = fresh_vault();
        let stored = mint_and_store(&vault).await;

        let query = DcqlQuery::from_json(&json!({
            "credentials": [{
                "id": "membership",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [MEMBERSHIP_VCT] },
                "claims": [{ "path": ["givenName"] }]
            }]
        }))
        .unwrap();

        let matches = match_vault(&vault, &query, None)
            .await
            .expect("match vault");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].credential_id, stored.id);
        assert_eq!(
            matches[0].disclosed_paths,
            vec![vec!["givenName".to_string()]]
        );
    }

    #[tokio::test]
    async fn match_vault_is_empty_without_a_type_discriminator() {
        let (_dir, _store, vault) = fresh_vault();
        let _stored = mint_and_store(&vault).await;

        // No `meta` → no targeted index search → no candidates (the vault has no
        // enumeration primitive, so the holder doesn't blind-scan its wallet).
        let query = DcqlQuery::from_json(&json!({
            "credentials": [{ "id": "x", "format": "dc+sd-jwt" }]
        }))
        .unwrap();

        assert!(match_vault(&vault, &query, None).await.unwrap().is_empty());
    }

    // ── present_for_query (task 3.5c) ──

    /// Holder key material for the credential `mint_and_store` binds (subject
    /// seed `[5;32]`): the SD-JWT-VC kb-jwt signer + the consent-record signing
    /// secret, both over the subject's `did:key`.
    fn subject_holder() -> (
        String,
        EddsaSigner,
        affinidi_secrets_resolver::secrets::Secret,
    ) {
        let seed = [5u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(signing.verifying_key().as_bytes());
        let vm = format!("{did}#{}", did.strip_prefix("did:key:").unwrap());
        let kb_signer = EddsaSigner {
            key: SigningKey::from_bytes(&seed),
            kid: vm.clone(),
        };
        let mut consent_key =
            affinidi_secrets_resolver::secrets::Secret::generate_ed25519(Some(&vm), Some(&seed));
        consent_key.id = vm;
        (did, kb_signer, consent_key)
    }

    #[tokio::test]
    async fn present_single_builds_a_consent_gated_selective_vp() {
        use crate::vault::consent::{ConsentGrant, create as create_consent};

        let (_dir, _store, vault) = fresh_vault();
        let stored = mint_and_store(&vault).await; // subject did:key[5], givenName disclosable
        let (subject_did, kb_signer, consent_key) = subject_holder();
        let verifier = "did:web:acme-verifier.example";
        let now = crate::clock::now();

        // Consent to disclose givenName to this verifier for this credential.
        let rec = create_consent(
            &vault,
            &ConsentGrant {
                holder: vta_vault::consent::HolderIdentity::Subject(&subject_did),
                credential_id: &stored.id,
                verifier_did: verifier,
                purpose: "join the Acme community",
                claims: vec!["givenName".into()],
                valid_until: now + std::time::Duration::from_secs(3600),
            },
            &consent_key,
        )
        .await
        .expect("create consent");

        let presentation = present_single(
            &vault,
            &stored,
            &rec.identifier,
            &kb_signer,
            &consent_key,
            "verifier-nonce-1",
            verifier,
            crate::clock::unix_secs(now) as u64,
            None,
            now,
        )
        .await
        .expect("present single");

        // An SD-JWT-VC presentation: a compact string disclosing exactly
        // givenName + a mandatory kb-jwt.
        let token = presentation.as_str().expect("compact-string presentation");
        let parsed =
            affinidi_sd_jwt::SdJwt::parse(token, &affinidi_sd_jwt::hasher::Sha256Hasher).unwrap();
        assert_eq!(parsed.disclosures.len(), 1);
        assert_eq!(
            parsed.disclosures[0].claim_name.as_deref(),
            Some("givenName")
        );
        assert!(
            parsed.kb_jwt.is_some(),
            "mandatory holder kb-jwt must be present"
        );
    }

    /// Store a plain W3C-DI VC (`EddsaJcs2022`) bound to `subject_did`, indexed
    /// under `MembershipCredential` so a `type_values` DCQL query gathers it.
    async fn store_di_membership(vault: &KeyspaceHandle, id: &str, subject_did: &str) {
        let vc = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "MembershipCredential"],
            "issuer": "did:web:issuer.example",
            "credentialSubject": { "id": subject_did, "givenName": "Alice" },
        });
        let cred = crate::vault::model::StoredCredential {
            id: id.to_string(),
            format: CredentialFormat::EddsaJcs2022,
            types: vec!["MembershipCredential".into()],
            schema_id: None,
            community_did: None,
            context_id: None,
            subject_did: Some(subject_did.to_string()),
            issuer_did: Some("did:web:issuer.example".into()),
            purpose: None,
            status: crate::vault::model::CredentialStatus::Valid,
            valid_from: None,
            valid_until: None,
            received_at: "2026-01-01T00:00:00Z".into(),
            source: None,
            accepted: false,
            tags: Default::default(),
            body: serde_json::to_vec(&vc).unwrap(),
            lifecycle: vti_common::vault::VaultStatus::Active,
            archived_at: None,
            deleted_at: None,
            grace_until: None,
        };
        crate::vault::storage::put(vault, &cred)
            .await
            .expect("put DI VC");
    }

    #[tokio::test]
    async fn present_single_presents_a_w3c_di_vc_as_a_json_vp() {
        use crate::vault::consent::{ConsentGrant, create as create_consent};

        let (_dir, _store, vault) = fresh_vault();
        let (subject_did, kb_signer, holder_secret) = subject_holder();
        let verifier = "did:web:acme-verifier.example";
        let now = crate::clock::now();

        store_di_membership(&vault, "di-membership", &subject_did).await;
        let stored = crate::vault::storage::get(&vault, "di-membership")
            .await
            .unwrap()
            .expect("stored DI VC");

        // Plain DI cannot redact, so consent must cover the whole subject.
        let rec = create_consent(
            &vault,
            &ConsentGrant {
                holder: vta_vault::consent::HolderIdentity::Subject(&subject_did),
                credential_id: "di-membership",
                verifier_did: verifier,
                purpose: "join the Acme community",
                claims: vec!["givenName".into()],
                valid_until: now + std::time::Duration::from_secs(3600),
            },
            &holder_secret,
        )
        .await
        .expect("create consent");

        // The kb-jwt signer is unused on the DI arm — pass the subject's anyway.
        let presentation = present_single(
            &vault,
            &stored,
            &rec.identifier,
            &kb_signer,
            &holder_secret,
            "verifier-nonce-di",
            verifier,
            crate::clock::unix_secs(now) as u64,
            None,
            now,
        )
        .await
        .expect("present DI single");

        // A DI presentation is a JSON VP object (not a compact string), holder-bound.
        let vp = presentation.as_object().expect("JSON-object presentation");
        assert_eq!(vp["type"][0], "VerifiablePresentation");
        assert_eq!(vp["holder"], subject_did);
        assert_eq!(vp["nonce"], "verifier-nonce-di");
        assert_eq!(vp["domain"], verifier);
        assert_eq!(
            vp["verifiableCredential"][0]["credentialSubject"]["givenName"],
            "Alice"
        );
        assert!(vp.contains_key("proof"), "holder VP proof must be present");
    }

    // ── present_query: consent policy + multi-credential vp_token ──

    fn membership_query() -> QueryBody {
        QueryBody {
            oid4vp_session: None,
            dcql_query: DcqlQuery::from_json(&json!({
                "credentials": [{
                    "id": "membership",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": [MEMBERSHIP_VCT] },
                    "claims": [{ "path": ["givenName"] }]
                }]
            }))
            .unwrap(),
            nonce: "verifier-nonce-1".into(),
            purpose: "join the Acme community".into(),
        }
    }

    // ── present_query: the full holder query→present path ──

    #[tokio::test]
    async fn present_query_runs_the_full_holder_present_path() {
        use crate::acl::Role;
        use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};
        use vti_common::slip10::{DerivationPath, ExtendedSigningKey};

        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let vault = store.keyspace(crate::keyspaces::VAULT).unwrap();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();

        // The holder subject key is a VTA-derived key (context `acme`).
        let seed = vec![42u8; 64];
        let engine = Arc::new(crate::keys::engine::KeyEngine::new(Arc::new(
            crate::test_support::TestSeedStore(seed.clone()),
        )));
        let path = "m/26'/2'/0'/0'";
        let bip32 = ExtendedSigningKey::from_seed(&seed).unwrap();
        let derived = bip32
            .derive(&path.parse::<DerivationPath>().unwrap())
            .unwrap();
        let subject_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            derived.signing_key.verifying_key().as_bytes(),
        );
        let multibase = subject_did.strip_prefix("did:key:").unwrap();
        let key_id = format!("{subject_did}#{multibase}");
        keys_ks
            .insert(
                crate::keys::store_key(&key_id),
                &KeyRecord {
                    owner: None,
                    owner_handle: None,
                    exportable: None,
                    key_id: key_id.clone(),
                    derivation_path: path.into(),
                    key_type: KeyType::Ed25519,
                    status: KeyStatus::Active,
                    public_key: multibase.into(),
                    label: None,
                    context_id: Some("acme".into()),
                    seed_id: None,
                    origin: KeyOrigin::Derived,
                    purpose: None,
                    created_at: crate::clock::now(),
                    updated_at: crate::clock::now(),
                },
            )
            .await
            .unwrap();

        // Mint + store an SD-JWT-VC bound to that subject (cnf = its key).
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
        let issuer_signer = EddsaSigner {
            key: issuer,
            kid: format!("{issuer_did}#key-0"),
        };
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: MEMBERSHIP_VCT,
                issuer_did: &issuer_did,
                subject_did: &subject_did,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &issuer_signer,
        )
        .unwrap();
        let cred = receive_issued_credential(
            &vault,
            &issue_body(Value::String(compact), None),
            None,
            Some(vta_vault::model::DEPOSIT_SOURCE.to_string()),
            crate::clock::now(),
        )
        .await
        .unwrap();
        assert_eq!(cred.subject_did.as_deref(), Some(subject_did.as_str()));

        let verifier = "did:web:acme-verifier.example";
        let now = crate::clock::now();
        // The VTA acts on its own behalf (super-admin over its own contexts).
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let query = membership_query();

        // Trusted verifier → present, end to end (key resolved + kb-jwt signed).
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let outcome = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            verifier,
            &ConsentPolicy::trusting([verifier]),
            None,
            now,
        )
        .await
        .expect("present_query");
        match outcome {
            PresentOutcome::Presented(body) => {
                // OID4VP DCQL vp_token: a map keyed by credential-query id.
                let token = body.vp_token["membership"]
                    .as_str()
                    .expect("compact vp_token under the query id");
                let parsed =
                    affinidi_sd_jwt::SdJwt::parse(token, &affinidi_sd_jwt::hasher::Sha256Hasher)
                        .unwrap();
                assert_eq!(parsed.disclosures.len(), 1);
                assert!(parsed.kb_jwt.is_some(), "holder kb-jwt must be present");
            }
            other => panic!("expected Presented, got {other:?}"),
        }

        // Untrusted verifier → deferral.
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let deferred = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            "did:web:stranger.example",
            &ConsentPolicy::default(),
            None,
            now,
        )
        .await
        .unwrap();
        assert!(matches!(deferred, PresentOutcome::ConsentRequired { .. }));
    }

    #[tokio::test]
    async fn present_query_presents_multiple_credentials_in_one_token() {
        use crate::acl::Role;

        const INVITATION_VCT: &str = "https://openvtc.org/credentials/InvitationCredential";

        // The fixture stores a MembershipCredential bound to `subject_did`; add a
        // second SD-JWT-VC of a different type bound to the same holder subject.
        let (_dir, vault, keys_ks, engine, subject_did) = holder_fixture().await;
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
        let issuer_signer = EddsaSigner {
            key: issuer,
            kid: format!("{issuer_did}#key-0"),
        };
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: INVITATION_VCT,
                issuer_did: &issuer_did,
                subject_did: &subject_did,
                claims: &json!({ "community": "Acme" }),
                disclosable: &["community"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &issuer_signer,
        )
        .unwrap();
        receive_issued_credential(
            &vault,
            &issue_body(Value::String(compact), None),
            None,
            Some(vta_vault::model::DEPOSIT_SOURCE.to_string()),
            crate::clock::now(),
        )
        .await
        .unwrap();

        let verifier = "did:web:acme-verifier.example";
        let now = crate::clock::now();
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };

        // A single query asking for BOTH credentials (the join shape: membership
        // + the invitation/evidence).
        let query = QueryBody {
            oid4vp_session: None,
            dcql_query: DcqlQuery::from_json(&json!({
                "credentials": [
                    {
                        "id": "membership",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": [MEMBERSHIP_VCT] },
                        "claims": [{ "path": ["givenName"] }]
                    },
                    {
                        "id": "invitation",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": [INVITATION_VCT] },
                        "claims": [{ "path": ["community"] }]
                    }
                ]
            }))
            .unwrap(),
            nonce: "verifier-nonce-multi".into(),
            purpose: "join the Acme community".into(),
        };

        let (_cd, _cs, contexts_ks) = fresh_contexts().await;

        let (_ad, _as, audit) = fresh_audit();
        let outcome = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            verifier,
            &ConsentPolicy::trusting([verifier]),
            None,
            now,
        )
        .await
        .expect("present_query");

        let body = match outcome {
            PresentOutcome::Presented(b) => b,
            other => panic!("expected Presented, got {other:?}"),
        };
        // The OID4VP DCQL vp_token carries BOTH presentations, keyed by query id.
        let vp = body.vp_token.as_object().expect("vp_token object");
        assert_eq!(vp.len(), 2, "both credential queries are presented");
        for (id, claim) in [("membership", "givenName"), ("invitation", "community")] {
            let token = vp[id].as_str().expect("compact presentation under id");
            let parsed =
                affinidi_sd_jwt::SdJwt::parse(token, &affinidi_sd_jwt::hasher::Sha256Hasher)
                    .unwrap();
            assert_eq!(parsed.disclosures.len(), 1);
            assert_eq!(parsed.disclosures[0].claim_name.as_deref(), Some(claim));
            assert!(parsed.kb_jwt.is_some(), "holder kb-jwt must be present");
        }
    }

    // ── deferred approval store (task 3.5d, the defer half) ──

    /// Full holder fixture: a VTA-derived subject key (context `acme`) registered
    /// in `keys_ks` + an SD-JWT-VC bound to it stored in the vault. Returns the
    /// pieces `present_query` / `approve_pending_presentation` need.
    async fn holder_fixture() -> (
        tempfile::TempDir,
        KeyspaceHandle,
        KeyspaceHandle,
        Arc<crate::keys::engine::KeyEngine>,
        String,
    ) {
        use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};
        use vti_common::slip10::{DerivationPath, ExtendedSigningKey};

        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let vault = store.keyspace(crate::keyspaces::VAULT).unwrap();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();

        let seed = vec![42u8; 64];
        let engine = Arc::new(crate::keys::engine::KeyEngine::new(Arc::new(
            crate::test_support::TestSeedStore(seed.clone()),
        )));
        let path = "m/26'/2'/0'/0'";
        let bip32 = ExtendedSigningKey::from_seed(&seed).unwrap();
        let derived = bip32
            .derive(&path.parse::<DerivationPath>().unwrap())
            .unwrap();
        let subject_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            derived.signing_key.verifying_key().as_bytes(),
        );
        let multibase = subject_did.strip_prefix("did:key:").unwrap();
        let key_id = format!("{subject_did}#{multibase}");
        keys_ks
            .insert(
                crate::keys::store_key(&key_id),
                &KeyRecord {
                    owner: None,
                    owner_handle: None,
                    exportable: None,
                    key_id: key_id.clone(),
                    derivation_path: path.into(),
                    key_type: KeyType::Ed25519,
                    status: KeyStatus::Active,
                    public_key: multibase.into(),
                    label: None,
                    context_id: Some("acme".into()),
                    seed_id: None,
                    origin: KeyOrigin::Derived,
                    purpose: None,
                    created_at: crate::clock::now(),
                    updated_at: crate::clock::now(),
                },
            )
            .await
            .unwrap();

        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
        let issuer_signer = EddsaSigner {
            key: issuer,
            kid: format!("{issuer_did}#key-0"),
        };
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: MEMBERSHIP_VCT,
                issuer_did: &issuer_did,
                subject_did: &subject_did,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &issuer_signer,
        )
        .unwrap();
        receive_issued_credential(
            &vault,
            &issue_body(Value::String(compact), None),
            None,
            Some(vta_vault::model::DEPOSIT_SOURCE.to_string()),
            crate::clock::now(),
        )
        .await
        .unwrap();

        (dir, vault, keys_ks, engine, subject_did)
    }

    #[tokio::test]
    async fn build_credential_request_for_offer_signs_a_keybinding_proof() {
        use crate::acl::Role;
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Verifier;
        use vti_common::slip10::{DerivationPath, ExtendedSigningKey};

        let (_dir, _vault, keys_ks, engine, subject_did) = holder_fixture().await;
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let now = crate::clock::now();

        let offer = affinidi_openid4vci::wallet::parse_credential_offer(
            r#"{
                "credential_issuer": "did:webvh:vtc.example",
                "credential_configuration_ids": ["https://openvtc.org/credentials/MembershipCredential"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "code-abc-123"
                    }
                }
            }"#,
        )
        .expect("parse offer");

        let request = build_credential_request_for_offer(
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &offer,
            &subject_did,
            now,
        )
        .await
        .expect("build credential request");

        let req = request.credential_request;
        assert_eq!(
            req.vct.as_deref(),
            Some("https://openvtc.org/credentials/MembershipCredential")
        );
        let proof = req.proof.expect("key-binding proof present");
        assert_eq!(proof.proof_type, "jwt");

        // Decode the openid4vci-proof+jwt and check its bindings.
        let parts: Vec<&str> = proof.jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWS");
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header["typ"], "openid4vci-proof+jwt");
        assert_eq!(header["alg"], "EdDSA");
        assert!(
            header["kid"].as_str().unwrap().starts_with(&subject_did),
            "kid names the holder"
        );
        assert_eq!(payload["iss"], subject_did);
        assert_eq!(payload["aud"], "did:webvh:vtc.example");
        assert_eq!(
            payload["nonce"], "code-abc-123",
            "bound to the pre-auth code"
        );

        // The signature verifies under the holder's ACL-gated derived key.
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = ed25519_dalek::Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
            .unwrap();
        let derived = ExtendedSigningKey::from_seed(&[42u8; 64])
            .unwrap()
            .derive(&"m/26'/2'/0'/0'".parse::<DerivationPath>().unwrap())
            .unwrap();
        // `ed25519-dalek-bip32` still pins ed25519-dalek 2, so re-make the key
        // as a workspace (v3) `SigningKey` via raw bytes before verifying —
        // `sig` above is a v3 `Signature` and the two versions are distinct
        // types.
        ed25519_dalek::SigningKey::from_bytes(derived.signing_key.as_bytes())
            .verifying_key()
            .verify(signing_input.as_bytes(), &sig)
            .expect("key-binding proof signature verifies under the holder key");
    }

    #[tokio::test]
    async fn build_credential_request_for_offer_refuses_an_offer_without_a_code() {
        use crate::acl::Role;

        let (_dir, _vault, keys_ks, engine, subject_did) = holder_fixture().await;
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        // No `grants` → no pre-authorized code.
        let offer = affinidi_openid4vci::wallet::parse_credential_offer(
            r#"{ "credential_issuer": "did:webvh:vtc.example", "credential_configuration_ids": ["x"] }"#,
        )
        .expect("parse offer");

        let err = build_credential_request_for_offer(
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &offer,
            &subject_did,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("pre-authorized")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn defer_then_approve_presents_and_deletes_on_terminal() {
        use crate::acl::Role;

        let (_dir, vault, keys_ks, engine, _subject) = holder_fixture().await;
        let verifier = "did:web:stranger.example";
        let now = crate::clock::now();
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let query = membership_query();

        // 1. Untrusted verifier defers → no presentation yet, but a pending record.
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let outcome = present_query(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &query,
            verifier,
            &ConsentPolicy::default(),
            None,
            now,
        )
        .await
        .expect("present_query");
        let (id, requested) = match outcome {
            PresentOutcome::ConsentRequired { requested, .. } => {
                assert_eq!(requested.len(), 1);
                assert_eq!(requested[0].credential_query_id, "membership");
                assert_eq!(requested[0].claims, vec!["givenName".to_string()]);
                let rec =
                    defer_presentation(&vault, "req-1", verifier, requested.clone(), &query, now)
                        .await
                        .expect("defer");
                assert_eq!(rec.status, pending::PendingStatus::Pending);
                (rec.id, requested)
            }
            other => panic!("expected ConsentRequired, got {other:?}"),
        };

        // It shows up on the holder's local approval surface.
        let list = pending::list(&vault).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id);
        assert_eq!(list[0].requested, requested);

        // 2. Out-of-band approval mints consent + re-presents.
        let present = approve_pending_presentation(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &id,
            None,
            now,
        )
        .await
        .expect("approve");
        // vp_token is the OID4VP DCQL map keyed by credential-query id.
        let token = present.vp_token["membership"]
            .as_str()
            .expect("compact vp_token under the query id");
        let parsed =
            affinidi_sd_jwt::SdJwt::parse(token, &affinidi_sd_jwt::hasher::Sha256Hasher).unwrap();
        assert_eq!(parsed.disclosures.len(), 1);
        assert!(parsed.kb_jwt.is_some(), "holder kb-jwt must be present");

        // Delete-on-terminal: the record is gone, and a second approval finds
        // nothing to approve.
        assert!(
            pending::get(&vault, &id).await.unwrap().is_none(),
            "approved record is deleted, not left as an Approved tombstone"
        );
        let twice = approve_pending_presentation(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &id,
            None,
            now,
        )
        .await
        .unwrap_err();
        assert!(matches!(twice, AppError::NotFound(_)), "{twice:?}");
    }

    #[tokio::test]
    async fn deny_deletes_on_terminal_and_blocks_approval() {
        use crate::acl::Role;

        let (_dir, vault, keys_ks, engine, _subject) = holder_fixture().await;
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let verifier = "did:web:stranger.example";
        let now = crate::clock::now();
        let query = membership_query();

        let requested = vec![RequestedCredential {
            credential_query_id: "membership".into(),
            credential_id: "urn:cred:1".into(),
            claims: vec!["givenName".into()],
            arrived_from: None,
        }];
        let id = defer_presentation(&vault, "req-2", verifier, requested, &query, now)
            .await
            .expect("defer")
            .id;

        // The returned record reflects the terminal status, but the row is gone.
        let denied = deny_pending_presentation(&vault, &id).await.expect("deny");
        assert_eq!(denied.status, pending::PendingStatus::Denied);
        assert!(
            pending::get(&vault, &id).await.unwrap().is_none(),
            "denied record is deleted, not left as a Denied tombstone"
        );

        // A denied (now-deleted) record cannot then be approved.
        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let err = approve_pending_presentation(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &id,
            None,
            now,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)), "{err:?}");
    }

    #[test]
    fn pending_presentations_keep_their_chrono_form() {
        let at = crate::clock::parse("2026-12-05T10:00:00Z").unwrap();
        let record = pending::PendingPresentation {
            id: "p".into(),
            verifier_did: "did:web:v.example".into(),
            requested: vec![],
            purpose: "membership".into(),
            query: membership_query(),
            status: pending::PendingStatus::Pending,
            created_at: at,
            expires_at: at,
        };
        let template = serde_json::to_string(&record)
            .unwrap()
            .replace("2026-12-05T10:00:00Z", "{T}");
        assert_eq!(template.matches("{T}").count(), 2, "{template}");
        crate::clock::assert_chrono_forms_round_trip::<pending::PendingPresentation>(&template);
    }

    #[tokio::test]
    async fn sweep_reclaims_terminal_and_stale_records_keeps_live() {
        let (_dir, vault, _keys_ks, _engine, _subject) = holder_fixture().await;
        let query = membership_query();
        let verifier = "did:web:stranger.example";
        let requested = || {
            vec![RequestedCredential {
                credential_query_id: "membership".into(),
                credential_id: "urn:cred:1".into(),
                claims: vec!["givenName".into()],
                arrived_from: None,
            }]
        };
        let now = crate::clock::now();

        // (1) Live pending (future expiry) — must survive the sweep.
        let live = defer_presentation(&vault, "live", verifier, requested(), &query, now)
            .await
            .expect("defer live");
        // (2) Terminal (denied) — must be reclaimed. Approve/deny now
        //     delete-on-terminal (P0.12b), so a terminal row only survives as a
        //     legacy/stuck record; seed one directly to exercise the sweeper's
        //     terminal-reclaim backstop.
        pending::put(
            &vault,
            &pending::PendingPresentation {
                id: "terminal".into(),
                verifier_did: verifier.into(),
                requested: requested(),
                purpose: query.purpose.clone(),
                query: query.clone(),
                status: pending::PendingStatus::Denied,
                created_at: now,
                expires_at: now + std::time::Duration::from_secs(24 * 3600),
            },
        )
        .await
        .expect("seed terminal");
        // (3) Stale pending (recorded 48h ago → past the 24h window) — reclaimed.
        defer_presentation(
            &vault,
            "stale",
            verifier,
            requested(),
            &query,
            now - std::time::Duration::from_secs(48 * 3600),
        )
        .await
        .expect("defer stale");

        let removed = pending::sweep(&vault, now).await.expect("sweep");
        assert_eq!(removed, 2, "terminal + stale records reclaimed");

        let remaining = pending::list(&vault).await.expect("list");
        assert_eq!(remaining.len(), 1, "only the live pending record survives");
        assert_eq!(remaining[0].id, live.id);

        // Idempotent: a second sweep with nothing terminal/stale removes nothing.
        assert_eq!(pending::sweep(&vault, now).await.expect("sweep2"), 0);
    }

    #[tokio::test]
    async fn approve_refuses_an_expired_deferral() {
        use crate::acl::Role;

        let (_dir, vault, keys_ks, engine, _subject) = holder_fixture().await;
        let (_cd, _cs, contexts_ks) = fresh_contexts().await;
        let (_ad, _as, audit) = fresh_audit();
        let query = membership_query();
        let created = crate::clock::now() - std::time::Duration::from_secs(48 * 3600);

        // A deferral recorded 48h ago — past the 24h window.
        let requested = vec![RequestedCredential {
            credential_query_id: "membership".into(),
            credential_id: "urn:cred:1".into(),
            claims: vec!["givenName".into()],
            arrived_from: None,
        }];
        let id = defer_presentation(
            &vault,
            "req-3",
            "did:web:stranger.example",
            requested,
            &query,
            created,
        )
        .await
        .expect("defer")
        .id;

        let auth = AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        };
        let err = approve_pending_presentation(
            &vault,
            &keys_ks,
            &contexts_ks,
            &engine,
            &audit,
            &auth,
            &id,
            None,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    /// A holder with one credential, and what an operator needs to decide on
    /// deferred queries for it.
    struct Deferrals {
        _dirs: Vec<tempfile::TempDir>,
        _stores: Vec<Store>,
        vault: KeyspaceHandle,
        keys_ks: KeyspaceHandle,
        contexts_ks: KeyspaceHandle,
        engine: std::sync::Arc<crate::keys::engine::KeyEngine>,
        audit: vta_audit::SharedAuditSink,
    }

    const ASKED: &str = "did:web:asked.example";
    const STRANGER: &str = "did:web:stranger.example";

    /// [`membership_query`] with a nonce of its own.
    fn query_with(nonce: &str) -> QueryBody {
        QueryBody {
            nonce: nonce.into(),
            ..membership_query()
        }
    }

    impl Deferrals {
        async fn new() -> Self {
            let (d1, vault, keys_ks, engine, _) = holder_fixture().await;
            let (d2, s2, contexts_ks) = fresh_contexts().await;
            let (d3, s3, audit) = fresh_audit();
            Self {
                _dirs: vec![d1, d2, d3],
                _stores: vec![s2, s3],
                vault,
                keys_ks,
                contexts_ks,
                engine,
                audit,
            }
        }

        fn operator() -> AuthClaims {
            AuthClaims {
                role: crate::acl::Role::Admin,
                ..crate::operations::internal_authority::claims_everywhere("internal:test")
            }
        }

        /// What `verifier`'s query would show the operator.
        async fn shown(&self, verifier: &str, query: &QueryBody) -> Vec<RequestedCredential> {
            match present_query(
                &self.vault,
                &self.keys_ks,
                &self.contexts_ks,
                &self.engine,
                &self.audit,
                &Self::operator(),
                query,
                verifier,
                &ConsentPolicy::default(),
                None,
                crate::clock::now(),
            )
            .await
            .unwrap()
            {
                PresentOutcome::ConsentRequired { requested, .. } => requested,
                other => panic!("{other:?}"),
            }
        }

        async fn defer(
            &self,
            verifier: &str,
            thread: &str,
            query: &QueryBody,
        ) -> Result<pending::PendingPresentation, AppError> {
            let requested = self.shown(verifier, query).await;
            defer_presentation(
                &self.vault,
                thread,
                verifier,
                requested,
                query,
                crate::clock::now(),
            )
            .await
        }

        async fn approve(&self, id: &str) -> Result<ApprovedPresentation, AppError> {
            approve_deferred_presentation(
                &self.vault,
                &self.keys_ks,
                &self.contexts_ks,
                &self.engine,
                &self.audit,
                &Self::operator(),
                id,
                None,
                crate::clock::now(),
            )
            .await
        }

        /// Hold another credential of the same holder, of type `vct`.
        async fn hold(&self, id: &str, vct: &str, context: Option<&str>) {
            let held = match_vault(&self.vault, &membership_query().dcql_query, None)
                .await
                .unwrap();
            let mut stored = crate::vault::storage::get(&self.vault, &held[0].credential_id)
                .await
                .unwrap()
                .unwrap();
            stored.id = id.into();
            stored.types = vec![vct.into()];
            stored.context_id = context.map(str::to_string);
            stored.body = membership_for(stored.subject_did.as_deref().unwrap(), vct, "Bob");
            crate::vault::storage::put(&self.vault, &stored)
                .await
                .unwrap();
        }
    }

    /// An SD-JWT-VC about `subject`, as an issuer sends it.
    fn membership_for(subject: &str, vct: &str, name: &str) -> Vec<u8> {
        let issuer = SigningKey::from_bytes(&[9u8; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(issuer.verifying_key().as_bytes());
        crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct,
                issuer_did: &issuer_did,
                subject_did: subject,
                claims: &json!({ "givenName": name }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &EddsaSigner {
                key: issuer,
                kid: format!("{issuer_did}#key-0"),
            },
        )
        .unwrap()
        .into_bytes()
    }

    /// The nonce and audience a presentation is bound to.
    fn bound_to(present: &PresentBody) -> (String, String) {
        let token = present.vp_token["membership"]
            .as_str()
            .expect("one presentation");
        let parsed =
            affinidi_sd_jwt::SdJwt::parse(token, &affinidi_sd_jwt::hasher::Sha256Hasher).unwrap();
        let kb = parsed.kb_jwt.expect("holder kb-jwt");
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(kb.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        (
            claims["nonce"].as_str().unwrap().into(),
            claims["aud"].as_str().unwrap().into(),
        )
    }

    // ── credentials that only arrived ──

    /// Another party's credential of the membership type about `subject`,
    /// `count` times, as `credential-exchange/issue` stores one.
    async fn arrive(vault: &KeyspaceHandle, subject: &str, count: usize) {
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(key.verifying_key().as_bytes());
        let signer = EddsaSigner {
            key,
            kid: format!("{did}#key-0"),
        };
        for _ in 0..count {
            let compact = crate::vault::mint::mint_sd_jwt_vc(
                &crate::vault::mint::MintRequest {
                    vct: MEMBERSHIP_VCT,
                    issuer_did: &did,
                    subject_did: subject,
                    claims: &json!({ "givenName": "Somebody else" }),
                    disclosable: &["givenName"],
                    iat: 1_700_000_000,
                    exp: Some(1_900_000_000),
                },
                &signer,
            )
            .unwrap();
            receive_issued_credential(
                vault,
                &issue_body(Value::String(compact), None),
                None,
                Some(did.clone()),
                crate::clock::now(),
            )
            .await
            .unwrap();
        }
    }

    /// A credential there is no room for is taken back, and nothing else: also
    /// not one with the same content from the same sender, nor an index row.
    #[tokio::test]
    async fn a_credential_not_kept_leaves_the_vault_as_it_was() {
        use crate::operations::accepted_credentials::{MAX_ARRIVED_PER_SENDER, keep_arrived};
        use crate::vault::{model::IndexField, storage};
        const HOLDER: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let sender = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            SigningKey::from_bytes(&[13u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        let (_dir, _store, vault) = fresh_vault();
        let rows = || vault.prefix_iter_raw(Vec::new());
        let from_sender = || storage::find_by_index(&vault, IndexField::ArrivedFrom, &sender);

        arrive(&vault, HOLDER, MAX_ARRIVED_PER_SENDER).await;
        let before = rows().await.unwrap();
        let held = from_sender().await.unwrap();
        assert_eq!(held.len(), MAX_ARRIVED_PER_SENDER);

        // The very credential that is held already, sent once more.
        let again = String::from_utf8(held[0].body.clone()).unwrap();
        receive_issued_credential(
            &vault,
            &issue_body(Value::String(again), None),
            None,
            Some(sender.clone()),
            crate::clock::now(),
        )
        .await
        .unwrap();
        let one_more = from_sender()
            .await
            .unwrap()
            .into_iter()
            .find(|c| held.iter().all(|h| h.id != c.id))
            .expect("it has an id of its own");
        assert_eq!(one_more.body, held[0].body, "the same content");
        assert!(rows().await.unwrap().len() > before.len());
        assert!(!keep_arrived(&vault, &one_more, &sender).await.unwrap());

        assert!(
            rows().await.unwrap() == before,
            "a row or an index entry differs"
        );
    }

    /// The issuer of the one membership presented.
    fn presented_issuer(present: &PresentBody) -> String {
        let token = present.vp_token["membership"].as_str().expect("one");
        let payload = URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap();
        let claims: Value = serde_json::from_slice(&payload).unwrap();
        claims["iss"].as_str().unwrap().to_string()
    }

    fn own_issuer() -> String {
        affinidi_crypto::did_key::ed25519_pub_to_did_key(
            SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .as_bytes(),
        )
    }

    impl Deferrals {
        /// Present to a verifier the holder trusts.
        async fn present(&self) -> Result<PresentBody, AppError> {
            match present_query(
                &self.vault,
                &self.keys_ks,
                &self.contexts_ks,
                &self.engine,
                &self.audit,
                &Self::operator(),
                &membership_query(),
                ASKED,
                &ConsentPolicy::trusting([ASKED]),
                None,
                crate::clock::now(),
            )
            .await?
            {
                PresentOutcome::Presented(body) => Ok(body),
                other => panic!("{other:?}"),
            }
        }

        async fn holder(&self) -> String {
            let held = match_vault(&self.vault, &membership_query().dcql_query, None)
                .await
                .unwrap();
            crate::vault::storage::get(&self.vault, &held[0].credential_id)
                .await
                .unwrap()
                .unwrap()
                .subject_did
                .unwrap()
        }
    }

    #[tokio::test]
    async fn an_arrived_credential_is_not_presented_for_the_held_one() {
        let d = Deferrals::new().await;
        let holder = d.holder().await;
        assert_eq!(presented_issuer(&d.present().await.unwrap()), own_issuer());
        arrive(&d.vault, &holder, 40).await;
        assert_eq!(presented_issuer(&d.present().await.unwrap()), own_issuer());
    }

    #[tokio::test]
    async fn an_arrived_credential_about_another_does_not_stop_a_presentation() {
        let d = Deferrals::new().await;
        arrive(
            &d.vault,
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            40,
        )
        .await;
        let present = d.present().await.expect("the held credential is presented");
        assert_eq!(presented_issuer(&present), own_issuer());
    }

    #[tokio::test]
    async fn an_approval_shows_the_held_credential_and_not_an_arrived_one() {
        let d = Deferrals::new().await;
        let before = d.shown(STRANGER, &query_with("n-1")).await;
        arrive(&d.vault, &d.holder().await, 40).await;
        assert_eq!(d.shown(STRANGER, &query_with("n-1")).await, before);
    }

    /// Deposited credentials come first, the newest that is in force before the
    /// others, unless the query asks for another issuer. A membership that the
    /// holder asked for answers only where none is deposited.
    #[tokio::test]
    async fn deposited_credentials_answer_before_asked_ones_and_the_newest_first() {
        let d = Deferrals::new().await;
        let holder = d.holder().await;
        arrive(&d.vault, &holder, 1).await;
        let held = crate::vault::storage::find_by_index(
            &d.vault,
            crate::vault::model::IndexField::Type,
            MEMBERSHIP_VCT,
        )
        .await
        .unwrap();
        let (own, mut newer): (Vec<_>, Vec<_>) = held
            .into_iter()
            .partition(|c| c.issuer_did == Some(own_issuer()));
        let (mut own, mut newer) = (own.into_iter().next().unwrap(), newer.remove(0));
        newer.received_at = "2099-01-01T00:00:00Z".into();
        crate::vault::storage::put(&d.vault, &newer).await.unwrap();
        let community = newer.issuer_did.clone().unwrap();
        let request = json!({
            "type": "https://trusttasks.org/spec/vtc/join-requests/submit/0.3",
            "issuer": holder,
            "recipient": community,
        });
        crate::operations::accepted_credentials::follow_signed(&d.vault, &request, None)
            .await
            .unwrap();
        assert_eq!(presented_issuer(&d.present().await.unwrap()), own_issuer());

        // Archived, the deposited one does not answer.
        own.archive("2026-01-01T00:00:00Z").unwrap();
        crate::vault::storage::put(&d.vault, &own).await.unwrap();
        assert_eq!(presented_issuer(&d.present().await.unwrap()), community);
        own.unarchive().unwrap();
        crate::vault::storage::put(&d.vault, &own).await.unwrap();

        // Both deposited: the newest, and one that lapsed is out.
        newer.accepted = true;
        crate::vault::storage::put(&d.vault, &newer).await.unwrap();
        assert_eq!(presented_issuer(&d.present().await.unwrap()), community);
        let mut query = query_with("n-1");
        query.dcql_query = DcqlQuery::from_json(&json!({ "credentials": [{
            "id": "membership",
            "format": "dc+sd-jwt",
            "meta": { "vct_values": [MEMBERSHIP_VCT] },
            "claims": [
                { "path": ["givenName"] },
                { "path": ["iss"], "values": [own_issuer()] },
            ],
        }]}))
        .unwrap();
        let shown = d.shown(STRANGER, &query).await;
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].credential_id, own.id);
        newer.valid_until = Some("2020-01-01T00:00:00Z".into());
        crate::vault::storage::put(&d.vault, &newer).await.unwrap();
        assert_eq!(presented_issuer(&d.present().await.unwrap()), own_issuer());
    }

    /// A stored credential that cannot be read is no reason to refuse the others.
    #[tokio::test]
    async fn an_unreadable_credential_does_not_stop_a_presentation() {
        let d = Deferrals::new().await;
        d.hold("urn:unreadable", MEMBERSHIP_VCT, None).await;
        let mut unreadable = crate::vault::storage::get(&d.vault, "urn:unreadable")
            .await
            .unwrap()
            .unwrap();
        unreadable.body = vec![0xff];
        unreadable.received_at = "2099-01-01T00:00:00Z".into();
        crate::vault::storage::put(&d.vault, &unreadable)
            .await
            .unwrap();
        d.present().await.expect("the readable one is presented");
    }

    /// An approval covers the deferral that has its id, and no other.
    #[tokio::test]
    async fn an_approval_presents_what_was_shown() {
        let d = Deferrals::new().await;
        let shown = d
            .defer(ASKED, "thread", &query_with("first"))
            .await
            .unwrap();

        let second = d.defer(ASKED, "thread", &query_with("second")).await;
        assert!(matches!(second, Err(AppError::Conflict(_))), "{second:?}");
        let other = d
            .defer(STRANGER, "thread", &query_with("third"))
            .await
            .unwrap();
        assert_ne!(other.id, shown.id);
        // The same query again is the same deferral.
        let again = d
            .defer(ASKED, "thread", &query_with("first"))
            .await
            .unwrap();
        assert_eq!(again.id, shown.id);
        assert_eq!(pending::list(&d.vault).await.unwrap().len(), 2);

        let approved = d.approve(&shown.id).await.unwrap();
        assert_eq!(approved.verifier_did, ASKED);
        assert_eq!(approved.thread, "thread");
        assert_eq!(bound_to(&approved.present), ("first".into(), ASKED.into()));

        // Decided, so the thread is free again, and the other one still waits.
        assert!(matches!(
            d.approve(&shown.id).await,
            Err(AppError::NotFound(_))
        ));
        let next = d
            .defer(ASKED, "thread", &query_with("second"))
            .await
            .unwrap();
        assert_ne!(next.id, shown.id);
        assert_eq!(d.approve(&other.id).await.unwrap().verifier_did, STRANGER);
    }

    /// Of two decisions on one id at the same time, one succeeds.
    #[tokio::test]
    async fn a_deferral_is_decided_once() {
        let d = Deferrals::new().await;
        for round in 0..20 {
            let query = query_with(&format!("n-{round}"));
            let id = d.defer(ASKED, "thread", &query).await.unwrap().id;
            let (a, b) = tokio::join!(d.approve(&id), d.approve(&id));
            assert!(a.is_ok() != b.is_ok(), "{round}: {a:?} {b:?}");

            let id = d.defer(ASKED, "thread", &query).await.unwrap().id;
            let (approved, denied) =
                tokio::join!(d.approve(&id), deny_pending_presentation(&d.vault, &id));
            assert!(
                approved.is_ok() != denied.is_ok(),
                "{round}: {approved:?} {denied:?}"
            );
            assert!(pending::list(&d.vault).await.unwrap().is_empty());
        }
    }

    impl Deferrals {
        async fn status(&self, id: &str) -> Option<pending::PendingStatus> {
            pending::get(&self.vault, id)
                .await
                .unwrap()
                .map(|r| r.status)
        }

        async fn take(&self, id: &str) -> pending::Taken {
            let read = pending::read(&self.vault, id).await.unwrap().unwrap();
            pending::take(&self.vault, read).await.unwrap()
        }
    }

    /// While an approval works on a record, neither a sweep nor the verifier's
    /// repeated query touches it, and no second decision gets it.
    #[tokio::test]
    async fn a_record_under_approval_is_left_alone() {
        let d = Deferrals::new().await;
        let query = query_with("n");
        let id = d.defer(ASKED, "thread", &query).await.unwrap().id;
        let taken = d.take(&id).await;

        let again = d.defer(ASKED, "thread", &query).await;
        assert!(matches!(again, Err(AppError::Conflict(_))), "{again:?}");
        for now in [
            crate::clock::now(),
            crate::clock::now() + std::time::Duration::from_secs(25 * 3600),
        ] {
            assert_eq!(pending::sweep(&d.vault, now).await.unwrap(), 0);
        }
        assert_eq!(pending::list(&d.vault).await.unwrap().len(), 1);
        assert_eq!(d.status(&id).await, Some(pending::PendingStatus::Approved));
        assert!(d.approve(&id).await.is_err());
        assert!(deny_pending_presentation(&d.vault, &id).await.is_err());

        // The approval fails, and the record waits as before.
        taken.give_back(&d.vault).await;
        assert_eq!(d.defer(ASKED, "thread", &query).await.unwrap().id, id);
        assert!(d.approve(&id).await.is_ok());
    }

    /// Holds an approval at its `started` row: it has the record and made the
    /// presentation, and has not deleted the record.
    struct StopsAtStarted(std::sync::Arc<tokio::sync::Notify>);

    #[async_trait::async_trait]
    impl vta_audit::AuditSink for StopsAtStarted {
        async fn record(
            &self,
            entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
        ) -> Result<(), AppError> {
            if entry.outcome == "started" {
                self.0.notify_one();
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }

    /// An approval that ends in the middle presented nothing. Its record waits
    /// again for the operator, and is presented only when they decide.
    #[tokio::test]
    async fn an_approval_cut_short_waits_again() {
        let mut d = Deferrals::new().await;
        let id = d.defer(ASKED, "thread", &query_with("n")).await.unwrap().id;
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let audit = std::mem::replace(
            &mut d.audit,
            std::sync::Arc::new(StopsAtStarted(started.clone())),
        );
        tokio::select! {
            done = d.approve(&id) => panic!("the approval was not held: {done:?}"),
            () = started.notified() => {}
        }
        d.audit = audit;
        assert_eq!(d.status(&id).await, Some(pending::PendingStatus::Approved));
        assert_eq!(
            pending::sweep(&d.vault, crate::clock::now()).await.unwrap(),
            0
        );
        assert_eq!(d.status(&id).await, Some(pending::PendingStatus::Pending));
        assert!(d.approve(&id).await.is_ok());
    }

    /// After a restart nothing works on a taken record. An approval of the
    /// process before it, should it go on, can no longer present.
    #[tokio::test]
    async fn a_restart_leaves_a_taken_record_waiting() {
        let d = Deferrals::new().await;
        let id = d.defer(ASKED, "thread", &query_with("n")).await.unwrap().id;
        let mut before = d.take(&id).await;
        before.forget();

        assert_eq!(
            pending::sweep(&d.vault, crate::clock::now()).await.unwrap(),
            0
        );
        assert_eq!(d.status(&id).await, Some(pending::PendingStatus::Pending));
        let late = before.finish(&d.vault).await;
        assert!(matches!(late, Err(AppError::Conflict(_))), "{late:?}");
        assert!(d.approve(&id).await.is_ok());

        // Expired by then, it is reclaimed.
        let id = d.defer(ASKED, "thread", &query_with("n")).await.unwrap().id;
        d.take(&id).await.forget();
        let tomorrow = crate::clock::now() + std::time::Duration::from_secs(25 * 3600);
        assert_eq!(pending::sweep(&d.vault, tomorrow).await.unwrap(), 1);
        assert_eq!(d.status(&id).await, None);
    }

    /// An id is good for one decision: the same query deferred again has another.
    #[tokio::test]
    async fn an_id_that_was_decided_decides_nothing_later() {
        let d = Deferrals::new().await;
        let query = query_with("n");
        let first = d.defer(ASKED, "thread", &query).await.unwrap().id;
        d.approve(&first).await.unwrap();
        let second = d.defer(ASKED, "thread", &query).await.unwrap().id;
        deny_pending_presentation(&d.vault, &second).await.unwrap();
        let third = d.defer(ASKED, "thread", &query).await.unwrap().id;
        assert!(first != second && second != third && first != third);

        for old in [&first, &second] {
            assert!(matches!(d.approve(old).await, Err(AppError::NotFound(_))));
            assert!(matches!(
                deny_pending_presentation(&d.vault, old).await,
                Err(AppError::NotFound(_))
            ));
        }
        assert_eq!(
            d.status(&third).await,
            Some(pending::PendingStatus::Pending)
        );
    }

    /// A credential received since the operator looked was not approved.
    /// Nothing is presented, and the record waits as it was.
    #[tokio::test]
    async fn approval_refuses_other_credentials_than_were_shown() {
        let d = Deferrals::new().await;
        let shown = d.defer(ASKED, "thread", &query_with("n")).await.unwrap();
        // Its id sorts first, so the query now takes it.
        d.hold("urn:cred:later", MEMBERSHIP_VCT, None).await;

        let refused = d.approve(&shown.id).await;
        assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        let held = pending::list(&d.vault).await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].status, pending::PendingStatus::Pending);
        assert_eq!(held[0].requested, shown.requested);

        // Denied, the verifier may ask again, and the new list is approved.
        deny_pending_presentation(&d.vault, &shown.id)
            .await
            .unwrap();
        let again = d.defer(ASKED, "thread", &query_with("n")).await.unwrap();
        assert_ne!(again.id, shown.id);
        assert_eq!(again.requested[0].credential_id, "urn:cred:later");
        d.approve(&again.id).await.unwrap();
    }

    /// An approval covers the credentials as they were stored when they were
    /// listed.
    #[tokio::test]
    async fn approval_refuses_a_credential_replaced_under_its_id() {
        let d = Deferrals::new().await;
        let shown = d.defer(ASKED, "thread", &query_with("n")).await.unwrap();
        let id = shown.requested[0].credential_id.clone();
        let first = crate::vault::storage::get(&d.vault, &id)
            .await
            .unwrap()
            .unwrap();
        let mut replaced = first.clone();
        replaced.body = membership_for(
            first.subject_did.as_deref().unwrap(),
            MEMBERSHIP_VCT,
            "Carol",
        );
        crate::vault::storage::put(&d.vault, &replaced)
            .await
            .unwrap();
        assert_eq!(
            d.shown(ASKED, &shown.query).await,
            shown.requested,
            "the list is the same"
        );

        let refused = d.approve(&shown.id).await;
        assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        assert_eq!(
            pending::list(&d.vault).await.unwrap()[0].status,
            pending::PendingStatus::Pending
        );
        // The credential that was listed is back, and is what was approved.
        crate::vault::storage::put(&d.vault, &first).await.unwrap();
        assert!(d.approve(&shown.id).await.is_ok());
    }

    /// A credential whose context withholds it from this verifier is neither
    /// shown to the operator nor presented on their approval.
    #[tokio::test]
    async fn approval_presents_nothing_context_policy_withholds() {
        let d = Deferrals::new().await;
        d.hold(
            "urn:cred:withheld",
            "https://example.com/badge",
            Some("staff"),
        )
        .await;
        crate::contexts::store_context(
            &d.contexts_ks,
            &crate::contexts::ContextRecord {
                id: "staff".into(),
                name: "Staff".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/7'".into(),
                index: 7,
                created_at: crate::clock::now(),
                updated_at: crate::clock::now(),
                context_policy: Some(vta_sdk::context_policy::ContextPolicy {
                    trusted_verifiers: Some([STRANGER.to_string()].into_iter().collect()),
                    ..vta_sdk::context_policy::ContextPolicy::unrestricted()
                }),
            },
        )
        .await
        .unwrap();
        // One query for each of the two credentials.
        let query = QueryBody {
            dcql_query: DcqlQuery::from_json(&json!({
                "credentials": [
                    {
                        "id": "membership",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": [MEMBERSHIP_VCT] },
                        "claims": [{ "path": ["givenName"] }]
                    },
                    {
                        "id": "badge",
                        "format": "dc+sd-jwt",
                        "meta": { "vct_values": ["https://example.com/badge"] },
                        "claims": [{ "path": ["givenName"] }]
                    }
                ]
            }))
            .unwrap(),
            ..query_with("n")
        };
        let shown = d.defer(ASKED, "thread", &query).await.unwrap();
        assert_eq!(shown.requested.len(), 1);
        assert_eq!(shown.requested[0].credential_query_id, "membership");
        let approved = d.approve(&shown.id).await.unwrap();
        assert_eq!(bound_to(&approved.present), ("n".into(), ASKED.into()));
        assert!(approved.present.vp_token.get("badge").is_none());
    }

    /// The deferrals of each verifier are counted apart, and what has expired
    /// makes room.
    #[tokio::test]
    async fn deferrals_are_bounded_per_verifier() {
        let d = Deferrals::new().await;
        let query = query_with("n");
        let requested = d.shown(ASKED, &query).await;
        let defer = async |verifier: &str, thread: &str, at| {
            defer_presentation(&d.vault, thread, verifier, requested.clone(), &query, at).await
        };
        for i in 0..pending::MAX_PER_VERIFIER {
            defer(ASKED, &format!("t-{i}"), crate::clock::now())
                .await
                .unwrap();
        }
        let over = defer(ASKED, "one-more", crate::clock::now()).await;
        assert!(matches!(over, Err(AppError::Conflict(_))), "{over:?}");
        defer(STRANGER, "one-more", crate::clock::now())
            .await
            .unwrap();

        let tomorrow = crate::clock::now() + std::time::Duration::from_secs(25 * 3600);
        defer(ASKED, "one-more", tomorrow).await.unwrap();
        assert_eq!(pending::list(&d.vault).await.unwrap().len(), 1);
    }

    /// A deferral over the size limit, or on too long a thread id, is not stored.
    #[tokio::test]
    async fn a_deferral_is_bounded_in_size() {
        let d = Deferrals::new().await;
        let query = query_with("n");
        let requested = d.shown(ASKED, &query).await;
        let long = query_with(&"n".repeat(pending::MAX_RECORD_BYTES));
        let many = vec![requested[0].clone(); 200];
        let thread = "t".repeat(pending::MAX_THREAD_BYTES);
        let longer = format!("{thread}t");
        for (thread, requested, query) in [
            ("thread", requested.clone(), &long),
            ("thread", many, &query),
            (longer.as_str(), requested.clone(), &query),
        ] {
            let refused = defer_presentation(
                &d.vault,
                thread,
                ASKED,
                requested,
                query,
                crate::clock::now(),
            )
            .await;
            assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        }
        assert!(pending::list(&d.vault).await.unwrap().is_empty());
        d.defer(ASKED, &thread, &query).await.unwrap();
    }

    /// A query as large as a verifier has reason to send is deferred: four
    /// credentials with twelve claims each, and every element of a mobile driving
    /// licence, over an OpenID4VP session.
    #[tokio::test]
    async fn a_large_but_ordinary_query_is_deferred() {
        let d = Deferrals::new().await;
        let claims: Vec<String> = (0..12).map(|i| format!("credential_claim_{i}")).collect();
        let mut asked = Vec::new();
        let mut requested = Vec::new();
        for i in 0..4 {
            asked.push(json!({
                "id": format!("credential-{i}"),
                "format": "dc+sd-jwt",
                "meta": { "vct_values": [format!("https://issuer.example/credentials/Type{i}")] },
                "claims": claims.iter().map(|c| json!({ "path": [c] })).collect::<Vec<_>>(),
            }));
            requested.push(RequestedCredential {
                credential_query_id: format!("credential-{i}"),
                credential_id: format!("urn:uuid:c80ba4c4-bf18-462b-805c-c16895619{i:03}"),
                claims: claims.clone(),
                arrived_from: None,
            });
        }
        // ISO/IEC 18013-5, table 5, has 33 elements.
        let elements: Vec<String> = (0..33).map(|i| format!("driving_element_{i}")).collect();
        asked.push(json!({
            "id": "licence",
            "format": "mso_mdoc",
            "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
            "claims": elements
                .iter()
                .map(|e| json!({ "path": ["org.iso.18013.5.1", e] }))
                .collect::<Vec<_>>(),
        }));
        requested.push(RequestedCredential {
            credential_query_id: "licence".into(),
            credential_id: "urn:uuid:c80ba4c4-bf18-462b-805c-c168956196f0".into(),
            claims: elements,
            arrived_from: None,
        });
        let query = QueryBody {
            dcql_query: DcqlQuery::from_json(&json!({ "credentials": asked })).unwrap(),
            nonce: "n".repeat(43),
            purpose: "p".repeat(500),
            oid4vp_session: Some(Oid4vpSession {
                client_id: "x509_san_dns:verifier.example".into(),
                response_uri: "https://verifier.example/oid4vp/response/0123456789".into(),
                jwk_thumbprint: Some("t".repeat(43)),
            }),
        };
        let verifier = format!("did:webvh:{}:verifier.example:tenants:one", "Q".repeat(46));
        let record = defer_presentation(
            &d.vault,
            "thread",
            &verifier,
            requested,
            &query,
            crate::clock::now(),
        )
        .await
        .unwrap();
        let bytes = serde_json::to_vec(&record).unwrap().len();
        println!("a large but ordinary deferral: {bytes} bytes");
        assert!(bytes < pending::MAX_RECORD_BYTES * 2 / 3, "{bytes}");
    }

    /// A record of an earlier release can be listed and denied, not approved.
    #[tokio::test]
    async fn a_record_of_an_earlier_release_can_only_be_denied() {
        let d = Deferrals::new().await;
        let mut record = d.defer(ASKED, "thread", &query_with("n")).await.unwrap();
        pending::remove(&d.vault, &record.id).await.unwrap();
        record.id = "thread".into();
        pending::put(&d.vault, &record).await.unwrap();

        assert_eq!(pending::list(&d.vault).await.unwrap().len(), 1);
        let refused = d.approve("thread").await;
        assert!(
            matches!(refused, Err(AppError::Validation(_))),
            "{refused:?}"
        );
        deny_pending_presentation(&d.vault, "thread").await.unwrap();
        assert!(pending::list(&d.vault).await.unwrap().is_empty());
    }

    // ── mdoc: the match gate and the present path must agree ─────────

    /// Build a stored mdoc with a device-key binding, as `receive_mdoc` would.
    fn stored_mdoc(doc_type: &str) -> StoredCredential {
        use affinidi_mdoc::es256_cose::Es256CoseSigner;
        use affinidi_mdoc::mso::ValidityInfo;

        let signer = Es256CoseSigner::generate();
        let issued = affinidi_mdoc::MdocBuilder::new(doc_type)
            // affinidi-mdoc 0.6: a device (holder) key is required.
            .device_key({
                let pk = affinidi_mdoc::es256_cose::Es256CoseSigner::generate().public_key_bytes();
                affinidi_mdoc::CoseKey::new_p256(pk[1..33].to_vec(), pk[33..65].to_vec())
                    .unwrap()
                    .to_cbor_value()
            })
            .validity(ValidityInfo {
                signed: "2026-01-01T00:00:00Z".into(),
                valid_from: "2026-01-01T00:00:00Z".into(),
                valid_until: "2036-01-01T00:00:00Z".into(),
            })
            .add_json_attribute(
                affinidi_mdoc::EIDAS_PID_NAMESPACE,
                "family_name",
                &json!("Gore"),
            )
            .build(&signer)
            .unwrap();

        StoredCredential {
            id: "cred-mdoc".into(),
            format: CredentialFormat::MsoMdoc,
            types: vec![doc_type.to_string()],
            schema_id: None,
            community_did: None,
            context_id: None,
            subject_did: None,
            issuer_did: None,
            purpose: None,
            status: vta_vault::model::CredentialStatus::Valid,
            valid_from: None,
            valid_until: None,
            received_at: vta_sdk::tt_time::now_rfc3339_offset(),
            source: None,
            accepted: false,
            tags: std::collections::BTreeMap::from([(
                vta_vault::model::MDOC_DEVICE_KEY_TAG.to_string(),
                "key-device-1".to_string(),
            )]),
            body: issued.to_cbor_bytes().unwrap(),
            lifecycle: vti_common::vault::VaultStatus::Active,
            archived_at: None,
            deleted_at: None,
            grace_until: None,
        }
    }

    fn mdoc_query(doc_type: &str) -> DcqlQuery {
        DcqlQuery::from_json(&json!({
            "credentials": [{
                "id": "pid",
                "format": "mso_mdoc",
                "meta": { "doctype_value": doc_type },
                "claims": [{ "path": [affinidi_mdoc::EIDAS_PID_NAMESPACE, "family_name"] }]
            }]
        }))
        .expect("valid DCQL")
    }

    /// The invariant this whole design turns on: without an OID4VP session
    /// there is no transcript to bind `DeviceAuth` to, so an mdoc must not even
    /// become a candidate. If it matched here it would fail in the present
    /// path and bail the **entire** `vp_token` — including every other
    /// credential the verifier legitimately asked for.
    #[test]
    fn an_mdoc_does_not_match_without_an_oid4vp_session() {
        let doc_type = "eu.europa.ec.eudi.pid.1";
        let stored = stored_mdoc(doc_type);

        let without =
            match_held(&mdoc_query(doc_type), std::slice::from_ref(&stored), false).unwrap();
        assert!(
            without.is_empty(),
            "an mdoc must not match when no session can bind its DeviceAuth"
        );

        let with = match_held(&mdoc_query(doc_type), std::slice::from_ref(&stored), true).unwrap();
        assert_eq!(
            with.len(),
            1,
            "the same mdoc must match once a session is available — otherwise the \
             gate is just breaking mdoc support"
        );
    }

    /// `DeviceAuth` is signed over the OpenID4VP 1.0 handover — client_id, nonce,
    /// the verifier's encryption-key thumbprint and response_uri — so it verifies
    /// against exactly that transcript, and not against one without the
    /// thumbprint (an unencrypted response's) or with another nonce.
    #[tokio::test]
    async fn an_mdoc_device_auth_binds_the_openid4vp_1_0_handover() {
        use affinidi_mdoc::es256_cose::{Es256CoseSigner, Es256CoseVerifier};

        let doc_type = "eu.europa.ec.eudi.pid.1";
        let stored = stored_mdoc(doc_type);
        let device_key = [7u8; 32];
        let thumbprint = [9u8; 32];
        let session = Oid4vpSession {
            client_id: "x509_hash:verifier".into(),
            response_uri: "https://verifier.example/response".into(),
            jwk_thumbprint: Some(URL_SAFE_NO_PAD.encode(thumbprint)),
        };
        let token = present_mdoc(
            &stored,
            &[vec![
                affinidi_mdoc::EIDAS_PID_NAMESPACE.to_string(),
                "family_name".to_string(),
            ]],
            &Es256CoseSigner::from_bytes(&device_key).unwrap(),
            &session,
            "nonce-1",
        )
        .await
        .unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(token.as_str().unwrap()).unwrap();
        let response = affinidi_mdoc::DeviceResponse::from_cbor_bytes(&bytes).unwrap();
        let verifier = Es256CoseVerifier::from_bytes(
            &Es256CoseSigner::from_bytes(&device_key)
                .unwrap()
                .public_key_bytes(),
        )
        .unwrap();
        let transcript = |nonce: &str, jwk: Option<Vec<u8>>| {
            affinidi_mdoc::SessionTranscript::new_oid4vp(
                &session.client_id,
                nonce,
                jwk,
                &session.response_uri,
            )
        };
        let verifies = |t: affinidi_mdoc::SessionTranscript| {
            response.verify_device_auth(&t, &verifier).unwrap_or(false)
        };
        assert!(verifies(transcript("nonce-1", Some(thumbprint.to_vec()))));
        assert!(!verifies(transcript("nonce-1", None)));
        assert!(!verifies(transcript("nonce-2", Some(thumbprint.to_vec()))));
    }

    fn session(client_id: &str, response_uri: &str, thumbprint: Option<String>) -> Oid4vpSession {
        Oid4vpSession {
            client_id: client_id.into(),
            response_uri: response_uri.into(),
            jwk_thumbprint: thumbprint,
        }
    }

    /// VTI-B071: what is signed into the mdoc transcript is checked first.
    #[test]
    fn an_oid4vp_session_is_validated_before_it_is_signed_over() {
        let v = "did:example:verifier";
        let ok = |s: &Oid4vpSession| validate_oid4vp_session(s, v).is_ok();
        let thumb = Some(URL_SAFE_NO_PAD.encode([9u8; 32]));

        assert!(ok(&session(
            "x509_hash:abc",
            "https://v.example/r",
            thumb.clone()
        )));
        assert!(ok(&session("x509_hash:abc", "https://v.example/r", None)));
        assert!(ok(&session(
            "decentralized_identifier:did:example:verifier",
            "https://v.example/r",
            None
        )));

        // Another verifier's DID: the relay this check exists for.
        assert!(!ok(&session(
            "decentralized_identifier:did:example:someone-else",
            "https://v.example/r",
            None
        )));
        assert!(!ok(&session("", "https://v.example/r", None)));
        assert!(!ok(&session("x509_hash:a\nb", "https://v.example/r", None)));
        assert!(!ok(&session("x509_hash:abc", "http://v.example/r", None)));
        assert!(!ok(&session("x509_hash:abc", "not a url", None)));
        // VTI-B070: a bad thumbprint is refused up front, not mid-token.
        assert!(!ok(&session(
            "x509_hash:abc",
            "https://v.example/r",
            Some("not base64!".into())
        )));
        assert!(!ok(&session(
            "x509_hash:abc",
            "https://v.example/r",
            Some(URL_SAFE_NO_PAD.encode([9u8; 16]))
        )));
    }

    /// VTI-B070: an mdoc match with no `[namespace, element]` path is
    /// recognised before anything is presented.
    #[test]
    fn an_mdoc_match_needs_a_namespace_element_path() {
        assert!(mdoc_paths_presentable(&[vec![
            "ns".to_string(),
            "family_name".to_string()
        ]]));
        assert!(!mdoc_paths_presentable(&[]));
        assert!(!mdoc_paths_presentable(&[vec!["family_name".to_string()]]));
    }

    /// DCQL addresses an mdoc claim as [namespace, elementIdentifier], not as a
    /// flat name. A candidate built with a flat claims tree matches nothing, and
    /// the failure looks like "the holder doesn't have it".
    #[test]
    fn an_mdoc_candidate_exposes_claims_by_namespace_and_carries_its_doctype() {
        let doc_type = "eu.europa.ec.eudi.pid.1";
        let stored = stored_mdoc(doc_type);
        let candidate = candidate_from_stored(&stored).unwrap().expect("candidate");

        assert_eq!(candidate.format, "mso_mdoc");
        assert_eq!(
            candidate.doctype.as_deref(),
            Some(doc_type),
            "a candidate without a doctype fails every doctype-qualified query"
        );
        assert!(
            candidate.supports_holder_binding,
            "an mdoc always has a deviceKey"
        );
        let ns = candidate
            .claims
            .get(affinidi_mdoc::EIDAS_PID_NAMESPACE)
            .expect("claims are keyed by namespace");
        assert_eq!(ns.get("family_name"), Some(&json!("Gore")));
    }
}
