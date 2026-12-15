//! The use gates on a key bound to a role (VTI-KEY-110, VTI-KEY-113,
//! VTI-VTA-009; CONVENTIONS §5.5 item 1): every door that signs with a stored
//! key holds a bound key to its role.

use vta_key_roles::key_use::KeyUse;
use vta_sdk::protocols::key_management::sign::{SignAlgorithm, SigningDomain};

use super::*;
use crate::operations::key_custody::{
    KEY_ROLE_USE_REFUSED_ACTION, is_key_role_refusal, require_key_use, require_unbound,
};

const OTHER: &str = "did:webvh:QmOther:other.example";

/// The key a published level-2 set holds for `role` (its current key).
fn key_for<'a>(pending: &[PendingKey], ids: &'a [String], role: &str) -> &'a str {
    pending
        .iter()
        .zip(ids)
        .find(|(k, _)| k.role == role && k.slot == KeySlot::Current)
        .map(|(_, id)| id.as_str())
        .unwrap_or_else(|| panic!("no {role} key published"))
}

fn algorithm_for(key: &PendingKey) -> SignAlgorithm {
    match key.key_type {
        KeyType::P256 => SignAlgorithm::ES256,
        _ => SignAlgorithm::EdDSA,
    }
}

/// The generic oracle, as `keys/sign` calls it, under the super-admin.
async fn opaque_sign(
    h: &H,
    key_id: &str,
    algorithm: &SignAlgorithm,
) -> Result<vta_sdk::protocols::key_management::sign::SignResultBody, AppError> {
    crate::operations::keys::sign_payload(
        &h.keys_ks,
        &h.imported_ks,
        // Only an internal key reads it; every key here is derived.
        &h.imported_ks,
        &h.contexts_ks,
        &h.acl_ks,
        &h.engine,
        &h.audit,
        &super_admin(),
        key_id,
        b"anything at all",
        algorithm,
        SigningDomain::Opaque,
        "test",
    )
    .await
}

fn refusals(h: &H) -> usize {
    h.recording
        .actions(KEY_ROLE_USE_REFUSED_ACTION)
        .iter()
        .filter(|e| e.outcome == "denied")
        .count()
}

/// VTI-VTA-009, VTI-KEY-110: the generic oracle parses nothing as an
/// attestation artefact, so it never signs with an `attestation` key — a
/// super-admin included. Nor with an `update` key (VTI-KEY-113), nor a
/// `messaging` key, which signs nothing. Each refusal is audited; an
/// `operational` key signs as before.
#[tokio::test]
async fn vti_vta_009_the_generic_oracle_refuses_attestation_update_and_messaging_keys() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    let mut refused = 0;
    for (key, id) in pending.iter().zip(&ids) {
        let result = opaque_sign(&h, id, &algorithm_for(key)).await;
        if key.role == "operational" {
            assert!(result.is_ok(), "operational: {result:?}");
        } else {
            refused += 1;
            let err = result.unwrap_err();
            assert!(
                is_key_role_refusal(&err),
                "{} {:?}: {err:?}",
                key.role,
                key.slot
            );
        }
    }
    assert_eq!(
        refused, 4,
        "attestation, messaging, update and its successor"
    );
    assert_eq!(refusals(&h), refused);
}

/// VTI-VTA-009: the protocol-defined signing a VTA-built format uses (a room's
/// credential, a JWS, a Data Integrity proof built for a caller) is general
/// signing too, and refuses an `attestation` key just the same.
#[tokio::test]
async fn vti_vta_009_protocol_defined_signing_refuses_an_attestation_key() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    let attestation = key_for(&pending, &ids, "attestation");
    let err = crate::operations::keys::sign_payload(
        &h.keys_ks,
        &h.imported_ks,
        &h.imported_ks,
        &h.contexts_ks,
        &h.acl_ks,
        &h.engine,
        &h.audit,
        &super_admin(),
        attestation,
        b"eddsa-jcs-2022 hash data",
        &SignAlgorithm::EdDSA,
        SigningDomain::ProtocolDefined,
        "rooms/owner",
    )
    .await
    .unwrap_err();
    assert!(is_key_role_refusal(&err), "{err:?}");
}

/// VTI-KEY-113: an `update` key authorizes its own identity's history and no
/// other's — the routine key and its committed successor alike.
#[tokio::test]
async fn vti_key_113_an_update_key_signs_no_other_identitys_history() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    for (key, id) in pending.iter().zip(&ids).filter(|(k, _)| k.role == "update") {
        require_key_use(
            &h.keys_ks,
            &h.audit,
            ALICE,
            id,
            KeyUse::HistoryEntry { did: VTC },
            "test",
        )
        .await
        .unwrap_or_else(|e| panic!("{:?}: {e:?}", key.slot));
        let err = require_key_use(
            &h.keys_ks,
            &h.audit,
            ALICE,
            id,
            KeyUse::HistoryEntry { did: OTHER },
            "test",
        )
        .await
        .unwrap_err();
        assert!(is_key_role_refusal(&err), "{:?}: {err:?}", key.slot);
    }
    // And no other role extends the history at all, its own identity's
    // included: a process holding an `operational` or `messaging` key cannot
    // produce a history entry.
    for role in ["attestation", "operational", "messaging"] {
        let err = require_key_use(
            &h.keys_ks,
            &h.audit,
            ALICE,
            key_for(&pending, &ids, role),
            KeyUse::HistoryEntry { did: VTC },
            "test",
        )
        .await
        .unwrap_err();
        assert!(is_key_role_refusal(&err), "{role}: {err:?}");
    }
}

/// VTI-KEY-074: a custodian record this VTA cannot read refuses every use —
/// the `operational` key that signed a moment ago signs nothing once its
/// record is unreadable. Absence of a readable record is not absence of a
/// binding.
#[tokio::test]
async fn vti_key_074_an_unreadable_binding_refuses_every_use() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    let (key, id) = pending
        .iter()
        .zip(&ids)
        .find(|(k, _)| k.role == "operational")
        .unwrap();
    assert!(opaque_sign(&h, id, &algorithm_for(key)).await.is_ok());

    h.keys_ks
        .insert_raw(binding_key(id), b"{\"garbage\":1}".to_vec())
        .await
        .unwrap();
    let err = opaque_sign(&h, id, &algorithm_for(key)).await.unwrap_err();
    assert!(is_key_role_refusal(&err), "{err:?}");
    for requested in [
        KeyUse::GeneralSigning,
        KeyUse::IdentityMessaging { did: VTC },
        KeyUse::HistoryEntry { did: VTC },
        KeyUse::AttestationArtefact { did: VTC },
    ] {
        assert!(
            require_key_use(&h.keys_ks, &h.audit, ALICE, id, requested, "test")
                .await
                .is_err(),
            "{requested}"
        );
    }
    assert!(
        require_unbound(&h.keys_ks, &h.audit, ALICE, id, "test")
            .await
            .is_err()
    );
}

/// A key bound to no identity is unaffected by any gate: every use passes, and
/// nothing is audited as refused.
#[tokio::test]
async fn an_unbound_key_is_unaffected() {
    let h = H::new().await;
    for requested in [
        KeyUse::GeneralSigning,
        KeyUse::IdentityMessaging { did: VTC },
        KeyUse::HistoryEntry { did: VTC },
        KeyUse::AttestationArtefact { did: VTC },
    ] {
        require_key_use(
            &h.keys_ks,
            &h.audit,
            ALICE,
            "did:key:z6MkPlain#z6MkPlain",
            requested,
            "test",
        )
        .await
        .unwrap();
    }
    require_unbound(
        &h.keys_ks,
        &h.audit,
        ALICE,
        "did:key:z6MkPlain#z6MkPlain",
        "test",
    )
    .await
    .unwrap();
    assert_eq!(refusals(&h), 0);
}

/// CONVENTIONS §2.1 item 3, VTI-KEY-113: a key bound to a role serves that
/// identity alone, so a door that builds a new identity from keys a caller
/// names refuses every bound key, whatever its role.
#[tokio::test]
async fn conventions_2_1_a_bound_key_never_serves_another_identity() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    for (key, id) in pending.iter().zip(&ids) {
        let err = require_unbound(&h.keys_ks, &h.audit, ALICE, id, "did-webvh")
            .await
            .unwrap_err();
        assert!(is_key_role_refusal(&err), "{}: {err:?}", key.role);
    }
    assert_eq!(refusals(&h), ids.len());
}

/// VTI-VTA-009, VTI-KEY-113: loading an identity's keys for its own messaging
/// takes its `operational` and `messaging` keys and never its `attestation` or
/// `update` keys, and never serves another identity's traffic.
#[tokio::test]
async fn vti_vta_009_messaging_never_loads_attestation_or_update_keys() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    for (key, id) in pending.iter().zip(&ids) {
        let own = require_key_use(
            &h.keys_ks,
            &h.audit,
            "internal:collection",
            id,
            KeyUse::IdentityMessaging { did: VTC },
            "collection",
        )
        .await;
        let serves = matches!(key.role.as_str(), "operational" | "messaging");
        assert_eq!(own.is_ok(), serves, "{}: {own:?}", key.role);
        assert!(
            require_key_use(
                &h.keys_ks,
                &h.audit,
                "internal:collection",
                id,
                KeyUse::IdentityMessaging { did: OTHER },
                "collection",
            )
            .await
            .is_err(),
            "{}",
            key.role
        );
    }
}

/// VTI-KEY-113, VTI-VTA-009: the VTA's internal-authority loaders
/// (`get_key_secret_internal`, `get_key_signer_internal`) refuse a key bound
/// to `update`, each refusal audited: an `update` key signs only its own
/// identity's history, through the history signer. No other role is refused
/// by this gate: an `attestation` key still loads for the VTA's own credential
/// issuance until the attestation-artefact door (VTI-VTA-009) exists, and
/// whatever else a loader refuses (an algorithm the signer does not sign
/// with) is not a key-role refusal.
#[tokio::test]
async fn vti_key_113_the_internal_loaders_refuse_an_update_key() {
    use crate::operations::internal_authority::InternalAuthority;
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    assert!(pending.iter().any(|k| k.role == "update"));
    for (key, id) in pending.iter().zip(&ids) {
        let before = refusals(&h);
        let secret = crate::operations::keys::get_key_secret_internal(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            InternalAuthority::for_tests("vti-key-113"),
            id,
            "test",
        )
        .await
        .map(|_| ());
        let signer = crate::operations::keys::get_key_signer_internal(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            InternalAuthority::for_tests("vti-key-113"),
            id,
            "test",
        )
        .await
        .map(|_| ());
        for (door, outcome) in [("secret", &secret), ("signer", &signer)] {
            let refused = outcome.as_ref().is_err_and(is_key_role_refusal);
            assert_eq!(
                refused,
                key.role == "update",
                "{door} loader, {} key: {outcome:?}",
                key.role
            );
        }
        if key.role == "update" {
            assert_eq!(refusals(&h), before + 2, "both refusals are audited");
        }
        if key.role == "attestation" && key.key_type == KeyType::Ed25519 {
            assert!(
                signer.is_ok(),
                "VC issuance still loads an Ed25519 attestation key: {signer:?}"
            );
        }
    }
}
