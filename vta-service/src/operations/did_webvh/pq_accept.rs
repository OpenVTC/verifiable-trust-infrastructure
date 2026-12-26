//! When the VTA's own DID advertises the hybrid post-quantum DIDComm profile
//! (`didcomm/v2;env=pq-hybrid`), and loading the key that makes it true.
//!
//! A sender uses the hybrid envelope (`ECDH-ES/1PU+MLKEM1024+A256KW`) only when
//! the recipient's document lists an ML-KEM key in `keyAgreement` **and**
//! advertises the profile on its `DIDCommMessaging` service. Advertising it is a
//! promise that whoever receives the DID's DIDComm can open that envelope, so
//! the VTA makes it only where it is that receiver and holds the key:
//!
//! - **Only the VTA's own DID.** Every other DID's DIDComm is received by
//!   someone else — an app, an agent, a community, a client collecting for a
//!   persona — which may not hold the ML-KEM private key (a role key is
//!   VTA-custodied and normally never released). The VTA never adds the profile
//!   to such a DID of its own accord; a caller that does hold the key states it
//!   itself, with `didcomm_service_post_quantum` as the template's
//!   `SERVICE_DIDCOMM`.
//!
//!   **The one exception, on request:** `vta/webvh/dids/update/1.4` with
//!   `pqHybridDidcomm: true` on a DID that is not the VTA's own. The caller
//!   vouches that whoever receives that DID's DIDComm can open the envelope —
//!   the case it exists for is a mediator whose DID this VTA manages, which
//!   fetches the ML-KEM-1024 key from the VTA (`vta/contexts/secrets`) at its
//!   next refresh. The VTA honours only the explicit flag, never adds it by
//!   itself, requires an ML-KEM-1024 key-agreement key it holds and a
//!   `DIDCommMessaging` service, and audits the vouching
//!   (`did.webvh.pq_hybrid_vouched`, naming the service endpoints). A mediator
//!   before 0.64 refuses `ECDH-1PU+MLKEM1024` forwards, so the caller vouches
//!   for the mediators on the route too. On the own DID, 1.3 does not override
//!   this module: `true` while the setting is off is refused naming it.
//! - **Managed on the own DID.** On every entry this module sees for it, the
//!   profile is present exactly when `[crypto] pq_hybrid_didcomm` is on, the
//!   document lists at least one ML-KEM-1024 key in `keyAgreement`, and the
//!   VTA holds every such key's secret (loaded at boot, or the key this entry
//!   adds, installed when it applies). Otherwise it is taken away. Plain
//!   `didcomm/v2` always stays.
//! - **No automatic republication.** The profile changes only in an entry the
//!   operator asked for: `vta/dids/keys/add` (an ML-KEM `messaging` key joins
//!   with the profile) and `vta/dids/update` (an identity that already carries
//!   one gains it — sending the current document is enough). Turning the
//!   setting on publishes nothing by itself.
//!
//! Why the setting (on by default): a mediator before 0.64 reads a forwarded
//! envelope's `alg` before storing it for a local recipient and refuses
//! `ECDH-1PU+MLKEM1024+A256KW` (its `affinidi-messaging-didcomm` 0.17.2 knows
//! only the 768 authcrypt `alg`), so authcrypt to the VTA would fail at its own
//! mediator. A VTA behind such a mediator sets it to `false`. See
//! `docs/05-design-notes/post-quantum-vta.md` §6.4.

use serde_json::Value;

use super::key_role_append::AppendDeps;
use crate::error::AppError;

/// Set the profile on `document`, the next document of the identity `did`
/// (log `log_did`), as the module documentation says. `adding` is the fragment
/// of an ML-KEM-1024 key this entry adds, minted by this VTA and installed when
/// the entry applies ([`install_added`]). `true` when the document changed.
pub(crate) async fn manage_own(
    deps: &AppendDeps<'_>,
    did: &str,
    log_did: &str,
    document: &mut Value,
    adding: Option<&str>,
) -> Result<bool, AppError> {
    if !super::key_roles_rotate::is_own_identity(deps, did, log_did).await? {
        return Ok(false);
    }
    let Some(vta_did) = deps.config.vta_did.as_deref() else {
        return Ok(false);
    };
    let keys = crate::self_keys::ml_kem_keys_of(vta_did, log_did, document);
    let resolver = deps.didcomm_bridge.signer_resolver();
    let on = own_profile_on(
        deps.config.crypto.own_pq_hybrid_didcomm(),
        &keys,
        adding,
        resolver.as_ref(),
    )
    .await;
    Ok(vta_sdk::did_templates::set_pq_hybrid_accept(document, on))
}

/// The rule itself: whether the own DID advertises the profile, given
/// `[crypto] pq_hybrid_didcomm` (`enabled`), the ML-KEM-1024 key-agreement keys
/// its next document lists (`keys`), the fragment of one this entry adds and
/// installs when it applies (`adding`), and the resolver its secrets are read
/// from. Shared by [`manage_own`] and `vta/webvh/dids/update/1.4`.
pub(crate) async fn own_profile_on(
    enabled: bool,
    keys: &[crate::self_keys::SelfKey],
    adding: Option<&str>,
    resolver: Option<&affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>,
) -> bool {
    if !enabled || keys.is_empty() {
        return false;
    }
    for key in keys {
        if adding == Some(key.fragment()) {
            continue;
        }
        let held = match resolver {
            Some(r) => crate::operations::own_identity::own_secret(r, &key.vm_id)
                .await
                .ok()
                .flatten()
                .is_some(),
            None => false,
        };
        if !held {
            return false;
        }
    }
    true
}

/// After an entry that added the ML-KEM-1024 key `public_key` to the VTA's own
/// identity `did` applied: derive its secret through key custody and put it into
/// every holder of the VTA's own secrets (the shared resolver and the live
/// session), so the hybrid envelope the entry invited opens at once. A failure
/// is logged; the key is loaded at the next start regardless.
pub(crate) async fn install_added(deps: &AppendDeps<'_>, did: &str, public_key: &str) {
    let Some(vta_did) = deps.config.vta_did.as_deref() else {
        return;
    };
    let record = match crate::operations::dids::role_keys::bindings_for(deps.keys_ks, did).await {
        Ok(bindings) => bindings
            .into_iter()
            .filter_map(|(_, r)| r)
            .find(|r| r.public_key == public_key),
        Err(e) => {
            tracing::warn!(%did, "reading the added ML-KEM-1024 key's record: {e}");
            return;
        }
    };
    let Some(record) = record else {
        tracing::warn!(%did, "the added ML-KEM-1024 key has no record; it loads at the next start");
        return;
    };
    let Some(fragment) = vta_sdk::node_keys::fragment(&record.key_id).map(str::to_string) else {
        return;
    };
    let key = crate::self_keys::SelfKey {
        vm_id: format!("{vta_did}#{fragment}"),
        record_id: record.key_id.clone(),
    };
    let secrets = crate::server::load_own_ml_kem_secrets(
        vta_did,
        std::slice::from_ref(&key),
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        "boot",
    )
    .await;
    if secrets.is_empty() {
        return;
    }
    crate::operations::own_identity::replace_own_secrets(
        &**deps.didcomm_bridge,
        &[],
        &secrets,
        false,
    )
    .await;
    tracing::info!(key_id = %key.vm_id, "the added ML-KEM-1024 key-agreement key is held");
}
