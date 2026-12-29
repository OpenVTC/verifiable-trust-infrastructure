//! What an operator is told when a DID becomes a subject here and its keys may
//! already be in other hands.
//!
//! [`subject_authority`](super::subject_authority) holds a key's release, and a
//! change of a document, to the subject's entry as it is at that moment. A DID
//! that is no subject yet has none, so what was released or added before the
//! grant was held to less. The grant is the granter's to make, and is not
//! refused: its answer says so ([`EXT`]), and the audit trail has a row.
//!
//! What this VTA keeps in a context is told only to a granter who can reach that
//! context. Of the rest the audit trail alone has a row, for whoever may read
//! all of it.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Value, json};
use vti_common::error::AppError;

use super::context_secrets_release::{KeyMaterial, key_identifiers};
use super::persona::PersonaStores;
use super::subject_authority::{HeldDocument, HeldDocuments};
use crate::auth::AuthClaims;
use crate::server::AppState;

/// The `ext` member of an entry's answer that states it.
pub const EXT: &str = "org.openvtc.subject-keys";

/// The audit action.
pub(crate) const ACTION: &str = "subject.keys-exposed";

/// How a subject's keys may be in other hands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Exposure {
    /// A private key of it that this VTA keeps was released.
    KeyReleased,
    /// It has a key this VTA did not generate, or no longer keeps in force.
    KeyFromElsewhere,
}

impl Exposure {
    fn code(self) -> &'static str {
        match self {
            Self::KeyReleased => "keyReleased",
            Self::KeyFromElsewhere => "keyFromElsewhere",
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::KeyReleased => "a private key of this DID was released by this VTA before",
            Self::KeyFromElsewhere => {
                "this DID has a key, a passkey for one, that this VTA does not itself hold"
            }
        }
    }
}

/// What was found, and whether the granter may be told: `true` where it can
/// reach a context it was found in.
pub(crate) type Found = BTreeMap<Exposure, bool>;

/// What this VTA knows of `did`'s keys being in hands other than the granter's.
/// Empty for a DID it keeps no key and no document of.
pub(crate) async fn exposure(
    state: &AppState,
    granter: &AuthClaims,
    did: &str,
) -> Result<Found, AppError> {
    let reach = |context: Option<&str>| match context {
        Some(context) => granter.has_context_access(context),
        None => granter.is_super_admin(),
    };
    let mut out = Found::new();
    let mut found = |what: Exposure, told: bool| *out.entry(what).or_default() |= told;
    let held = HeldDocuments::of(PersonaStores::from_state(state)).await?;
    let documents: Vec<&HeldDocument> = held.documents_of(did).collect();
    // Each of its keys, and whether the granter reaches it.
    let mut its_keys = HashMap::new();
    for (_, raw) in state
        .keys_ks
        .prefix_iter_raw(crate::keys::store_key(""))
        .await?
    {
        let Ok(record) = serde_json::from_slice::<vta_sdk::keys::KeyRecord>(&raw) else {
            continue;
        };
        let material = KeyMaterial::of(&record);
        let is_its = key_identifiers(&record).is_some_and(|ids| ids.iter().any(|id| id == did))
            || documents.iter().any(|kept| {
                record
                    .key_id
                    .split_once('#')
                    .is_some_and(|(named, _)| named == kept.did)
                    || kept
                        .document
                        .as_ref()
                        .zip(material.as_ref())
                        .is_some_and(|(d, m)| {
                            super::context_secrets_release::document_names_key(d, m)
                        })
            });
        if is_its {
            let told = reach(record.context_id.as_deref());
            if record.origin == vta_sdk::keys::KeyOrigin::Imported {
                found(Exposure::KeyFromElsewhere, told);
            }
            its_keys.insert(record.key_id, told);
        }
    }
    #[cfg(feature = "webvh")]
    {
        let keys = crate::operations::did_webvh::log_check::Held::load(&state.keys_ks).await?;
        for kept in documents
            .iter()
            // A did:webs changes only by keys made here.
            .filter(|kept| kept.did.starts_with("did:webvh:"))
        {
            let all_held = kept
                .document
                .as_ref()
                .is_some_and(|d| keys.holds_all_of(&kept.did, d));
            if !all_held {
                found(Exposure::KeyFromElsewhere, reach(kept.context.as_deref()));
            }
        }
    }
    if its_keys.is_empty() {
        return Ok(out);
    }
    let released: Vec<_> = super::audit::successful_rows(&state.audit_ks, "key.secret_export")
        .await?
        .into_iter()
        .filter(|row| {
            row.resource
                .as_deref()
                .is_some_and(|key| its_keys.contains_key(key))
        })
        .collect();
    // To the granter, who knows, or to the DID itself, whose key it is.
    for row in released
        .iter()
        .filter(|row| row.actor != granter.did && row.actor != did)
    {
        let told = row
            .resource
            .as_deref()
            .and_then(|key| its_keys.get(key).copied())
            .unwrap_or_default();
        found(Exposure::KeyReleased, told);
    }
    // The rows go with the audit log's retention; this mark stays, and does not
    // say whose release it was.
    #[cfg(feature = "webvh")]
    if released.is_empty() {
        for kept in &documents {
            if crate::webvh_store::secrets_exported(&state.webvh_ks, &kept.did)
                .await?
                .is_some()
            {
                found(Exposure::KeyReleased, reach(kept.context.as_deref()));
            }
        }
    }
    Ok(out)
}

/// Add to the answer `body` of a write of `did`'s entry what [`exposure`]
/// finds and the granter may be told, and audit it. The entry stands either way.
pub(crate) async fn note_on_entry(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
    channel: &str,
    body: &mut Value,
) {
    let found = note(state, auth, did, channel).await;
    if found.is_empty() {
        return;
    }
    let warnings: Vec<Value> = found
        .iter()
        .map(|e| json!({ "code": e.code(), "message": e.text() }))
        .collect();
    if let Some(body) = body.as_object_mut() {
        let ext = body.entry("ext").or_insert_with(|| json!({}));
        if let Some(ext) = ext.as_object_mut() {
            ext.insert(
                EXT.into(),
                json!({
                    "warnings": warnings,
                    "advice": "Whoever has such a key can act with this entry. Rotate the DID's \
                               keys and remove those you do not recognise, or revoke the entry",
                }),
            );
        }
    }
}

/// [`note_on_entry`] without an answer to add to: for a DID an approver set
/// comes to name. What the granter may be told.
pub(crate) async fn note(
    state: &AppState,
    auth: &AuthClaims,
    did: &str,
    channel: &str,
) -> BTreeSet<Exposure> {
    if super::standing_documents::same_identity(did, &auth.did) {
        return BTreeSet::new();
    }
    let found = match exposure(state, auth, did).await {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(error = %e, did, "whether a subject's keys are in other hands could not be read");
            return BTreeSet::new();
        }
    };
    if found.is_empty() {
        return BTreeSet::new();
    }
    let codes: Vec<&str> = found.keys().map(|e| e.code()).collect();
    let codes = codes.join(",");
    tracing::warn!(
        audit = true,
        did = %auth.did,
        subject = did,
        channel,
        found = codes,
        "a DID given authority here has keys that may be in other hands"
    );
    crate::audit::record_with_detail_best_effort(
        &state.audit_sink,
        ACTION,
        &auth.did,
        Some(did),
        "warning",
        Some(channel),
        None,
        Some(&codes),
    )
    .await;
    found
        .into_iter()
        .filter_map(|(what, told)| told.then_some(what))
        .collect()
}
