//! Pure validators for caller-supplied input to the update path:
//! DID document shape, watcher URLs, witness configuration.

use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::witness::Witnesses;
use serde_json::Value;

use super::errors::UpdateDidWebvhError;

/// Validate a caller-supplied DID document for update.
///
/// Checks:
/// 1. `document.id` equals `existing_did` — operators cannot rename a DID
///    via update; the DID is immutable for the lifetime of the document.
/// 2. `@context` is present (JSON-LD shape).
/// 3. `verificationMethod`, if present, is an array; every entry has the
///    minimum required fields (`id`, `type`, `controller`,
///    `publicKeyMultibase`). Externally-hosted public keys are allowed —
///    the VTA does not require it to have minted them — but the entry's
///    shape has to be well-formed.
///
/// Returns the document unchanged so callers can chain.
pub(in crate::operations::did_webvh) fn validate_document_for_update(
    document: Value,
    existing_did: &str,
) -> Result<Value, UpdateDidWebvhError> {
    let obj = document.as_object().ok_or_else(|| {
        UpdateDidWebvhError::InvalidDocument("document must be a JSON object".into())
    })?;

    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| UpdateDidWebvhError::InvalidDocument("document missing `id`".into()))?;
    if id != existing_did {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "document.id `{id}` does not match existing DID `{existing_did}`"
        )));
    }

    if obj.get("@context").is_none() {
        return Err(UpdateDidWebvhError::InvalidDocument(
            "document missing `@context`".into(),
        ));
    }

    // Every method the document *defines* — in `verificationMethod` or
    // embedded in a relationship — must be this DID's own (`{did}#…`, or a
    // relative `#…`). A method id naming another DID is refused: key records
    // are addressed by method id, so a document that defines
    // `<other DID>#key-0` makes that DID's record — another context's key —
    // look like one of this DID's, and rotate-keys would rewrite it. A
    // relationship may still *reference* another DID's method by string.
    let own_prefix = format!("{existing_did}#");
    let mut defined: Vec<(&str, &Value)> = Vec::new();
    for (field, value) in obj {
        let Some(entries) = value.as_array() else {
            continue;
        };
        let embeds = field == "verificationMethod"
            || matches!(
                field.as_str(),
                "authentication"
                    | "assertionMethod"
                    | "keyAgreement"
                    | "capabilityInvocation"
                    | "capabilityDelegation"
            );
        if embeds {
            defined.extend(
                entries
                    .iter()
                    .filter(|e| e.is_object())
                    .map(|e| (field.as_str(), e)),
            );
        }
    }
    for (field, entry) in &defined {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !(id.starts_with('#') || id.starts_with(&own_prefix)) {
            return Err(UpdateDidWebvhError::InvalidDocument(format!(
                "{field} defines method `{id}`, which is not a method of {existing_did}; a \
                 document may only define its own DID's verification methods"
            )));
        }
    }

    if let Some(vm) = obj.get("verificationMethod") {
        let vms = vm.as_array().ok_or_else(|| {
            UpdateDidWebvhError::InvalidDocument("verificationMethod must be an array".into())
        })?;
        for (i, entry) in vms.iter().enumerate() {
            let entry_obj = entry.as_object().ok_or_else(|| {
                UpdateDidWebvhError::InvalidDocument(format!(
                    "verificationMethod[{i}] is not a JSON object"
                ))
            })?;
            for required in ["id", "type", "controller", "publicKeyMultibase"] {
                if !entry_obj.contains_key(required) {
                    return Err(UpdateDidWebvhError::InvalidDocument(format!(
                        "verificationMethod[{i}] missing `{required}`"
                    )));
                }
            }
        }
    }

    Ok(document)
}

/// Validate caller-supplied watcher URLs.
///
/// Watchers must be `https://` URLs in production builds (`http://` is
/// allowed under `cfg(debug_assertions)` for local dev). Empty list is
/// accepted as the "disable watchers" instruction.
pub(in crate::operations::did_webvh) fn validate_watchers(
    urls: &[String],
) -> Result<(), UpdateDidWebvhError> {
    for url_str in urls {
        let url = url::Url::parse(url_str).map_err(|e| {
            UpdateDidWebvhError::InvalidWatcher(format!("watcher URL `{url_str}`: {e}"))
        })?;
        let scheme_ok =
            matches!(url.scheme(), "https") || (cfg!(debug_assertions) && url.scheme() == "http");
        if !scheme_ok {
            return Err(UpdateDidWebvhError::InvalidWatcher(format!(
                "watcher URL `{url_str}` must use https"
            )));
        }
        if url.fragment().is_some() {
            return Err(UpdateDidWebvhError::InvalidWatcher(format!(
                "watcher URL `{url_str}` must not contain a fragment"
            )));
        }
        if url.query().is_some() {
            return Err(UpdateDidWebvhError::InvalidWatcher(format!(
                "watcher URL `{url_str}` must not contain a query string"
            )));
        }
    }
    Ok(())
}

/// Refuse a caller's witness configuration: this VTA does not collect witness
/// proofs yet, and every entry after the one that names witnesses needs them,
/// the entry that removes the witnesses included. Accepting one would leave a
/// DID that can never be updated again.
///
/// `Witnesses::Empty {}` names no witness, so it is accepted; on a log that
/// already names some, [`refuse_witnessed_log`] refuses the entry.
pub(in crate::operations::did_webvh) fn refuse_witnesses(
    new: &Witnesses,
) -> Result<(), UpdateDidWebvhError> {
    match new {
        Witnesses::Empty {} => Ok(()),
        Witnesses::Value { .. } => Err(UpdateDidWebvhError::InvalidWitness(
            "`witnesses`: this VTA does not yet collect witness proofs for a DID it hosts, so it \
             could publish no entry after this one. Witnesses aren't supported yet; leave the \
             member out. Nothing was changed."
                .into(),
        )),
    }
}

/// Refuse a new entry on a log whose head names witnesses. The entry needs
/// proofs by those witnesses, whatever it changes, and this VTA cannot ask for
/// them yet. Checked before anything is derived, staged or signed.
pub(in crate::operations::did_webvh) fn refuse_witnessed_log(
    did: &str,
    state: &DIDWebVHState,
) -> Result<(), UpdateDidWebvhError> {
    // The witnesses in force at the head are the ones the next entry needs.
    let named = state
        .log_entries()
        .last()
        .and_then(|e| e.validated_parameters.witness.as_ref())
        .and_then(|w| w.witnesses())
        .map_or(0, <[_]>::len);
    if named == 0 {
        return Ok(());
    }
    Err(UpdateDidWebvhError::InvalidWitness(format!(
        "the log of {did} names witnesses ({named}), so its next entry must carry their proofs, \
         and this VTA does not yet collect witness proofs. It can add no entry to this log: no \
         update, key rotation, anchor or deactivation, and not one that removes the witnesses, \
         which needs their proofs too. Nothing was changed; retrying will not help."
    )))
}
