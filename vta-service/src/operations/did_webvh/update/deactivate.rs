//! Deactivating a single-key `did:webvh` this VTA holds (VTI-KEY-064): the method's final,
//! verifiable statement that the identifier confers nothing — a last log entry whose
//! parameters set `deactivated: true` and `updateKeys: []`, signed with a key the log
//! authorizes, pre-rotation ended first where the log uses it (`didwebvh-rs` appends that
//! entry before the final one).
//!
//! Used by `rooms/owner/retire/0.1` (VTI-VTA-021) to end a room's identity. Three steps, so
//! the caller can keep each result before the next ([`check_deactivatable`] before anything
//! is signed, [`deactivate`] signs and keeps the entry locally, [`publish_deactivation`]
//! publishes it to the hosting server and is retried by the caller's retry owner). The
//! record and the log stay: an identifier that resolves to nothing is indistinguishable from
//! an outage (VTI-KEY-064), and withdrawing the record is an administrator's act
//! (VTI-VTA-021).
//!
//! **Authority is the caller's.** Nothing here checks who asks: `rooms/owner/retire` decides
//! from the room's own authority chain and the room key, never from authority to update or
//! delete identifiers in the room's context, which VTI-VTA-021 says retiring must not need.
//! Every other caller of this module would have to make that decision itself.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::multibase_type::Multibase;
use didwebvh_rs::update::{UpdateDIDConfig, update_did};
use vta_support::version_time::next_version_time;

use super::keys::{
    derive_secret_for_handle, load_active_update_key, load_pre_rotation_signing_key,
};
use super::state::{state_from_jsonl, state_to_jsonl};
use crate::operations::did_webvh::concurrency::DID_UPDATE_LOCKS;
use crate::operations::did_webvh::webvh_keys::WebvhKeyHandle;
use crate::webvh_store;

/// Why an identifier cannot be deactivated here: not a `did:webvh` this VTA holds, an
/// identity with key roles (whose history only the key-role append writes), or no key held
/// that the log authorizes. Nothing was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotDeactivatable(pub String);

impl std::fmt::Display for NotDeactivatable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why [`deactivate`] did not deactivate, classified where it failed: a read or a write of
/// this VTA's own store, seed or key derivation that failed (`Store`: a retry may succeed,
/// and a deactivated log is found kept), or an identifier this VTA will not or cannot
/// deactivate as it stands (`Refused`). Crate-private: the public surface keeps
/// [`NotDeactivatable`], whose message is the same either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeactivateFailure {
    Store(String),
    Refused(String),
}

impl DeactivateFailure {
    fn into_message(self) -> String {
        match self {
            Self::Store(m) | Self::Refused(m) => m,
        }
    }

    /// A key-loading failure, classified by what the loader says it was: a persistence,
    /// seed or derivation failure is `Store`; anything else refuses.
    fn of_key_error(e: super::errors::UpdateDidWebvhError, message: String) -> Self {
        match e {
            super::errors::UpdateDidWebvhError::Persistence(_) => Self::Store(message),
            _ => Self::Refused(message),
        }
    }
}

impl From<DeactivateFailure> for NotDeactivatable {
    fn from(f: DeactivateFailure) -> Self {
        NotDeactivatable(f.into_message())
    }
}

/// The deactivating entry, kept as the identifier's local head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deactivated {
    /// The final `did.jsonl` line, `deactivated: true`, as JSON text. Signed once: a repeat
    /// returns the same line.
    pub log_entry: String,
    /// No hosting service publishes the log for this VTA: the party serving it appends the
    /// entry.
    pub serverless: bool,
}

/// The key that signs the next entry of `did`'s log, as [`deactivate`] would choose it: the
/// pre-rotation key the head commits to, else an active update key. `Ok(None)` when the log
/// is already deactivated.
async fn signing_handle(
    deps: &super::super::WebvhDeps<'_>,
    record: &vta_sdk::webvh::WebvhDidRecord,
    state: &didwebvh_rs::DIDWebVHState,
) -> Result<Option<(WebvhKeyHandle, String)>, DeactivateFailure> {
    let Some(last) = state.log_entries().last() else {
        return Err(DeactivateFailure::Refused(format!(
            "{} has no log entries this VTA can read",
            record.did
        )));
    };
    if last.validated_parameters.deactivated == Some(true) {
        return Ok(None);
    }
    match crate::operations::dids::holder_record::refuse_other_owner(deps.webvh_ks, &record.did)
        .await
    {
        Ok(()) => {}
        Err(crate::error::AppError::Conflict(why)) => return Err(DeactivateFailure::Refused(why)),
        Err(e) => {
            return Err(DeactivateFailure::Store(format!(
                "read the holder record of {}: {e}",
                record.did
            )));
        }
    }
    if !vta_key_roles::is_single_key_identity(last.log_entry.get_state()) {
        return Err(DeactivateFailure::Refused(format!(
            "{} is an identity with key roles; its history is written only by the key-role \
             append, which defines no deactivation yet",
            record.did
        )));
    }
    super::validate::refuse_witnessed_log(&record.did, state)
        .map_err(|e| DeactivateFailure::Refused(e.to_string()))?;
    let context = crate::contexts::get_context(deps.contexts_ks, &record.context_id)
        .await
        .map_err(|e| {
            DeactivateFailure::Store(format!("read context `{}`: {e}", record.context_id))
        })?
        .ok_or_else(|| {
            DeactivateFailure::Refused(format!(
                "context `{}` of {} is missing",
                record.context_id, record.did
            ))
        })?;
    let params = &last.validated_parameters;
    let next_hashes: Vec<String> = params
        .next_key_hashes
        .as_ref()
        .map(|a| a.iter().map(|m| m.as_ref().to_string()).collect())
        .unwrap_or_default();
    // A serverless log under pre-rotation takes two entries to deactivate — the teardown of
    // pre-rotation, then the deactivation (`didwebvh-rs` appends both) — and
    // `rooms/owner/retire/0.1` returns one `logEntry`, the final line, for the party serving
    // the log to append. Given only that line it would serve a broken chain, so such a log
    // is refused before anything is signed rather than answered with half of what it needs.
    if !next_hashes.is_empty() && record.server_id == super::super::SERVERLESS_SERVER_ID {
        return Err(DeactivateFailure::Refused(format!(
            "{} is serverless and uses pre-rotation: deactivating it appends two log entries \
             (the end of pre-rotation, then the deactivation), and the answer carries only \
             the final one, so the party serving the log could not append a valid chain",
            record.did
        )));
    }
    let handle = if next_hashes.is_empty() {
        let update_keys: Vec<Multibase> = (*params.active_update_keys).clone();
        load_active_update_key(
            deps.keys_ks,
            deps.key_engine,
            &context.base_path,
            &record.scid,
            &update_keys,
        )
        .await
    } else {
        load_pre_rotation_signing_key(
            deps.keys_ks,
            deps.key_engine,
            &context.base_path,
            &record.scid,
            &next_hashes,
        )
        .await
    }
    .map_err(|e| {
        let message = format!("this VTA holds no key that may update {}: {e}", record.did);
        DeactivateFailure::of_key_error(e, message)
    })?;
    Ok(Some((handle, context.base_path)))
}

/// The record and the parsed log of `did`, or why it is not one this VTA can deactivate.
async fn load(
    deps: &super::super::WebvhDeps<'_>,
    did: &str,
) -> Result<
    (
        vta_sdk::webvh::WebvhDidRecord,
        String,
        didwebvh_rs::DIDWebVHState,
    ),
    DeactivateFailure,
> {
    let record = webvh_store::get_did(deps.webvh_ks, did)
        .await
        .map_err(|e| DeactivateFailure::Store(format!("read {did}: {e}")))?
        .ok_or_else(|| {
            DeactivateFailure::Refused(format!("{did} is not a did:webvh this VTA holds"))
        })?;
    let log = webvh_store::get_did_log(deps.webvh_ks, did)
        .await
        .map_err(|e| DeactivateFailure::Store(format!("read the log of {did}: {e}")))?
        .ok_or_else(|| DeactivateFailure::Refused(format!("this VTA holds no log of {did}")))?;
    let state = state_from_jsonl(&log).map_err(|e| DeactivateFailure::Refused(e.to_string()))?;
    Ok((record, log, state))
}

/// Whether [`deactivate`] can deactivate `did`, read without signing or writing anything
/// (`rooms/owner/retire/0.1` item 2: `notDeactivatable` before anything is signed). An
/// identifier already deactivated is deactivatable: [`deactivate`] returns its entry.
pub async fn check_deactivatable(
    deps: &super::super::WebvhDeps<'_>,
    did: &str,
) -> Result<(), NotDeactivatable> {
    let (record, _, state) = load(deps, did).await?;
    signing_handle(deps, &record, &state)
        .await
        .map(|_| ())
        .map_err(NotDeactivatable::from)
}

/// Sign `did`'s deactivating entry and keep it as the log's local head — not yet published
/// ([`publish_deactivation`]). Under the DID's update lock, so no other entry is appended
/// beside it. A log already deactivated returns its last entry and signs nothing.
///
/// Every handle of the log is superseded once the entry is kept: a deactivated log takes no
/// further entry. The key records and derivation paths are the caller's to retire, after it
/// has kept everything that needs them.
pub async fn deactivate(
    deps: &super::super::WebvhDeps<'_>,
    did: &str,
    actor: &str,
    channel: &str,
) -> Result<Deactivated, NotDeactivatable> {
    deactivate_classified(deps, did, actor, channel)
        .await
        .map_err(NotDeactivatable::from)
}

/// [`deactivate`], its failure classified ([`DeactivateFailure`]): what a retry owner reads
/// to tell a store that failed from an identifier it cannot deactivate.
pub(crate) async fn deactivate_classified(
    deps: &super::super::WebvhDeps<'_>,
    did: &str,
    actor: &str,
    channel: &str,
) -> Result<Deactivated, DeactivateFailure> {
    let _guard = DID_UPDATE_LOCKS.acquire(did).await;
    let (mut record, _, state) = load(deps, did).await?;
    let serverless = record.server_id == super::super::SERVERLESS_SERVER_ID;
    let before = state.log_entries().len();
    let last_line = |state: &didwebvh_rs::DIDWebVHState| -> Result<String, DeactivateFailure> {
        let last = state
            .log_entries()
            .last()
            .ok_or_else(|| DeactivateFailure::Refused(format!("{did} has no log entries")))?;
        serde_json::to_string(&last.log_entry).map_err(|e| {
            DeactivateFailure::Refused(format!("serialise the last entry of {did}: {e}"))
        })
    };
    let Some((handle, base_path)) = signing_handle(deps, &record, &state).await? else {
        return Ok(Deactivated {
            log_entry: last_line(&state)?,
            serverless,
        });
    };
    let secret: Secret =
        derive_secret_for_handle(deps.keys_ks, deps.key_engine, &base_path, &handle)
            .await
            .map_err(|e| {
                let message = format!("derive the update key of {did}: {e}");
                DeactivateFailure::of_key_error(e, message)
            })?;
    // `didwebvh-rs` stamps the deactivating entries `now()` itself; wait out the head's
    // second so they are strictly later than it, as every other entry this VTA appends.
    if let Some(prior) = state.log_entries().last() {
        let _ = next_version_time(Some(prior.log_entry.get_version_time())).await;
    }
    let cfg = UpdateDIDConfig::<Secret, Secret>::builder_generic()
        .state(state)
        .signing_key(secret)
        .deactivate(true)
        .build()
        .map_err(|e| DeactivateFailure::Refused(format!("build the deactivation of {did}: {e}")))?;
    let result = update_did(cfg).await.map_err(|e| {
        DeactivateFailure::Refused(format!("the log of {did} refused deactivation: {e}"))
    })?;
    let log =
        state_to_jsonl(result.state()).map_err(|e| DeactivateFailure::Refused(e.to_string()))?;
    let added = result.state().log_entries().len().saturating_sub(before);
    let entry = serde_json::to_string(result.log_entry()).map_err(|e| {
        DeactivateFailure::Refused(format!("serialise the deactivation of {did}: {e}"))
    })?;

    // Kept before anything else changes: from here the local head is the deactivation.
    webvh_store::store_did_log(deps.webvh_ks, did, &log)
        .await
        .map_err(|e| DeactivateFailure::Store(format!("keep the deactivation of {did}: {e}")))?;
    super::super::refresh_resolver_doc_from_log(deps.did_resolver, did, &log, channel).await;
    crate::operations::did_webvh::webvh_keys::supersede_all(deps.keys_ks, &record.scid)
        .await
        .map_err(|e| DeactivateFailure::Store(format!("supersede the handles of {did}: {e}")))?;
    record.log_entry_count += u32::try_from(added).unwrap_or(1);
    record.pre_rotation_count = 0;
    record.updated_at = crate::clock::now();
    webvh_store::store_did(deps.webvh_ks, &record)
        .await
        .map_err(|e| DeactivateFailure::Store(format!("record the deactivation of {did}: {e}")))?;
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        "did.deactivate",
        actor,
        Some(did),
        "success",
        Some(channel),
        Some(&record.context_id),
        Some("rooms/owner/retire"),
    )
    .await;
    tracing::info!(did, serverless, "did:webvh deactivated (VTI-KEY-064)");
    Ok(Deactivated {
        log_entry: entry,
        serverless,
    })
}

/// Publish `did`'s log — its deactivating entry the head — to the hosting server that
/// publishes it, and record the version it accepted. One attempt; the caller's retry owner
/// repeats it until it is accepted. `Ok(())` for a serverless identifier, which has nobody to
/// publish to.
pub async fn publish_deactivation(
    deps: &super::super::WebvhDeps<'_>,
    vta_did: Option<&str>,
    did: &str,
) -> Result<(), crate::error::AppError> {
    use crate::error::AppError;
    let record = webvh_store::get_did(deps.webvh_ks, did)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("{did} is not a did:webvh this VTA holds")))?;
    if record.server_id == super::super::SERVERLESS_SERVER_ID {
        return Ok(());
    }
    // Handed over since it was signed: publishing it would end the identifier
    // for its new owner.
    crate::operations::dids::holder_record::refuse_other_owner(deps.webvh_ks, &record.did).await?;
    let log = webvh_store::get_did_log(deps.webvh_ks, did)
        .await?
        .ok_or_else(|| AppError::Internal(format!("this VTA holds no log of {did}")))?;
    let head = log
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .ok_or_else(|| AppError::Internal(format!("the log of {did} has no last entry")))?;
    if head["parameters"]["deactivated"].as_bool() != Some(true) {
        return Err(AppError::Conflict(format!(
            "the log of {did} does not end in a deactivation"
        )));
    }
    let server = webvh_store::get_server(deps.webvh_ks, &record.server_id)
        .await?
        .ok_or_else(|| {
            AppError::Conflict(format!(
                "webvh server `{}` that publishes {did} is not registered",
                record.server_id
            ))
        })?;
    let vta_did = vta_did.ok_or_else(|| {
        AppError::Validation(
            "this VTA has no DID of its own to authenticate to the hosting server with".into(),
        )
    })?;
    super::super::publish_log_to_server(deps, vta_did, &server, &record.mnemonic, &log, None)
        .await?;
    if let Some(version) = head["versionId"].as_str() {
        webvh_store::set_published_version(deps.webvh_ks, did, version).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::errors::UpdateDidWebvhError;
    use super::*;

    /// A persistence failure — the key store, the seed or a derivation — is `Store`: retried,
    /// never reported as an identifier that cannot be deactivated.
    #[test]
    fn a_store_seed_or_derivation_failure_is_store() {
        let f = DeactivateFailure::of_key_error(
            UpdateDidWebvhError::Persistence("derive at `m/1'`: the seed did not load".into()),
            "derive the update key of did:webvh:x: …".into(),
        );
        assert_eq!(
            f,
            DeactivateFailure::Store("derive the update key of did:webvh:x: …".into())
        );
    }

    /// A key the log does not authorize, a refusal of the retiring room's key, or a library
    /// refusal is `Refused`.
    #[test]
    fn a_refusal_is_refused() {
        for e in [
            UpdateDidWebvhError::Forbidden("the room is being retired".into()),
            UpdateDidWebvhError::Library("no update key held".into()),
        ] {
            assert!(matches!(
                DeactivateFailure::of_key_error(e, "m".into()),
                DeactivateFailure::Refused(_)
            ));
        }
    }

    /// The public surface keeps the same message, whichever class.
    #[test]
    fn the_public_error_keeps_the_message() {
        for f in [
            DeactivateFailure::Store("keep the deactivation of x: disk".into()),
            DeactivateFailure::Refused("x is not a did:webvh this VTA holds".into()),
        ] {
            let m = match &f {
                DeactivateFailure::Store(m) | DeactivateFailure::Refused(m) => m.clone(),
            };
            assert_eq!(NotDeactivatable::from(f).0, m);
        }
    }
}
