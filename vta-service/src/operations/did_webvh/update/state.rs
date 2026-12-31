//! `did.jsonl` ↔ [`DIDWebVHState`] round-trip + record-by-SCID lookup.

use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::log_entry::LogEntry;
use vta_sdk::webvh::WebvhDidRecord;

use super::errors::UpdateDidWebvhError;
use crate::store::KeyspaceHandle;
use crate::webvh_store;

/// Find a `WebvhDidRecord` by its SCID **or** its full DID.
///
/// The parameter is nominally a SCID — the CLI resolves its `did` argument to a
/// record and passes `record.scid`. But a *remote* caller does not have the SCID:
/// it holds the DID (`did:webvh:<scid>:<host>:<path>`), which is the only
/// identifier it was ever given. The trust-task handler passes that DID straight
/// through, so a lookup that matched SCID alone silently failed for every remote
/// update — the exact case delegated execution exists for.
///
/// So accept both. A full DID carries its SCID as the segment after the method
/// prefix; match on either, and a caller that has one but not the other still
/// resolves. The store is DID-keyed, so a full DID also takes the fast path.
pub(in crate::operations::did_webvh) async fn find_record_by_scid(
    webvh_ks: &KeyspaceHandle,
    scid_or_did: &str,
) -> Result<Option<WebvhDidRecord>, UpdateDidWebvhError> {
    // Fast path: the store is keyed by DID, so if the caller gave us one, use it.
    if scid_or_did.starts_with("did:webvh:")
        && let Some(record) = webvh_store::get_did(webvh_ks, scid_or_did)
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("get_did: {e}")))?
    {
        return Ok(Some(record));
    }

    let all = webvh_store::list_dids(webvh_ks)
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("list_dids: {e}")))?;
    // Match a bare SCID, or a full DID whose SCID segment matches.
    Ok(all
        .into_iter()
        .find(|r| r.scid == scid_or_did || r.did == scid_or_did))
}

/// Resolve a SCID **or** a full `did:webvh:…` to the canonical DID.
///
/// Exists for the REST update route, which is addressed by SCID while the PDP
/// gate's payload — and therefore the consent digest an approver signs — is
/// keyed on the DID, exactly as the trust-task path sends it. Without this the
/// two transports would digest the same update differently, and an approval
/// obtained over one could not be consumed over the other.
pub async fn resolve_webvh_did(
    webvh_ks: &KeyspaceHandle,
    scid_or_did: &str,
) -> Result<String, UpdateDidWebvhError> {
    find_record_by_scid(webvh_ks, scid_or_did)
        .await?
        .map(|r| r.did)
        .ok_or_else(|| UpdateDidWebvhError::NotFound(format!("SCID {scid_or_did} not found")))
}

/// Build a [`DIDWebVHState`] from a stored JSONL log string. Splits on
/// newlines, deserializes each non-empty line as a `LogEntry`, then
/// validates the chain so `validated_parameters` is populated.
pub(in crate::operations::did_webvh) fn state_from_jsonl(
    did_log: &str,
) -> Result<DIDWebVHState, UpdateDidWebvhError> {
    match validated_from_jsonl(did_log)? {
        ValidatedLog::Whole(state) => Ok(state),
        ValidatedLog::WitnessesUnchecked { why, .. } => Err(UpdateDidWebvhError::Library(format!(
            "chain validation: {why}"
        ))),
    }
}

/// [`state_from_jsonl`] for a log with witnesses: `proofs`, the text of its
/// `did-witness.json`, must hold enough of them for every entry that needs any.
pub(in crate::operations::did_webvh) fn state_with_proofs(
    did_log: &str,
    proofs: Option<&str>,
) -> Result<DIDWebVHState, UpdateDidWebvhError> {
    match validated(did_log, proofs)? {
        ValidatedLog::Whole(state) => Ok(state),
        ValidatedLog::WitnessesUnchecked { why, .. } => Err(UpdateDidWebvhError::Library(format!(
            "chain validation: {why}"
        ))),
    }
}

/// The stored log of `did` with its stored witness proofs, validated. `None` when
/// this VTA holds no log for it.
pub async fn stored_state(
    webvh_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<DIDWebVHState>, UpdateDidWebvhError> {
    let persistence =
        |e: vti_common::error::AppError| UpdateDidWebvhError::Persistence(e.to_string());
    let Some(log) = webvh_store::get_did_log(webvh_ks, did)
        .await
        .map_err(persistence)?
    else {
        return Ok(None);
    };
    let proofs = crate::witness_store::get_proofs(webvh_ks, did)
        .await
        .map_err(persistence)?;
    state_with_proofs(&log, proofs.as_deref()).map(Some)
}

/// A log whose every entry verifies: its hash chain, its SCID and its
/// controller's proofs.
pub(in crate::operations::did_webvh) enum ValidatedLog {
    /// And so do the witness proofs its parameters ask for, or they ask for
    /// none.
    Whole(DIDWebVHState),
    /// The log names witnesses, and the proofs it was read with, if any, are not
    /// enough. They are a file of their own beside a published log.
    WitnessesUnchecked { state: DIDWebVHState, why: String },
}

/// Read and validate a JSONL log, telling missing witness proofs apart from an
/// entry that does not verify.
pub(in crate::operations::did_webvh) fn validated_from_jsonl(
    did_log: &str,
) -> Result<ValidatedLog, UpdateDidWebvhError> {
    validated(did_log, None)
}

fn validated(did_log: &str, proofs: Option<&str>) -> Result<ValidatedLog, UpdateDidWebvhError> {
    use didwebvh_rs::log_entry_state::LogEntryValidationStatus;
    let mut state = DIDWebVHState::default();
    for line in did_log.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let entry = LogEntry::deserialize_string(line, None)
            .map_err(|e| UpdateDidWebvhError::Library(format!("parse log entry: {e}")))?;
        let version_number = entry.get_version_id_fields().map(|f| f.0).unwrap_or(0);
        state
            .log_entries_mut()
            .push(didwebvh_rs::log_entry_state::LogEntryState {
                log_entry: entry,
                version_number,
                validation_status:
                    didwebvh_rs::log_entry_state::LogEntryValidationStatus::NotValidated,
                validated_parameters: didwebvh_rs::parameters::Parameters::default(),
            });
    }
    crate::operations::did_webvh::witnesses::proof::put_on(&mut state, proofs)
        .map_err(|e| UpdateDidWebvhError::Library(format!("stored witness proofs: {e}")))?;
    let entries = state.log_entries().len();
    match state.validate() {
        Ok(report) => report
            .assert_complete()
            .map_err(|e| UpdateDidWebvhError::Library(format!("chain validation: {e}")))?,
        Err(e) => {
            // Witness proofs are judged last, once every entry has verified
            // and been marked so: an entry that fails is left unmarked, and
            // the ones after it are dropped.
            let verified = state.log_entries().len() == entries
                && state.log_entries().iter().all(|entry| {
                    matches!(
                        entry.validation_status,
                        LogEntryValidationStatus::LogEntryOnly | LogEntryValidationStatus::Ok
                    )
                });
            let witnessed = state
                .log_entries()
                .iter()
                .any(|entry| entry.validated_parameters.active_witness.is_some());
            return if verified && witnessed {
                Ok(ValidatedLog::WitnessesUnchecked {
                    state,
                    why: e.to_string(),
                })
            } else {
                Err(UpdateDidWebvhError::Library(format!(
                    "chain validation: {e}"
                )))
            };
        }
    }
    Ok(ValidatedLog::Whole(state))
}

/// `state`, already verified, as the one text of it this VTA keeps: written out
/// from what was read, and verified again as that.
pub(in crate::operations::did_webvh) fn normalized(
    state: &DIDWebVHState,
) -> Result<String, UpdateDidWebvhError> {
    let log = state_to_jsonl(state)?;
    let versions = |state: &DIDWebVHState| -> Vec<String> {
        state
            .log_entries()
            .iter()
            .map(|e| e.get_version_id().to_string())
            .collect()
    };
    let (ValidatedLog::Whole(again) | ValidatedLog::WitnessesUnchecked { state: again, .. }) =
        validated_from_jsonl(&log)?;
    if versions(&again) != versions(state) {
        return Err(UpdateDidWebvhError::Library(
            "the log does not read the same once written out".into(),
        ));
    }
    Ok(log)
}

/// Serialize a [`DIDWebVHState`]'s log entries back to JSONL for
/// persistence in the webvh store.
pub(in crate::operations::did_webvh) fn state_to_jsonl(
    state: &DIDWebVHState,
) -> Result<String, UpdateDidWebvhError> {
    let mut out = String::new();
    for entry in state.log_entries() {
        let line = serde_json::to_string(&entry.log_entry)
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("serialize log entry: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use vti_common::config::StoreConfig as VtiStoreConfig;

    async fn setup_ks() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::WEBVH).unwrap();
        (dir, ks)
    }

    fn record(scid: &str, did: &str) -> WebvhDidRecord {
        WebvhDidRecord {
            did: did.into(),
            server_id: "serverless".into(),
            mnemonic: "irrelevant".into(),
            scid: scid.into(),
            context_id: "vta".into(),
            portable: true,
            log_entry_count: 1,
            pre_rotation_count: 0,
            next_fragment_id: 0,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        }
    }

    /// The property `run_update`'s key-handle canonicalization relies on: whether
    /// looked up by full DID (delegated path) or bare SCID (CLI path), the record
    /// returned carries the SAME canonical bare `scid`. Keying `webvh_keys` off
    /// `record.scid` therefore lands in one keyspace regardless of caller — the
    /// fix for the #659 keyspace bifurcation.
    #[tokio::test]
    async fn both_identifier_forms_resolve_to_the_same_canonical_scid() {
        let (_dir, ks) = setup_ks().await;
        let scid = "QmScidHash";
        let did = "did:webvh:QmScidHash:webvh.example.com:agent";
        webvh_store::store_did(&ks, &record(scid, did))
            .await
            .unwrap();

        let by_did = find_record_by_scid(&ks, did)
            .await
            .unwrap()
            .expect("lookup by full DID resolves");
        let by_scid = find_record_by_scid(&ks, scid)
            .await
            .unwrap()
            .expect("lookup by bare SCID resolves");

        // The canonical bare SCID is identical for both entry forms — so the
        // webvh_keys prefix built from `record.scid` never bifurcates.
        assert_eq!(by_did.scid, scid);
        assert_eq!(by_scid.scid, scid);
        assert_eq!(by_did.scid, by_scid.scid);
    }
}
