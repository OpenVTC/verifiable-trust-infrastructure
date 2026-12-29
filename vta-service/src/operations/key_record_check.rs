//! The key records of the DIDs this VTA holds, held to what the DIDs say.
//!
//! A key record is stored under the verification method it signs as, so the
//! record and the DID's own document name one key, and the record lies in the
//! DID's context. One that does not was written for another key: signing as that
//! method uses the wrong key, or another context's.
//!
//! Nothing here changes a record. Which of the two is right is for an operator
//! to say, so each is reported: in the log at every start
//! ([`report_key_records`]), and by `vta keys check`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use vta_sdk::keys::{KeyRecord, KeyStatus};

use crate::error::AppError;
use crate::operations::did_webvh::method_ids::carries;
use crate::operations::protocol::document::current_document_from_log;
use crate::store::KeyspaceHandle;
#[cfg(feature = "webs")]
use crate::webs_store;
use crate::webvh_store;

/// The mark of a rotation's inert copy of a key, in a record id.
const STAGED: &str = "@rotating-";

/// What a key record says that its DID does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The DID's current document gives the method another key.
    OtherKey { recorded: String },
    /// The record is in another context than its DID.
    OtherContext { recorded: String, did_is_in: String },
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherKey { recorded } => write!(
                f,
                "it holds the key {recorded}, and the DID's document gives this method another"
            ),
            Self::OtherContext {
                recorded,
                did_is_in,
            } => write!(
                f,
                "it is in context `{recorded}`, and the DID is in context `{did_is_in}`"
            ),
        }
    }
}

/// A key record the check has something to say of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub key_id: String,
    pub problems: Vec<Problem>,
}

/// What an operator does about a finding.
pub const ADVICE: &str = "Nothing was changed. Do not sign with, rotate or export this key until \
    it is settled. Where the DID was made from a template by an old version, its records may only \
    be misnamed: `pnm did-mgmt dids realign-keys <did> --dry-run` says so. Otherwise look in the audit log \
    for what the context the record is in did (`did.create`), and restore a backup made before \
    it, or give the DID a new key. The steps are in docs/02-vta/did-webvh-update.md#key-records";

/// A DID held here: its context, and its document where it is stored.
struct Held {
    context_id: Option<String>,
    document: Option<Value>,
}

/// Every key record of a DID held here that does not say what the DID does.
///
/// `own_did` is this VTA's own DID, whose log a VTA in an enclave keeps beside
/// its keys.
pub async fn check_key_records(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    webs_ks: Option<&KeyspaceHandle>,
    own_did: Option<&str>,
) -> Result<Vec<Finding>, AppError> {
    let mut held: HashMap<String, Held> = HashMap::new();
    for record in webvh_store::list_dids(webvh_ks).await? {
        let document = match webvh_store::get_did_log(webvh_ks, &record.did).await? {
            Some(log) => document_of(&record.did, &log),
            None => None,
        };
        let context_id = Some(record.context_id);
        held.insert(
            record.did,
            Held {
                context_id,
                document,
            },
        );
    }
    #[cfg(not(feature = "webs"))]
    let _ = webs_ks;
    #[cfg(feature = "webs")]
    if let Some(webs_ks) = webs_ks {
        for record in webs_store::list(webs_ks).await? {
            held.insert(
                record.did,
                Held {
                    context_id: Some(record.context_id),
                    document: None,
                },
            );
        }
    }
    if let Some(own) = own_did {
        let own = crate::self_keys::key_record_did_for(own, Some(webvh_ks)).await;
        if let std::collections::hash_map::Entry::Vacant(entry) = held.entry(own) {
            let own = entry.key();
            let log = match webvh_store::get_did_log(webvh_ks, own).await? {
                Some(log) => Some(log),
                None => keys_ks
                    .get_raw(OWN_LOG)
                    .await?
                    .and_then(|raw| String::from_utf8(raw.to_vec()).ok()),
            };
            let document = log.and_then(|log| document_of(own, &log));
            entry.insert(Held {
                context_id: None,
                document,
            });
        }
    }

    let mut records = Vec::new();
    for (key, value) in keys_ks.prefix_iter_raw("key:").await? {
        match serde_json::from_slice::<KeyRecord>(&value) {
            Ok(record) => records.push(record),
            Err(e) => tracing::warn!(
                key = %String::from_utf8_lossy(&key).escape_debug(), error = %e,
                "a key record cannot be read"
            ),
        }
    }
    // The keys a rotation not finished yet has published already: until it is,
    // the method's record is the key it replaces.
    let staged: HashSet<(&str, &str)> = records
        .iter()
        .filter_map(|r| {
            let (method, _) = r.key_id.split_once(STAGED)?;
            Some((method, r.public_key.as_str()))
        })
        .collect();

    let mut findings = Vec::new();
    for record in &records {
        let Some((did, fragment)) = record.key_id.split_once('#') else {
            continue;
        };
        let mut problems = Vec::new();
        let is_method = !fragment.contains('@');
        let active = record.status == KeyStatus::Active;
        if let Some(held) = held.get(did) {
            let listed = held
                .document
                .as_ref()
                .filter(|_| is_method)
                .and_then(|d| method(d, did, &record.key_id));
            // A record that is revoked signs nothing, and one for a method the
            // document no longer lists stands for none: an operator settled it.
            let settled = !active && listed.is_none() && held.document.is_some();
            if !settled
                && let (Some(recorded), Some(did_is_in)) = (&record.context_id, &held.context_id)
                && recorded != did_is_in
            {
                problems.push(Problem::OtherContext {
                    recorded: recorded.clone(),
                    did_is_in: did_is_in.clone(),
                });
            }
            if let Some(method) = listed
                && !carries(method, &record.public_key)
                && !staged
                    .iter()
                    .any(|(id, key)| *id == record.key_id && carries(method, key))
            {
                problems.push(Problem::OtherKey {
                    recorded: record.public_key.clone(),
                });
            }
        }
        if is_method && active && !named_by_its_key(did, fragment, &record.public_key) {
            problems.push(Problem::OtherKey {
                recorded: record.public_key.clone(),
            });
        }
        if !problems.is_empty() {
            findings.push(Finding {
                key_id: record.key_id.clone(),
                problems,
            });
        }
    }
    Ok(findings)
}

/// Where a VTA in an enclave keeps its own DID's log, in the keys keyspace.
const OWN_LOG: &str = "tee:did_log";

fn document_of(did: &str, log: &str) -> Option<Value> {
    current_document_from_log(log)
        .inspect_err(|e| {
            tracing::warn!(did, error = %e, "the DID's stored log cannot be read; its key records are not compared with it");
        })
        .ok()
}

/// The method `document` gives the id `key_id`, declared or embedded.
fn method<'a>(document: &'a Value, did: &str, key_id: &str) -> Option<&'a Value> {
    crate::operations::did_webvh::method_ids::defined_methods(document).find(|m| {
        m.get("id").and_then(Value::as_str).is_some_and(|id| {
            id == key_id
                || id
                    .strip_prefix('#')
                    .is_some_and(|f| key_id.strip_prefix(did) == Some(&format!("#{f}")))
        })
    })
}

/// Whether a method that is named by its key names `public_key`. True of a
/// method named otherwise.
fn named_by_its_key(did: &str, fragment: &str, public_key: &str) -> bool {
    if let Some(key) = did.strip_prefix("did:key:") {
        // `#key-0` is what this VTA's own did:key signing key is stored as.
        return match fragment {
            "key-0" => key == public_key,
            f if f.starts_with('z') => f == public_key,
            _ => true,
        };
    }
    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:") && fragment.len() == 44 && fragment.starts_with('D') {
        return crate::operations::did_webs::ed25519_qb64(public_key)
            .is_ok_and(|qb64| qb64 == fragment);
    }
    true
}

/// Say in the log what [`check_key_records`] finds. For a start: it never
/// stops one.
pub async fn report_key_records(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    webs_ks: Option<&KeyspaceHandle>,
    own_did: Option<&str>,
) {
    match check_key_records(keys_ks, webvh_ks, webs_ks, own_did).await {
        Ok(findings) => {
            for finding in findings {
                tracing::error!(
                    security_alert = true,
                    key_id = %finding.key_id.escape_debug(),
                    "this key record does not match its DID: {}. {ADVICE}",
                    joined(&finding.problems)
                );
            }
        }
        Err(e) => tracing::error!(error = %e, "the key records could not be checked"),
    }
}

/// `problems` as one line.
#[must_use]
pub fn joined(problems: &[Problem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}
