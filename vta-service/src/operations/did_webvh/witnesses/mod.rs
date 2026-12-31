//! The did:webvh witnesses this VTA may use: the list of their services, and
//! asking one for its proof of a log entry.
//!
//! A witness is a separate party with its own key. Its service
//! (`webvh-witness`) checks a DID's log and signs the new entry's versionId, and a
//! resolver accepts the entry once enough of the log's witnesses have. A log names
//! a witness only by its `did:key`, which has no address, so each VTA keeps a list
//! of the services it may use ([`crate::witness_store`]). Only a super
//! administrator changes it, and nothing in a request to change a DID can add to it.
//!
//! A witness goes on the list only once its service has shown that it lets this VTA
//! ask ([`check_access`]). An update may still not set witnesses
//! (`update::validate`); this is what that support is built on.

pub mod proof;

use std::future::Future;

use didwebvh_rs::DIDWebVHState;
use tracing::info;
use vti_specs::webvh::witness::sign::v0_1 as sign;

use crate::auth::AuthClaims;
use crate::error::{AppError, bad_gateway_error};
use crate::store::KeyspaceHandle;
use crate::webvh_host::{Answer, WebvhHostClient};
use crate::witness_store::{self, WitnessService};
use proof::{EntryWitnessing, ProofRefused, VerifiedWitnessProof};

/// The longest name a witness may have in the list.
const MAX_NAME_LEN: usize = 64;

/// What [`check_access`] sends for a log. No parser takes it for one, so a service
/// that checks what it signs refuses it, and signs nothing.
const NOT_A_LOG: &str = "this is not a did:webvh log";
const NOT_A_VERSION: &str = "0-access-check";

/// A way to ask one witness service to sign: [`WebvhHostClient`], or a test's.
pub trait AskWitness: Sync {
    fn sign(
        &self,
        request: &sign::Payload,
    ) -> impl Future<Output = Result<Answer<sign::Response>, AppError>> + Send;
}

impl AskWitness for WebvhHostClient<'_> {
    async fn sign(&self, request: &sign::Payload) -> Result<Answer<sign::Response>, AppError> {
        self.witness_sign(request).await
    }
}

/// Why a witness gave no proof for an entry.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WitnessError {
    /// The service does not let this VTA use that witness.
    #[error("the witness service does not let this VTA ask that witness: {0}")]
    NotAuthorized(String),
    /// The service holds no such witness.
    #[error("the witness service does not hold that witness: {0}")]
    UnknownWitness(String),
    /// The service refused the entry, or for a reason this VTA does not know.
    #[error("the witness refused the entry: {message} [{code}]")]
    Refused { code: String, message: String },
    /// No usable answer: the service is down, slow or overloaded, or what came
    /// back was not its answer to this request.
    #[error("the witness gave no answer: {0}")]
    NoAnswer(AppError),
    /// It answered with something that is not its proof for the entry.
    #[error("the witness's proof was not accepted: {0}")]
    BadProof(#[from] ProofRefused),
}

impl From<WitnessError> for AppError {
    fn from(e: WitnessError) -> Self {
        let text = e.to_string();
        match e {
            WitnessError::NotAuthorized(_) => AppError::Forbidden(text),
            WitnessError::UnknownWitness(_) => AppError::NotFound(text),
            WitnessError::NoAnswer(e) => e,
            WitnessError::Refused { .. } | WitnessError::BadProof(_) => bad_gateway_error(text),
        }
    }
}

fn refusal(code: String, message: String) -> WitnessError {
    match code.rsplit(':').next().unwrap_or_default() {
        "permissionDenied" | "forbidden" | "unauthorized" => WitnessError::NotAuthorized(message),
        "notFound" => WitnessError::UnknownWitness(message),
        "unavailable" | "rateLimited" => {
            WitnessError::NoAnswer(AppError::ResourceExhausted(message))
        }
        _ => WitnessError::Refused { code, message },
    }
}

/// The service's own id for a witness: its key, without `did:key:`.
fn request(witness_did: &str, version_id: &str, log: &str) -> Result<sign::Payload, AppError> {
    serde_json::from_value(serde_json::json!({
        "witnessId": witness_did.strip_prefix("did:key:").unwrap_or(witness_did),
        "versionId": version_id,
        "logContent": log,
    }))
    .map_err(|e| AppError::Internal(format!("cannot build a webvh/witness/sign request: {e}")))
}

/// Whether the service lets this VTA ask `witness_did`, without getting a
/// signature: it is sent something that is not a log. A service decides who may
/// ask, and which witnesses it holds, before it reads the log
/// (`webvh/witness/sign/0.1`), so `invalidLog` says that both are in order.
pub async fn check_access(
    service: &impl AskWitness,
    witness_did: &str,
) -> Result<(), WitnessError> {
    let request = request(witness_did, NOT_A_VERSION, NOT_A_LOG).map_err(WitnessError::NoAnswer)?;
    match service
        .sign(&request)
        .await
        .map_err(WitnessError::NoAnswer)?
    {
        Answer::Refused { code, .. } if code == "webvh/witness/sign:invalidLog" => Ok(()),
        Answer::Refused { code, message } => Err(refusal(code, message)),
        // It would sign anything, so its proofs say nothing about a log.
        Answer::Done(_) => Err(WitnessError::Refused {
            code: "signedWithoutChecking".into(),
            message: "the service signed something that is not a log".into(),
        }),
    }
}

/// Ask `witness_did` for its proof of the last entry of `log`, and check it.
///
/// `log` is the text of `state`, whose last entry is not published yet. One try:
/// when to ask again is the caller's to decide, and asking twice is harmless,
/// because a witness signs one entry per version and signs that one again.
pub async fn ask_for_proof(
    service: &impl AskWitness,
    witness_did: &str,
    state: &DIDWebVHState,
    log: &str,
) -> Result<VerifiedWitnessProof, WitnessError> {
    let witnessing = state
        .log_entries()
        .last()
        .map(EntryWitnessing::of)
        .transpose()?
        .flatten()
        .ok_or(ProofRefused::NotAWitness)?;
    let request =
        request(witness_did, witnessing.version_id(), log).map_err(WitnessError::NoAnswer)?;
    let response = match service
        .sign(&request)
        .await
        .map_err(WitnessError::NoAnswer)?
    {
        Answer::Done(response) => response,
        Answer::Refused { code, message } => return Err(refusal(code, message)),
    };
    let proof = serde_json::to_value(&response.proof)
        .map_err(|e| ProofRefused::Malformed(e.to_string()))?;
    let proof = witnessing.verify(&proof)?;
    // Another witness of the log is not the one asked: its proof is its own to give.
    if proof.witness_did() != witness_did {
        return Err(ProofRefused::NotAWitness.into());
    }
    Ok(proof)
}

fn check_name(name: &str) -> Result<(), AppError> {
    let ok = (1..=MAX_NAME_LEN).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b));
    if ok {
        return Ok(());
    }
    Err(AppError::Validation(format!(
        "a witness's name has 1 to {MAX_NAME_LEN} lowercase letters, digits, `-`, `_` or `.`, and \
         starts with a letter or digit"
    )))
}

/// `key` as a log names a witness: `did:key:z6Mk…`, given with or without
/// `did:key:`. Only Ed25519, the one key type every did:webvh version lets a
/// witness sign with.
pub fn witness_did(key: &str) -> Result<String, AppError> {
    let multibase = key.strip_prefix("did:key:").unwrap_or(key);
    vta_sdk::did_key::decode_ed25519_public_key_multibase(multibase)
        .ok()
        .map(|raw| vta_sdk::did_key::ed25519_multibase_pubkey(&raw))
        .filter(|canonical| canonical == multibase)
        .map(|canonical| format!("did:key:{canonical}"))
        .ok_or_else(|| {
            AppError::Validation(
                "a witness key is an Ed25519 public key, as `z6Mk…` or `did:key:z6Mk…`".into(),
            )
        })
}

/// Refuse a name or a key the list has already. One key under two names would look
/// like two witnesses, and count once.
async fn refuse_listed(ks: &KeyspaceHandle, name: &str, witness: &str) -> Result<(), AppError> {
    for listed in witness_store::list_services(ks).await? {
        if listed.name == name {
            return Err(AppError::Conflict(format!(
                "a witness named {name} is on the list already; remove it first to change it"
            )));
        }
        if listed.witness_did == witness {
            return Err(AppError::Conflict(format!(
                "that witness key is on the list already, as {}",
                listed.name
            )));
        }
    }
    Ok(())
}

/// Put a witness on the list, once `service` has shown that this VTA may ask it.
/// Super administrator only. The caller audits it.
pub async fn add_witness(
    webvh_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    name: &str,
    service_did: &str,
    witness_key: &str,
    service: &impl AskWitness,
    channel: &str,
) -> Result<WitnessService, AppError> {
    auth.require_super_admin()?;
    check_name(name)?;
    let witness = witness_did(witness_key)?;
    refuse_listed(webvh_ks, name, &witness).await?;

    check_access(service, &witness).await?;

    // The service took its time: ask again whether the caller may, and whether the
    // list has changed.
    crate::auth::standing::recheck(auth).await?;
    refuse_listed(webvh_ks, name, &witness).await?;
    let added = WitnessService::new(
        name.to_string(),
        service_did.to_string(),
        witness,
        crate::clock::now_secs_u64(),
    );
    witness_store::store_service(webvh_ks, &added).await?;
    info!(channel, name, service_did, witness_did = %added.witness_did, "webvh witness added");
    Ok(added)
}

/// The witnesses on the list, by name. Any authenticated caller, as for the
/// hosting servers: each one's DID and key are public.
pub async fn list_witnesses(
    webvh_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    channel: &str,
) -> Result<Vec<WitnessService>, AppError> {
    let listed = witness_store::list_services(webvh_ks).await?;
    info!(channel, caller = %auth.did, count = listed.len(), "webvh witnesses listed");
    Ok(listed)
}

/// Take a witness off the list, and return what it was. Super administrator only.
/// The caller audits it.
pub async fn remove_witness(
    webvh_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    name: &str,
    channel: &str,
) -> Result<WitnessService, AppError> {
    auth.require_super_admin()?;
    let removed = witness_store::get_service(webvh_ks, name)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("no witness named {name} is on the list")))?;
    witness_store::delete_service(webvh_ks, name).await?;
    info!(channel, name, "webvh witness removed");
    Ok(removed)
}

#[cfg(test)]
mod tests;
