//! Consent records — ISO/IEC 27560 consent receipts expressed with the W3C
//! DPV vocabulary (task 1.3.5,
//! `docs/05-design-notes/vti-credential-architecture.md` §7a).
//!
//! Consent is a **first-class, persisted, signed, withdrawable, auditable
//! record** — not an ephemeral parameter. Every disclosure the VTA makes on
//! the holder's behalf is gated by one of these records. The shape follows a
//! pragmatic 27560/DPV subset: a `dpv:ConsentRecord` naming the holder as
//! `dpv:hasDataSubject`, a `dpv:hasProcess` describing *what* (the reveal set
//! `dpv:hasPersonalData`), *to whom* (`dpv:hasRecipient`), *why*
//! (`dpv:hasPurpose`), *how* (`dpv:hasProcessing = dpv:Disclose`), and *until
//! when* (`dpv:hasStorageCondition.dct:valid`), plus a `dpv:hasStatus` event
//! log (`dpv:ConsentGiven`, later possibly `dpv:ConsentWithdrawn`).
//!
//! ## Non-repudiation from day one
//!
//! Every record carries a holder `eddsa-jcs-2022` Data Integrity proof,
//! signed with the holder's VTA-managed key. So a consent record is a
//! **signed consent receipt**: the holder cannot later deny it, and any party
//! can verify it offline. The proof is the non-repudiation anchor — [`get`]
//! re-verifies it on every read, and [`authorizes`] is only ever called on a
//! record that [`get`] has already verified.
//!
//! ## Storage
//!
//! Records live in the existing `vault` keyspace under the disjoint
//! `consent:<id>` key namespace — mirroring the `cred:<id>` (primary) and
//! `idx:<…>` (secondary index) namespaces the credential store already uses,
//! and the `vault:<id>` namespace the password-manager `VaultEntry` records
//! use. The whole record value (which carries the holder DID, the verifier
//! DID, and the reveal set) is encrypted at rest by the keyspace's
//! AES-256-GCM wrapper.
//!
//! ## Security / privacy invariants (`vti-credential-architecture.md` §14)
//!
//! - [`list`] / [`get`] are the **holder's own local audit surface** — never
//!   a cross-trust-boundary enumeration. They scan only this VTA's own
//!   `consent:` namespace; there is no wire endpoint that returns them.
//! - [`authorizes`] returns `true` **only** for a record that is bound to the
//!   credential being presented (`dct:source` matches — consent is
//!   per-credential, §13), is given (latest status `dpv:ConsentGiven`, not
//!   withdrawn), unexpired (`dct:valid > now`), whose `dpv:hasRecipient`
//!   matches the verifier, and whose `dpv:hasPersonalData` is a superset of
//!   the requested claims. An expired or withdrawn record authorizes
//!   **nothing**.
//! - [`withdraw`] appends a re-signed `dpv:ConsentWithdrawn` status event;
//!   the record stays for audit but no longer authorizes disclosure.

use affinidi_data_integrity::{
    DataIntegrityProof, SignOptions, VerifyOptions, crypto_suites::CryptoSuite,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The DPV `@context` URL. The pragmatic 27560/DPV subset uses DPV terms
/// (`dpv:…`) and Dublin Core terms (`dct:…`).
const DPV_CONTEXT: &str = "https://w3id.org/dpv";
/// Dublin Core terms context — supplies `dct:identifier`, `dct:conformsTo`,
/// `dct:valid`, `dct:date`.
const DCT_CONTEXT: &str = "http://purl.org/dc/terms/";
/// The schema the record conforms to (`dct:conformsTo`). Names the
/// 27560/DPV consent-record guide this shape is a subset of.
const CONFORMS_TO: &str = "https://w3c.github.io/dpv/guides/consent-27560";

/// Primary-key prefix for consent records. Disjoint from `cred:` /
/// `idx:` (the credential store) and `vault:` (the password manager).
const RECORD_PREFIX: &str = "consent:";

/// `consent:<id>` — the primary key for one consent record.
fn record_key(id: &str) -> Vec<u8> {
    format!("{RECORD_PREFIX}{id}").into_bytes()
}

/// A single `dpv:hasStatus` event. The status log is append-only: the record
/// is born with `dpv:ConsentGiven` and may later gain a `dpv:ConsentWithdrawn`
/// event. The *latest* event is authoritative for [`authorizes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentStatusEvent {
    /// `dpv:ConsentGiven` or `dpv:ConsentWithdrawn`.
    #[serde(rename = "@type")]
    pub event_type: ConsentStatusType,
    /// RFC-3339 timestamp of the event (`dct:date`).
    #[serde(rename = "dct:date")]
    pub date: String,
}

/// The lifecycle status of a consent record's latest event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsentStatusType {
    /// Consent has been given and (subject to expiry) authorizes disclosure.
    #[serde(rename = "dpv:ConsentGiven")]
    ConsentGiven,
    /// Consent has been withdrawn; the record is retained for audit but no
    /// longer authorizes any disclosure.
    #[serde(rename = "dpv:ConsentWithdrawn")]
    ConsentWithdrawn,
}

/// The `dpv:hasStorageCondition` — currently just the validity window
/// (`dct:valid`, an RFC-3339 expiry). An expired record authorizes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCondition {
    /// RFC-3339 expiry. `authorizes` requires `now < dct:valid`.
    #[serde(rename = "dct:valid")]
    pub valid: String,
}

/// The `dpv:hasProcess` block — the *what / to whom / why / how / until*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentProcess {
    #[serde(rename = "@type")]
    pub type_: ProcessType,
    /// The verifier's stated purpose, shown to the holder (purpose binding).
    #[serde(rename = "dpv:hasPurpose")]
    pub purpose: String,
    /// The **specific credential** this consent authorizes a disclosure *from*
    /// (`dct:source` — the held credential's local id). Consent is
    /// **per-credential** (`vti-credential-architecture.md` §13, §7): a record
    /// captured to disclose claims of credential X never authorizes disclosing
    /// a *different* credential, even one whose claim names overlap. The reveal
    /// set below is interpreted as claim names *of this credential*.
    #[serde(rename = "dct:source")]
    pub credential: String,
    /// The reveal set — the exact claim names being disclosed.
    #[serde(rename = "dpv:hasPersonalData")]
    pub personal_data: Vec<String>,
    /// The verifier DID the disclosure is authorized *to*.
    #[serde(rename = "dpv:hasRecipient")]
    pub recipient: String,
    /// Always `dpv:Disclose` for a presentation-consent record.
    #[serde(rename = "dpv:hasProcessing")]
    pub processing: ProcessingType,
    /// Validity / storage condition (carries `dct:valid`).
    #[serde(rename = "dpv:hasStorageCondition")]
    pub storage_condition: StorageCondition,
}

/// `@type` of the process block. Fixed to `dpv:Process`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessType {
    #[serde(rename = "dpv:Process")]
    Process,
}

/// The processing operation. Fixed to `dpv:Disclose` for disclosure consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessingType {
    #[serde(rename = "dpv:Disclose")]
    Disclose,
}

/// `@type` of the record. Fixed to `dpv:ConsentRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordType {
    #[serde(rename = "dpv:ConsentRecord")]
    ConsentRecord,
}

/// An ISO/IEC 27560 consent record (W3C DPV shape) — a signed consent
/// receipt. Serializes to the JSON-LD shape in
/// `vti-credential-architecture.md` §7a. The `proof` is an `eddsa-jcs-2022`
/// Data Integrity proof by the holder over the record with `proof` removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "@type")]
    pub type_: RecordType,
    /// Local record id (`dct:identifier`). Primary key under `consent:<id>`.
    #[serde(rename = "dct:identifier")]
    pub identifier: String,
    #[serde(rename = "dct:conformsTo")]
    pub conforms_to: String,
    /// The holder DID — the data subject whose claims are being disclosed.
    #[serde(rename = "dpv:hasDataSubject")]
    pub data_subject: String,
    #[serde(rename = "dpv:hasProcess")]
    pub process: ConsentProcess,
    /// The status event log, oldest first. Always begins with
    /// `dpv:ConsentGiven`; the *last* element is the authoritative status.
    #[serde(rename = "dpv:hasStatus")]
    pub status: Vec<ConsentStatusEvent>,
    /// Holder `eddsa-jcs-2022` Data Integrity proof. `Value::Null` only on
    /// the transient unsigned form used internally before signing.
    pub proof: Value,
}

impl ConsentRecord {
    /// The authoritative (latest) status event, or `None` if the log is empty
    /// (which a well-formed record never is — it is born with
    /// `dpv:ConsentGiven`).
    fn latest_status(&self) -> Option<&ConsentStatusEvent> {
        self.status.last()
    }

    /// True when the latest status is `dpv:ConsentGiven` (i.e. not withdrawn).
    pub fn is_given(&self) -> bool {
        matches!(
            self.latest_status().map(|s| s.event_type),
            Some(ConsentStatusType::ConsentGiven)
        )
    }

    /// Serialize the record with the `proof` field removed — the exact shape
    /// the holder signs / a verifier re-derives. JCS is sensitive to field
    /// presence, so sign-time and verify-time must both strip `proof`.
    fn signing_doc(&self) -> Result<Value, AppError> {
        let mut doc = serde_json::to_value(self)
            .map_err(|e| AppError::Internal(format!("serialize consent record: {e}")))?;
        if let Some(obj) = doc.as_object_mut() {
            obj.remove("proof");
        }
        Ok(doc)
    }

    /// Re-sign the record in place with the holder key. Used by [`create`]
    /// (first signature) and [`withdraw`] (re-signature after the status log
    /// changes). The `proof` field is excluded from the signed bytes.
    async fn sign_with(
        &mut self,
        holder_key: &dyn affinidi_data_integrity::signer::Signer,
    ) -> Result<(), AppError> {
        self.proof = Value::Null;
        let signing_doc = self.signing_doc()?;
        let proof = DataIntegrityProof::sign(
            &signing_doc,
            holder_key,
            SignOptions::new()
                .with_proof_purpose("assertionMethod")
                .with_cryptosuite(holder_suite(holder_key)?),
        )
        .await
        .map_err(|e| AppError::Internal(format!("sign consent record: {e}")))?;
        self.proof = serde_json::to_value(&proof)
            .map_err(|e| AppError::Internal(format!("serialize consent proof: {e}")))?;
        Ok(())
    }

    /// Verify the holder Data Integrity proof — the non-repudiation anchor.
    ///
    /// Checks: the proof's suite is the one the holder's key type takes
    /// (`eddsa-jcs-2022` for an Ed25519 `did:key`, `ecdsa-jcs-2019` for a
    /// P-256 one, [`holder_suite`]); its `verificationMethod` lives under the
    /// `dpv:hasDataSubject` (holder) DID — so a proof by some other key cannot
    /// be smuggled in behind a forged `hasDataSubject`; and the signature
    /// verifies over the record with `proof` stripped.
    pub fn verify_proof(&self) -> Result<(), AppError> {
        let proof: DataIntegrityProof = serde_json::from_value(self.proof.clone())
            .map_err(|e| AppError::Validation(format!("parse consent proof: {e}")))?;

        // The proof's verificationMethod DID must be the holder DID. Without
        // this, a valid proof by an unrelated key would verify against a
        // record whose hasDataSubject was set to the holder.
        let vm_did = proof
            .verification_method
            .split_once('#')
            .map(|(d, _)| d)
            .ok_or_else(|| {
                AppError::Validation("consent proof verificationMethod missing '#'".into())
            })?;
        if vm_did != self.data_subject {
            return Err(AppError::Validation(format!(
                "consent proof verificationMethod DID '{vm_did}' does not match dataSubject '{}'",
                self.data_subject
            )));
        }

        // The suite is fixed by the holder's key, never by the proof: a proof
        // naming another suite is refused, so it cannot choose how its own
        // signature is checked.
        let holder_key = vta_sdk::jws::JwsKey::from_did_key(&self.data_subject)
            .map_err(|e| AppError::Validation(format!("consent dataSubject not a did:key: {e}")))?;
        let (expected, holder_pub): (CryptoSuite, Vec<u8>) = match holder_key {
            vta_sdk::jws::JwsKey::Ed25519(public) => (CryptoSuite::EddsaJcs2022, public.to_vec()),
            vta_sdk::jws::JwsKey::P256(public) => (CryptoSuite::EcdsaJcs2019, public),
            // secp256k1 has no Data Integrity suite.
            _ => {
                return Err(AppError::Validation(
                    "a consent holder is an Ed25519 or P-256 did:key".into(),
                ));
            }
        };
        if proof.cryptosuite != expected {
            return Err(AppError::Validation(format!(
                "unsupported consent cryptosuite {:?} for this holder (expected {expected:?})",
                proof.cryptosuite
            )));
        }

        let signing_doc = self.signing_doc()?;
        proof
            .verify_with_public_key(&signing_doc, &holder_pub, VerifyOptions::new())
            .map_err(|e| AppError::Validation(format!("consent proof verification failed: {e}")))?;
        Ok(())
    }
}

/// The Data Integrity suite a holder key signs under: `eddsa-jcs-2022` for an
/// Ed25519 key, `ecdsa-jcs-2019` for a P-256 one (an mdoc device key, or a
/// P-256 SD-JWT-VC holder). Anything else has no suite here and is refused —
/// before this choice existed, a P-256 key was asked to sign `eddsa-jcs-2022`
/// and every mdoc consent receipt failed to sign.
pub fn holder_suite(
    holder_key: &dyn affinidi_data_integrity::signer::Signer,
) -> Result<CryptoSuite, AppError> {
    use affinidi_secrets_resolver::secrets::KeyType;
    match holder_key.key_type() {
        KeyType::Ed25519 => Ok(CryptoSuite::EddsaJcs2022),
        KeyType::P256 => Ok(CryptoSuite::EcdsaJcs2019),
        other => Err(AppError::Validation(format!(
            "a {other:?} holder key has no Data Integrity suite for a consent record or presentation"
        ))),
    }
}

/// Inputs to [`create`] — the holder's captured authorization decision. The
/// device / plugin gathers these; the VTA constructs, signs, and stores the
/// record.
#[derive(Debug, Clone)]
pub enum HolderIdentity<'a> {
    /// The credential's own subject `did:key` — Data-Integrity and SD-JWT-VC,
    /// where the credential names its holder.
    Subject(&'a str),
    /// A `did:key` derived from an **mdoc's MSO `deviceKey`**.
    ///
    /// An mdoc names no holder: it binds to a *key*, and the VTA discovers
    /// which key at receive (`MDOC_DEVICE_KEY_TAG`). The `did:key` here is that
    /// device key's canonical form, minted so the receipt has a verifiable
    /// subject — not an identifier the credential ever carried. Keeping it a
    /// distinct variant stops that distinction being quietly lost.
    DeviceKey(&'a str),
}

impl<'a> HolderIdentity<'a> {
    /// The `did:key` this identity resolves to — what the receipt records.
    pub fn did(&self) -> &'a str {
        match self {
            Self::Subject(did) | Self::DeviceKey(did) => did,
        }
    }
}

pub struct ConsentGrant<'a> {
    /// Who the receipt names as `dpv:hasDataSubject`, and why.
    ///
    /// Always resolves to a `did:key`: the holder key signs the receipt, and
    /// [`ConsentRecord::verify_proof`] binds the proof's `verificationMethod`
    /// to the data subject, so a subject that does not resolve to the signing
    /// key would make the receipt unverifiable. The variant records where that
    /// identity came from, which is not the same for every format.
    pub holder: HolderIdentity<'a>,
    /// The **specific held credential** this consent is *about* — its local
    /// vault id (`dct:source`). Consent is per-credential (§13): the record
    /// only authorizes disclosing claims of *this* credential. The capture
    /// flow (device/plugin) knows which credential the holder is presenting.
    pub credential_id: &'a str,
    /// The verifier DID the disclosure is authorized to — `dpv:hasRecipient`.
    pub verifier_did: &'a str,
    /// The verifier's stated purpose — `dpv:hasPurpose`.
    pub purpose: &'a str,
    /// The exact claim names being disclosed — `dpv:hasPersonalData`.
    pub claims: Vec<String>,
    /// Expiry of the consent (`dct:valid`). After this instant the record
    /// authorizes nothing.
    pub valid_until: SystemTime,
}

/// Build, sign, and store a consent record on the holder's authorization.
///
/// The record is born with a single `dpv:ConsentGiven` status event, signed
/// with the holder key (`holder_key`, a VTA-managed signer), and persisted
/// under `consent:<id>`. Returns the stored, signed record.
///
/// `holder_key`'s verification method must be under `grant.holder.did()` — the
/// signed proof's `verificationMethod` is what [`verify_proof`] binds to the
/// `dataSubject`.
///
/// [`verify_proof`]: ConsentRecord::verify_proof
pub async fn create(
    vault: &KeyspaceHandle,
    grant: &ConsentGrant<'_>,
    holder_key: &dyn affinidi_data_integrity::signer::Signer,
) -> Result<ConsentRecord, AppError> {
    if grant.holder.did().trim().is_empty() {
        return Err(AppError::Validation(
            "consent holder identity must resolve to a non-empty did:key".into(),
        ));
    }
    if grant.verifier_did.trim().is_empty() {
        return Err(AppError::Validation(
            "consent verifier_did must be non-empty".into(),
        ));
    }
    if grant.credential_id.trim().is_empty() {
        return Err(AppError::Validation(
            "consent credential_id must be non-empty (consent is per-credential, §13)".into(),
        ));
    }
    if grant.claims.is_empty() {
        return Err(AppError::Validation(
            "consent claims must be non-empty (default-deny: an empty reveal set authorizes nothing)"
                .into(),
        ));
    }

    let now = SystemTime::now();
    let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());

    let mut record = ConsentRecord {
        context: vec![DPV_CONTEXT.to_string(), DCT_CONTEXT.to_string()],
        type_: RecordType::ConsentRecord,
        identifier: id.clone(),
        conforms_to: CONFORMS_TO.to_string(),
        data_subject: grant.holder.did().to_string(),
        process: ConsentProcess {
            type_: ProcessType::Process,
            purpose: grant.purpose.to_string(),
            credential: grant.credential_id.to_string(),
            personal_data: grant.claims.clone(),
            recipient: grant.verifier_did.to_string(),
            processing: ProcessingType::Disclose,
            storage_condition: StorageCondition {
                valid: rfc3339(grant.valid_until),
            },
        },
        status: vec![ConsentStatusEvent {
            event_type: ConsentStatusType::ConsentGiven,
            date: rfc3339(now),
        }],
        proof: Value::Null,
    };

    record.sign_with(holder_key).await?;

    // Belt-and-braces: never store a record we cannot ourselves verify.
    record.verify_proof()?;

    vault.insert(record_key(&id), &record).await?;
    Ok(record)
}

/// Fetch a consent record by id, **re-verifying its holder proof** (the
/// non-repudiation anchor) before returning it. Returns `Ok(None)` for an
/// absent id. A stored record whose proof no longer verifies (tampering,
/// corruption) is surfaced as an error, never silently returned.
///
/// This is the holder's own local audit surface — there is no
/// cross-trust-boundary variant.
pub async fn get(vault: &KeyspaceHandle, id: &str) -> Result<Option<ConsentRecord>, AppError> {
    let Some(record): Option<ConsentRecord> = vault.get(record_key(id)).await? else {
        return Ok(None);
    };
    record.verify_proof()?;
    Ok(Some(record))
}

/// Append a re-signed `dpv:ConsentWithdrawn` status event to the record. The
/// record is retained (audit trail) but [`authorizes`] now returns `false`
/// for it. Re-signs with the holder key so the withdrawn state is itself
/// non-repudiable. Returns `Ok(None)` if no such record exists.
///
/// Idempotent in effect: withdrawing an already-withdrawn record appends a
/// further `dpv:ConsentWithdrawn` event (still not authorizing) — but callers
/// should not rely on a specific event count.
pub async fn withdraw(
    vault: &KeyspaceHandle,
    id: &str,
    holder_key: &dyn affinidi_data_integrity::signer::Signer,
) -> Result<Option<ConsentRecord>, AppError> {
    let Some(mut record) = get(vault, id).await? else {
        return Ok(None);
    };

    record.status.push(ConsentStatusEvent {
        event_type: ConsentStatusType::ConsentWithdrawn,
        date: rfc3339(SystemTime::now()),
    });
    record.sign_with(holder_key).await?;
    record.verify_proof()?;

    vault.insert(record_key(id), &record).await?;
    Ok(Some(record))
}

/// List the holder's own consent records (the holder's local audit surface).
///
/// This scans only this VTA's own `consent:` namespace — it is **not** a
/// cross-trust-boundary enumeration (`vti-credential-architecture.md` §14):
/// there is no wire endpoint that returns it, and it only ever sees the
/// holder's own receipts. Each record's holder proof is re-verified; a record
/// whose proof fails is skipped (it cannot be trusted as a receipt) rather
/// than wedging the whole listing.
pub async fn list(vault: &KeyspaceHandle) -> Result<Vec<ConsentRecord>, AppError> {
    let rows = vault
        .prefix_iter_raw(RECORD_PREFIX.as_bytes().to_vec())
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (_key, value) in rows {
        let record: ConsentRecord = match serde_json::from_slice(&value) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if record.verify_proof().is_ok() {
            out.push(record);
        }
    }
    Ok(out)
}

/// The disclosure-gating decision. Returns `true` **only** when *all* hold:
///
/// 1. The record is **bound to this credential** — `dct:source ==
///    credential_id`. Consent is per-credential (§13): a record captured for
///    a different credential authorizes nothing here, even if its claim names
///    happen to overlap.
/// 2. The record is **given** — latest status is `dpv:ConsentGiven`, not
///    withdrawn.
/// 3. The record is **unexpired** — `dpv:hasStorageCondition.dct:valid > now`.
/// 4. The **recipient matches** — `dpv:hasRecipient == verifier_did`.
/// 5. The requested claims are a **subset** of `dpv:hasPersonalData` — the
///    verifier cannot extract a claim the holder did not consent to.
///
/// Default-deny: a credential mismatch, any malformed timestamp, a recipient
/// mismatch, a withdrawn or expired record, or a single out-of-scope requested
/// claim returns `false`. The caller is responsible for having obtained the
/// record via [`get`] (which verifies the holder proof) — `authorizes` decides
/// *authority*, not *authenticity*.
pub fn authorizes(
    record: &ConsentRecord,
    credential_id: &str,
    verifier_did: &str,
    requested_claims: &[String],
    now: SystemTime,
) -> bool {
    // 1. Bound to this credential. Consent is per-credential (§13): the record
    //    only authorizes disclosing the credential it was captured for.
    if record.process.credential != credential_id {
        return false;
    }

    // 2. Given, not withdrawn.
    if !record.is_given() {
        return false;
    }

    // 3. Unexpired. A non-parseable validity is treated as expired
    //    (default-deny) rather than authorizing.
    let valid_until = match crate::time_fmt::parse_rfc3339(&record.process.storage_condition.valid)
    {
        Ok(t) => t,
        Err(_) => return false,
    };
    if now >= valid_until {
        return false;
    }

    // 4. Recipient match.
    if record.process.recipient != verifier_did {
        return false;
    }

    // 5. Requested claims ⊆ consented reveal set. An empty request is not a
    //    licence to disclose anything; but it also discloses nothing, so it
    //    is trivially within scope — callers that disclose nothing need no
    //    consent. We still require the request be a subset.
    requested_claims
        .iter()
        .all(|c| record.process.personal_data.contains(c))
}

/// RFC-3339 with second precision and a `Z` suffix — the timestamp shape used
/// throughout the credential plane.
fn rfc3339(dt: SystemTime) -> String {
    crate::time_fmt::rfc3339_secs(dt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_crypto::did_key as did_key_helpers;
    use affinidi_secrets_resolver::secrets::Secret;
    use std::time::Duration;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    /// A fresh tempdir-backed store plus a `vault` keyspace handle.
    fn fresh_vault() -> (tempfile::TempDir, Store, KeyspaceHandle) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store")
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store
            .keyspace(vta_keyspaces::VAULT)
            .expect("vault keyspace");
        (dir, store, ks)
    }

    /// A holder `did:key` + its signing `Secret`, both derived from a fixed
    /// seed so the verification method lands under the returned DID.
    fn holder_identity(seed: [u8; 32]) -> (String, Secret) {
        // Derive the public key the same way the SDK does, so the did:key and
        // the Secret agree.
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&seed);
        let pub_bytes = sk.verifying_key().to_bytes();
        let did = did_key_helpers::ed25519_pub_to_did_key(&pub_bytes);
        let vm = format!(
            "{did}#{}",
            did.strip_prefix("did:key:").expect("did:key prefix")
        );
        let mut secret = Secret::generate_ed25519(Some(&vm), Some(&seed));
        secret.id = vm;
        (did, secret)
    }

    /// A P-256 holder `did:key` (`zDn…`) + its signing `Secret` — an mdoc
    /// device key, or the holder of a P-256-bound SD-JWT-VC (#1988).
    fn p256_holder_identity(seed: [u8; 32]) -> (String, Secret) {
        let probe = Secret::generate_p256(None, Some(&seed)).expect("P-256 secret");
        let did = format!(
            "did:key:{}",
            probe.get_public_keymultibase().expect("P-256 multibase")
        );
        let vm = format!("{did}#{}", did.strip_prefix("did:key:").unwrap());
        let secret = Secret::generate_p256(Some(&vm), Some(&seed)).expect("P-256 secret");
        (did, secret)
    }

    /// A P-256 holder's consent record signs under `ecdsa-jcs-2019` and
    /// verifies. Before the suite followed the key, `create` asked a P-256 key
    /// to sign `eddsa-jcs-2022` and failed — every mdoc presentation with it.
    #[tokio::test]
    async fn a_p256_holder_signs_and_verifies_under_ecdsa_jcs_2019() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = p256_holder_identity([7u8; 32]);
        assert!(holder.starts_with("did:key:zDn"), "{holder}");
        let g = grant(
            &holder,
            "did:web:acme-verifier.example",
            vec!["givenName".into()],
            SystemTime::now() + Duration::from_secs(3600),
        );
        let rec = create(&vault, &g, &key)
            .await
            .expect("a P-256 holder signs");
        let proof: DataIntegrityProof = serde_json::from_value(rec.proof.clone()).unwrap();
        assert_eq!(proof.cryptosuite, CryptoSuite::EcdsaJcs2019);
        rec.verify_proof()
            .expect("the ecdsa-jcs-2019 proof verifies");
        assert!(get(&vault, &rec.identifier).await.unwrap().is_some());
    }

    /// The suite is fixed by the holder's key, never by the proof: a P-256
    /// holder's record carrying an `eddsa-jcs-2022` proof is refused before any
    /// signature is checked.
    #[tokio::test]
    async fn a_proof_in_the_wrong_suite_for_the_holder_is_refused() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = p256_holder_identity([8u8; 32]);
        let g = grant(
            &holder,
            "did:web:acme-verifier.example",
            vec!["givenName".into()],
            SystemTime::now() + Duration::from_secs(3600),
        );
        let mut rec = create(&vault, &g, &key).await.unwrap();
        rec.proof["cryptosuite"] = serde_json::json!("eddsa-jcs-2022");
        let err = rec.verify_proof().expect_err("wrong suite for the key");
        assert!(err.to_string().contains("cryptosuite"), "{err}");
    }

    fn grant<'a>(
        holder: &'a str,
        verifier: &'a str,
        claims: Vec<String>,
        valid_until: SystemTime,
    ) -> ConsentGrant<'a> {
        ConsentGrant {
            holder: HolderIdentity::Subject(holder),
            credential_id: "cred-under-test",
            verifier_did: verifier,
            purpose: "join the Acme community",
            claims,
            valid_until,
        }
    }

    #[tokio::test]
    async fn create_signs_a_verifiable_record_with_all_fields() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([1u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let valid_until = SystemTime::now() + Duration::from_secs(3600);

        let g = grant(
            &holder,
            verifier,
            vec!["givenName".into(), "memberSince".into()],
            valid_until,
        );
        let rec = create(&vault, &g, &key).await.unwrap();

        // The DI proof verifies (non-repudiation anchor).
        rec.verify_proof().expect("proof must verify");

        // Carries dataSubject / recipient / purpose / personalData / validity.
        assert_eq!(rec.data_subject, holder);
        assert_eq!(rec.process.recipient, verifier);
        assert_eq!(rec.process.purpose, "join the Acme community");
        assert_eq!(
            rec.process.personal_data,
            vec!["givenName".to_string(), "memberSince".to_string()]
        );
        assert_eq!(rec.process.storage_condition.valid, rfc3339(valid_until));
        assert!(rec.is_given());
        assert_eq!(rec.status.len(), 1);
        assert_eq!(rec.status[0].event_type, ConsentStatusType::ConsentGiven);

        // It serializes to the 27560/DPV JSON-LD shape.
        let json = serde_json::to_value(&rec).unwrap();
        assert_eq!(json["@type"], "dpv:ConsentRecord");
        assert_eq!(json["dpv:hasDataSubject"], holder);
        assert_eq!(json["dpv:hasProcess"]["@type"], "dpv:Process");
        assert_eq!(json["dpv:hasProcess"]["dpv:hasProcessing"], "dpv:Disclose");
        assert_eq!(json["dpv:hasProcess"]["dpv:hasRecipient"], verifier);
        assert_eq!(
            json["dpv:hasStatus"][0]["@type"], "dpv:ConsentGiven",
            "status log opens with ConsentGiven"
        );
        assert!(json["proof"].is_object(), "carries a DI proof");
        assert_eq!(json["dct:conformsTo"], CONFORMS_TO);

        // Round-trips through storage (get re-verifies the proof).
        let got = get(&vault, &rec.identifier)
            .await
            .unwrap()
            .expect("present");
        assert_eq!(got, rec);
        assert!(get(&vault, "urn:uuid:nope").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn authorizes_only_when_given_unexpired_recipient_and_claims_subset() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([2u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let now = SystemTime::now();
        let valid_until = now + Duration::from_secs(3600);

        let g = grant(
            &holder,
            verifier,
            vec!["givenName".into(), "memberSince".into()],
            valid_until,
        );
        let rec = create(&vault, &g, &key).await.unwrap();

        // Positive: given, unexpired, right verifier, subset of claims.
        assert!(authorizes(
            &rec,
            "cred-under-test",
            verifier,
            &["givenName".into()],
            now
        ));
        assert!(authorizes(
            &rec,
            "cred-under-test",
            verifier,
            &["givenName".into(), "memberSince".into()],
            now
        ));

        // NEGATIVE — a verifier outside the record is refused.
        assert!(
            !authorizes(
                &rec,
                "cred-under-test",
                "did:web:evil.example",
                &["givenName".into()],
                now
            ),
            "a different verifier must not be authorized"
        );

        // NEGATIVE — a claim outside the consented reveal set is refused.
        assert!(
            !authorizes(
                &rec,
                "cred-under-test",
                verifier,
                &["dateOfBirth".into()],
                now
            ),
            "a claim outside hasPersonalData must not be authorized"
        );
        assert!(
            !authorizes(
                &rec,
                "cred-under-test",
                verifier,
                &["givenName".into(), "dateOfBirth".into()],
                now
            ),
            "a request that mixes in an out-of-scope claim must be refused as a whole"
        );
    }

    #[tokio::test]
    async fn consent_is_bound_to_one_credential() {
        // A record captured for credential A must authorize nothing for a
        // *different* credential B, even with the right verifier and a claim
        // subset that overlaps — consent is per-credential (§13).
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([9u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let now = SystemTime::now();
        let valid_until = now + Duration::from_secs(3600);

        let g = ConsentGrant {
            holder: HolderIdentity::Subject(&holder),
            credential_id: "cred-A",
            verifier_did: verifier,
            purpose: "join the Acme community",
            claims: vec!["givenName".into()],
            valid_until,
        };
        let rec = create(&vault, &g, &key).await.unwrap();

        // The record names cred-A as its source (`dct:source`).
        assert_eq!(rec.process.credential, "cred-A");
        let json = serde_json::to_value(&rec).unwrap();
        assert_eq!(json["dpv:hasProcess"]["dct:source"], "cred-A");

        // Authorizes cred-A …
        assert!(authorizes(
            &rec,
            "cred-A",
            verifier,
            &["givenName".into()],
            now
        ));
        // … but NOT a different credential, even though everything else matches.
        assert!(
            !authorizes(&rec, "cred-B", verifier, &["givenName".into()], now),
            "a consent record for cred-A must not authorize disclosing cred-B"
        );
    }

    #[tokio::test]
    async fn create_rejects_empty_credential_id() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([10u8; 32]);
        let g = ConsentGrant {
            holder: HolderIdentity::Subject(&holder),
            credential_id: "",
            verifier_did: "did:web:acme-verifier.example",
            purpose: "join",
            claims: vec!["givenName".into()],
            valid_until: SystemTime::now() + Duration::from_secs(3600),
        };
        let err = create(&vault, &g, &key).await.unwrap_err();
        assert!(
            matches!(err, AppError::Validation(_)),
            "an empty credential_id must be refused (consent is per-credential), got {err:?}"
        );
    }

    #[tokio::test]
    async fn expired_record_authorizes_nothing() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([3u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        // Valid window already closed.
        let valid_until = SystemTime::now() - Duration::from_secs(60);

        let g = grant(&holder, verifier, vec!["givenName".into()], valid_until);
        let rec = create(&vault, &g, &key).await.unwrap();

        // Even with the right verifier and an in-scope claim, expiry denies.
        assert!(
            !authorizes(
                &rec,
                "cred-under-test",
                verifier,
                &["givenName".into()],
                SystemTime::now()
            ),
            "an expired record must authorize nothing"
        );
    }

    #[tokio::test]
    async fn withdraw_flips_latest_status_and_revokes_authority() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([4u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let now = SystemTime::now();
        let valid_until = now + Duration::from_secs(3600);

        let g = grant(&holder, verifier, vec!["givenName".into()], valid_until);
        let rec = create(&vault, &g, &key).await.unwrap();
        // Authorized before withdrawal.
        assert!(authorizes(
            &rec,
            "cred-under-test",
            verifier,
            &["givenName".into()],
            now
        ));

        let withdrawn = withdraw(&vault, &rec.identifier, &key)
            .await
            .unwrap()
            .expect("record exists");

        // Latest status flipped to ConsentWithdrawn, and re-signed (verifies).
        assert!(!withdrawn.is_given());
        assert_eq!(
            withdrawn.status.last().unwrap().event_type,
            ConsentStatusType::ConsentWithdrawn
        );
        assert_eq!(
            withdrawn.status.first().unwrap().event_type,
            ConsentStatusType::ConsentGiven,
            "the original ConsentGiven event is retained for audit"
        );
        withdrawn
            .verify_proof()
            .expect("withdrawn record must be re-signed and verify");

        // authorizes() now returns false even though unexpired + right verifier.
        assert!(
            !authorizes(
                &withdrawn,
                "cred-under-test",
                verifier,
                &["givenName".into()],
                now
            ),
            "a withdrawn record must authorize nothing"
        );

        // Persisted: a fresh get reflects the withdrawn state.
        let reloaded = get(&vault, &rec.identifier)
            .await
            .unwrap()
            .expect("present");
        assert!(!reloaded.is_given());

        // Withdrawing an absent record is Ok(None).
        assert!(
            withdraw(&vault, "urn:uuid:nope", &key)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn tampered_record_fails_proof_on_get() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([5u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let valid_until = SystemTime::now() + Duration::from_secs(3600);

        let g = grant(&holder, verifier, vec!["givenName".into()], valid_until);
        let mut rec = create(&vault, &g, &key).await.unwrap();

        // Tamper with the reveal set *after* signing, then store raw (bypass
        // create's sign+verify). get must reject it.
        rec.process.personal_data.push("dateOfBirth".into());
        vault
            .insert(record_key(&rec.identifier), &rec)
            .await
            .unwrap();

        let err = get(&vault, &rec.identifier).await.unwrap_err();
        assert!(
            matches!(err, AppError::Validation(_)),
            "a tampered record must fail proof verification on get"
        );
    }

    #[tokio::test]
    async fn proof_by_unrelated_key_is_rejected() {
        // A record whose dataSubject is the holder but whose proof is by a
        // different key must not verify — guards against a forged
        // hasDataSubject.
        let (_dir, _store, _vault) = fresh_vault();
        let (holder, _holder_key) = holder_identity([6u8; 32]);
        let (_attacker_did, attacker_key) = holder_identity([7u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let valid_until = SystemTime::now() + Duration::from_secs(3600);

        // Hand-build a record claiming `holder` as dataSubject, sign with the
        // attacker key.
        let mut rec = ConsentRecord {
            context: vec![DPV_CONTEXT.to_string(), DCT_CONTEXT.to_string()],
            type_: RecordType::ConsentRecord,
            identifier: "urn:uuid:forged".into(),
            conforms_to: CONFORMS_TO.to_string(),
            data_subject: holder.clone(),
            process: ConsentProcess {
                type_: ProcessType::Process,
                purpose: "steal".into(),
                credential: "cred-under-test".into(),
                personal_data: vec!["givenName".into()],
                recipient: verifier.to_string(),
                processing: ProcessingType::Disclose,
                storage_condition: StorageCondition {
                    valid: rfc3339(valid_until),
                },
            },
            status: vec![ConsentStatusEvent {
                event_type: ConsentStatusType::ConsentGiven,
                date: rfc3339(SystemTime::now()),
            }],
            proof: Value::Null,
        };
        rec.sign_with(&attacker_key).await.unwrap();

        let err = rec.verify_proof().unwrap_err();
        assert!(
            matches!(err, AppError::Validation(_)),
            "a proof whose verificationMethod is not the dataSubject must be rejected"
        );
    }

    #[tokio::test]
    async fn list_is_local_audit_surface_over_consent_namespace() {
        let (_dir, _store, vault) = fresh_vault();
        let (holder, key) = holder_identity([8u8; 32]);
        let verifier = "did:web:acme-verifier.example";
        let valid_until = SystemTime::now() + Duration::from_secs(3600);

        let a = create(
            &vault,
            &grant(&holder, verifier, vec!["givenName".into()], valid_until),
            &key,
        )
        .await
        .unwrap();
        let b = create(
            &vault,
            &grant(&holder, verifier, vec!["memberSince".into()], valid_until),
            &key,
        )
        .await
        .unwrap();

        let mut ids = list(&vault)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.identifier)
            .collect::<Vec<_>>();
        ids.sort();
        let mut want = vec![a.identifier, b.identifier];
        want.sort();
        assert_eq!(ids, want);
    }
}
