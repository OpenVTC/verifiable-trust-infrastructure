//! The `Crypto` section of `pnm health`: key assurance, cryptographic posture
//! and post-quantum protection, read from the DID documents health has already
//! resolved, plus the protection each probed leg actually uses.
//!
//! Informational only — a classical deployment is not an unhealthy one, so
//! nothing here records a [`super::health`] check or moves `healthy`.
//!
//! Every reading is delegated to the implementation the rest of the stack uses,
//! so `pnm health` cannot read a document differently from the party acting on
//! it:
//!
//! - key assurance: [`vta_sdk::key_assurance::read_declaration`] (VTI-KEY-197),
//!   the reader `vta-key-roles`' `is_single_key_identity` is built on;
//! - posture and per-channel capability:
//!   [`affinidi_did_common::posture::crypto_posture`] (`vta/dids/_shared/0.5`
//!   §21.1), the one reading the VTA, the mediator and the SDK share;
//! - key types: [`vta_sdk::keys::KeyType::from_public_multibase`];
//! - the DIDComm envelope: [`affinidi_did_common::key_negotiation::recipient_ml_kem_key`],
//!   the function the messaging SDK's authcrypt pack path calls.

use affinidi_did_common::{
    Document, DocumentExt,
    key_negotiation::recipient_ml_kem_key,
    posture::{CryptoPosture, PostureGap, PostureReport, crypto_posture},
    verification_method::{VerificationMethod, VerificationRelationship},
};
use serde::Serialize;
use serde_json::Value;
use vta_sdk::key_assurance::read_declaration;
use vta_sdk::keys::KeyType;
use vta_sdk::sealed_transfer::xwing_vm::XWING_KEY_AGREEMENT_TYPE;

/// What one party's resolved DID document says about its cryptography.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PartyCrypto {
    pub did: String,
    /// The declared key assurance level (1 when `keyAssurance` is absent);
    /// `None` when the declaration is malformed.
    pub key_assurance_level: Option<u8>,
    /// Why the declaration could not be read, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level_declaration_error: Option<String>,
    /// Whether the document lists `keyRoles` (a key-role identity).
    pub key_roles: bool,
    /// `cryptoPosture` as declared; `None` when absent or unknown.
    pub declared_posture: Option<CryptoPosture>,
    /// The declared posture capped at what the document publishes.
    pub effective_posture: CryptoPosture,
    /// `keyAgreement` key types, in document order, each once.
    pub key_agreement: Vec<String>,
    /// `authentication` and `assertionMethod` key types, each once.
    pub signing: Vec<String>,
    /// What a sender can use post-quantum, channel by channel.
    pub pq: PqOffer,
    /// What capped the posture or does not match the declaration.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub posture_gaps: Vec<String>,
    /// One line for an operator, naming the fix when there is one.
    pub verdict: String,
}

/// [`affinidi_did_common::posture::PqCapabilities`], serializable.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PqOffer {
    pub didcomm: bool,
    pub tsp: bool,
    pub signing: bool,
    pub attestation: bool,
}

impl PqOffer {
    fn channels(&self) -> Vec<&'static str> {
        [
            (self.tsp, "TSP"),
            (self.didcomm, "DIDComm"),
            (self.signing, "signing"),
            (self.attestation, "attestation"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }

    fn any(&self) -> bool {
        self.didcomm || self.tsp || self.signing || self.attestation
    }
}

/// The protection a leg's messages get.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Protection {
    Hybrid,
    Classical,
    /// The sender would refuse the leg: a `pq` posture on either side with no
    /// post-quantum key to use, or no key at all. Only the TSP leg reports it.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    Refused,
    /// A document the decision needs did not resolve.
    Unknown,
}

impl Protection {
    fn as_str(self) -> &'static str {
        match self {
            Protection::Hybrid => "hybrid",
            Protection::Classical => "classical",
            Protection::Refused => "refused",
            Protection::Unknown => "unknown",
        }
    }
}

/// One leg `pnm health` exercised.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Leg {
    /// `tsp-vta`, `didcomm-vta` or `didcomm-mediator`.
    pub leg: &'static str,
    pub protection: Protection,
    pub reason: String,
}

/// pnm's own session identity.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClientCrypto {
    pub did_method: String,
    /// A post-quantum `did:peer:2` (Ed25519 + X25519 + ML-DSA-65).
    pub post_quantum: bool,
    /// Its document opts in to the hybrid DIDComm envelope, as the messaging
    /// SDK decides it: an ML-KEM key under `keyAgreement` and a DIDComm
    /// service accepting `didcomm/v2;env=pq-hybrid`.
    pub pq_hybrid_didcomm: bool,
    pub verdict: String,
}

/// The whole `crypto` member of `pnm health --json`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CryptoSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vta: Option<PartyCrypto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediator: Option<PartyCrypto>,
    pub legs: Vec<Leg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientCrypto>,
}

impl CryptoSummary {
    pub fn is_empty(&self) -> bool {
        self.vta.is_none() && self.mediator.is_none() && self.client.is_none()
    }
}

/// The verification methods a relationship lists, embedded or referenced.
fn related<'a>(
    doc: &'a Document,
    rel: &'a [VerificationRelationship],
) -> Vec<&'a VerificationMethod> {
    rel.iter()
        .filter_map(|r| match r {
            VerificationRelationship::VerificationMethod(vm) => Some(vm.as_ref()),
            VerificationRelationship::Reference(id) => doc.get_verification_method(id),
            _ => None,
        })
        .collect()
}

/// An operator-facing name for a method's key type.
fn key_label(vm: &VerificationMethod) -> String {
    if vm.type_ == XWING_KEY_AGREEMENT_TYPE {
        return "X-Wing".to_string();
    }
    let multibase = vm
        .property_set
        .get("publicKeyMultibase")
        .and_then(Value::as_str);
    if let Some(kt) = multibase.and_then(KeyType::from_public_multibase) {
        return match kt {
            KeyType::Ed25519 => "Ed25519",
            KeyType::X25519 => "X25519",
            KeyType::P256 => "P-256",
            KeyType::MlDsa44 => "ML-DSA-44",
            KeyType::MlDsa65 => "ML-DSA-65",
            KeyType::MlDsa87 => "ML-DSA-87",
            KeyType::MlKem1024 => "ML-KEM-1024",
            KeyType::MlKem768X25519 => "MLKEM768-X25519",
            other => return other.to_string(),
        }
        .to_string();
    }
    // ML-KEM-768 is a hybrid-DIDComm recipient key the VTA no longer mints,
    // so `KeyType` does not list it; the messaging SDK still seals to it.
    if let Ok((codec, _)) = vm.decode_public_key()
        && codec == affinidi_crypto::ml_kem::ParameterSet::MlKem768.public_codec()
    {
        return "ML-KEM-768".to_string();
    }
    format!("other ({})", vm.type_)
}

fn labels<'a>(vms: impl IntoIterator<Item = &'a VerificationMethod>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for vm in vms {
        let l = key_label(vm);
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

fn gap_text(gap: &PostureGap) -> String {
    match gap {
        PostureGap::UnknownDeclaration(v) => format!("unknown cryptoPosture `{v}`"),
        PostureGap::NotKeyRoleIdentity => {
            "declares a posture without keyRoles (not a key-role identity)".into()
        }
        PostureGap::MissingOperationalMlDsa => "no ML-DSA-65 key under authentication".into(),
        PostureGap::MissingAttestationMlDsa => "no ML-DSA key under assertionMethod".into(),
        PostureGap::MissingDidcommMlKem => "no ML-KEM-1024 key under keyAgreement".into(),
        PostureGap::MissingTspHybridKey => "no MLKEM768-X25519 key for TSP".into(),
        PostureGap::AcceptMissingPqProfile(_) => {
            "a DIDComm service does not accept didcomm/v2;env=pq-hybrid".into()
        }
        PostureGap::AcceptListsClassical(_) => {
            "under pq, a DIDComm service still accepts classical profiles".into()
        }
        PostureGap::TspEncryptionKeyUnnamed => "the TSP service names no encryptionKey".into(),
        PostureGap::TspEncryptionKeyInvalid(v) => {
            format!("the TSP encryptionKey `{v}` is not a key-agreement key")
        }
        other => format!("{other:?}"),
    }
}

/// The command that raises a single-key identity to level 2. `vta/dids/upgrade`
/// reaches pnm as `pnm did-mgmt dids upgrade`; a build without that command
/// names the task instead, so the hint is never a command that does not parse.
fn upgrade_hint(did: &str, upgrade_command_available: bool) -> String {
    if upgrade_command_available {
        format!("pnm did-mgmt dids upgrade --did {did}")
    } else {
        "vta/dids/upgrade to key assurance level 2 (`pnm did-mgmt dids upgrade` in a newer pnm)"
            .to_string()
    }
}

fn posture_hint(did: &str) -> String {
    format!("pnm did-mgmt dids posture --did {did} hybrid")
}

/// Read one party's document.
pub(crate) fn summarize_party(doc: &Document, upgrade_command_available: bool) -> PartyCrypto {
    let did = doc.id.to_string();
    let json = serde_json::to_value(doc).unwrap_or(Value::Null);
    let (key_assurance_level, level_declaration_error) = match read_declaration(&json) {
        Ok(d) => (Some(d.level.number()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let key_roles = json.get("keyRoles").is_some();
    let report: PostureReport = crypto_posture(doc);
    let pq = PqOffer {
        didcomm: report.capabilities.didcomm,
        tsp: report.capabilities.tsp,
        signing: report.capabilities.signing,
        attestation: report.capabilities.attestation,
    };
    let key_agreement = labels(related(doc, &doc.key_agreement));
    let signing = labels(
        related(doc, &doc.authentication)
            .into_iter()
            .chain(related(doc, &doc.assertion_method)),
    );
    let posture_gaps: Vec<String> = report.gaps.iter().map(gap_text).collect();

    let mut party = PartyCrypto {
        did,
        key_assurance_level,
        level_declaration_error,
        key_roles,
        declared_posture: report.declared,
        effective_posture: report.effective,
        key_agreement,
        signing,
        pq,
        posture_gaps,
        verdict: String::new(),
    };
    party.verdict = party_verdict(&party, upgrade_command_available);
    party
}

/// The one-line verdict for a party, naming the fix verbatim.
pub(crate) fn party_verdict(p: &PartyCrypto, upgrade_command_available: bool) -> String {
    let single_key = p.key_assurance_level == Some(1) && !p.key_roles;
    let raise = if single_key {
        format!(
            "raise: {}, then {}",
            upgrade_hint(&p.did, upgrade_command_available),
            posture_hint(&p.did)
        )
    } else {
        format!("raise: {}", posture_hint(&p.did))
    };
    let mut line = match p.effective_posture {
        CryptoPosture::Classical if !p.pq.any() => {
            format!("PQC: no — classical keys only ({raise})")
        }
        CryptoPosture::Classical => format!(
            "PQC: partial — post-quantum {} offered, posture classical ({raise})",
            p.pq.channels().join(", ")
        ),
        posture => format!(
            "PQC: {posture} — post-quantum {}",
            if p.pq.any() {
                p.pq.channels().join(", ")
            } else {
                "nothing".to_string()
            }
        ),
    };
    if let Some(declared) = p.declared_posture
        && declared != p.effective_posture
    {
        line.push_str(&format!(
            "; declares {declared} but publishes only {}: {}",
            p.effective_posture,
            p.posture_gaps.join("; ")
        ));
    }
    if let Some(e) = &p.level_declaration_error {
        line.push_str(&format!("; keyAssurance unreadable: {e}"));
    }
    line
}

/// Whether `doc` opts in to the hybrid DIDComm envelope, exactly as the
/// messaging SDK decides it when packing.
fn opts_into_hybrid_didcomm(doc: &Document) -> bool {
    recipient_ml_kem_key(doc, &doc.find_key_agreement(None)).is_some()
}

/// The envelope a DIDComm message from `sender` to `recipient` is sealed in.
///
/// The SDK does not report what it negotiated, so this recomputes it with the
/// function its pack path uses: `affinidi-messaging-sdk`'s
/// `messages/pack.rs` seals hybrid authcrypt only when
/// `recipient_ml_kem_key` answers for **both** the recipient's and the
/// sender's documents (an ML-KEM key in `keyAgreement` and a DIDComm service
/// accepting `didcomm/v2;env=pq-hybrid`), and standard DIDComm v2.1 otherwise.
pub(crate) fn didcomm_leg(
    leg: &'static str,
    recipient_name: &str,
    sender: Option<&Document>,
    recipient: Option<&Document>,
) -> Leg {
    let s = sender.map(opts_into_hybrid_didcomm);
    let r = recipient.map(opts_into_hybrid_didcomm);
    let (protection, reason) = match (s, r) {
        (Some(true), Some(true)) => (
            Protection::Hybrid,
            "both ends publish ML-KEM with didcomm/v2;env=pq-hybrid".to_string(),
        ),
        (_, Some(false)) => (
            Protection::Classical,
            format!(
                "the {recipient_name} publishes no hybrid DIDComm key \
                 (ML-KEM-1024 + didcomm/v2;env=pq-hybrid)"
            ),
        ),
        (Some(false), Some(true)) => (
            Protection::Classical,
            format!(
                "the {recipient_name} offers hybrid, but your pnm identity publishes no ML-KEM \
                 key with a pq-hybrid DIDComm service (raise: pnm auth upgrade-pq, which mints \
                 an identity with ML-DSA-65 and ML-KEM-1024)"
            ),
        ),
        (None, _) => (
            Protection::Unknown,
            "your pnm identity's DID did not resolve".to_string(),
        ),
        (_, None) => (
            Protection::Unknown,
            format!("the {recipient_name}'s DID did not resolve"),
        ),
    };
    Leg {
        leg,
        protection,
        reason,
    }
}

/// The protection of the TSP leg to the VTA.
///
/// The SDK does not report what it chose, so this recomputes it with the
/// functions its TSP send calls (`affinidi-messaging-sdk` 0.59,
/// `protocols/tsp.rs` `seal_keys`):
///
/// - **Seal**: [`affinidi_tsp::vid::vid_keys`]'s encryption key, the key the
///   VTA's `TSPTransport` service names in `encryptionKey`, else its
///   `MLKEM768-X25519` key ahead of X25519. Sealing to the hybrid needs nothing
///   from the sender, so a classical `pnm` identity seals to it too: the leg
///   is `hybrid` exactly when that key is post-quantum.
/// - **Signature**: [`affinidi_tsp::vid::sender_signing_scheme`]. `pnm`'s
///   messaging secrets never include an ML-DSA-65 key (its post-quantum
///   `did:peer` signs Trust Task proofs with it, not messages:
///   `vta_sdk::did_key::secrets_from_bundle`), so it signs Ed25519.
/// - **No downgrade**: when either side's effective posture is `pq`, a
///   classical seal or signature is refused by the SDK, and the leg reports
///   `refused`.
///
/// `client` is `pnm`'s own document; one that did not resolve is read as
/// classical, which every `pnm` identity is.
#[cfg(feature = "tsp")]
pub(crate) fn tsp_leg(vta: Option<&Document>, client: Option<&Document>) -> Leg {
    use affinidi_tsp::message::direct::SignatureScheme;
    use affinidi_tsp::vid::{sender_signing_scheme, vid_keys};

    let leg = |protection, reason: String| Leg {
        leg: "tsp-vta",
        protection,
        reason,
    };
    let Some(doc) = vta else {
        return leg(
            Protection::Unknown,
            "the VTA's DID did not resolve".to_string(),
        );
    };
    let keys = match vid_keys(doc.id.as_ref(), doc) {
        Ok(keys) => keys,
        Err(e) => {
            return leg(
                Protection::Refused,
                format!("the VTA's TSP keys could not be read: {e}"),
            );
        }
    };
    let own = client
        .map(|d| crypto_posture(d).effective)
        .unwrap_or(CryptoPosture::Classical);
    let require_pq = own == CryptoPosture::Pq || keys.posture == CryptoPosture::Pq;
    let Some(seal) = keys.encryption_key.as_ref() else {
        return leg(
            Protection::Refused,
            "the VTA publishes no TSP encryption key".to_string(),
        );
    };
    if require_pq && !seal.is_post_quantum() {
        return leg(
            Protection::Refused,
            "post-quantum TSP is required (posture pq), but the VTA offers no \
             MLKEM768-X25519 key to seal to"
                .to_string(),
        );
    }
    let receiver_posture = if own == CryptoPosture::Pq {
        CryptoPosture::Pq
    } else {
        keys.posture
    };
    let signature = match sender_signing_scheme(receiver_posture, true, false) {
        Ok(SignatureScheme::MlDsa65) => "ML-DSA-65",
        Ok(_) => "Ed25519",
        Err(e) => {
            return leg(
                Protection::Refused,
                format!(
                    "{e}: pnm's TSP sender signs Ed25519 only (its ML-DSA-65 key signs Trust \
                     Task proofs, not messages)"
                ),
            );
        }
    };
    if seal.is_post_quantum() {
        leg(
            Protection::Hybrid,
            format!("sealed to the VTA's MLKEM768-X25519 key, signed {signature}"),
        )
    } else {
        leg(
            Protection::Classical,
            format!(
                "the VTA's TSP encryption key is X25519 (it publishes no MLKEM768-X25519 key, or \
                 its TSP service names the X25519 one); signed {signature}"
            ),
        )
    }
}

/// pnm's own identity. `document` is its resolved DID document, which says
/// whether DIDComm to it is sealed in the hybrid envelope.
pub(crate) fn client_crypto(
    client_did: &str,
    post_quantum: bool,
    document: Option<&Document>,
) -> ClientCrypto {
    let did_method = client_did
        .strip_prefix("did:")
        .and_then(|s| s.split(':').next())
        .unwrap_or("?")
        .to_string();
    let pq_hybrid_didcomm = document.is_some_and(opts_into_hybrid_didcomm);
    let verdict = if post_quantum && pq_hybrid_didcomm {
        format!(
            "PQC: yes — did:{did_method} with Ed25519 + ML-DSA-65 Trust Task proofs; \
             DIDComm pq-hybrid (X25519 + ML-KEM-1024)"
        )
    } else if post_quantum {
        format!(
            "PQC: signing — did:{did_method} with Ed25519 + ML-DSA-65 Trust Task proofs; \
             key agreement X25519 only (raise: pnm auth upgrade-pq)"
        )
    } else {
        format!(
            "PQC: no — classical did:{did_method}, Ed25519 Trust Task proofs \
             (raise: pnm auth upgrade-pq)"
        )
    };
    ClientCrypto {
        did_method,
        post_quantum,
        pq_hybrid_didcomm,
        verdict,
    }
}

fn join_or_none(v: &[String]) -> String {
    if v.is_empty() {
        "none".to_string()
    } else {
        v.join(", ")
    }
}

/// The human rendering of the section (without its heading), as lines.
pub(crate) fn render_lines(s: &CryptoSummary) -> Vec<String> {
    let mut out = Vec::new();
    let parties: Vec<(&str, &PartyCrypto)> =
        [("VTA", s.vta.as_ref()), ("Mediator", s.mediator.as_ref())]
            .into_iter()
            .filter_map(|(n, p)| p.map(|p| (n, p)))
            .collect();
    if !parties.is_empty() {
        let row = |label: &str, cells: Vec<String>| {
            let mut line = format!("  {label:<13}");
            for c in cells {
                line.push_str(&format!(" {c:<34}"));
            }
            line.trim_end().to_string()
        };
        out.push(row(
            "",
            parties.iter().map(|(n, _)| n.to_string()).collect(),
        ));
        out.push(row(
            "Level",
            parties
                .iter()
                .map(|(_, p)| match p.key_assurance_level {
                    Some(1) => "1 (single key)".to_string(),
                    Some(n) => format!("{n} (key roles)"),
                    None => "unreadable".to_string(),
                })
                .collect(),
        ));
        out.push(row(
            "Posture",
            parties
                .iter()
                .map(|(_, p)| match p.declared_posture {
                    Some(d) if d != p.effective_posture => {
                        format!("{} (declares {d})", p.effective_posture)
                    }
                    Some(_) => p.effective_posture.to_string(),
                    None => format!("{} (undeclared)", p.effective_posture),
                })
                .collect(),
        ));
        out.push(row(
            "Key agreement",
            parties
                .iter()
                .map(|(_, p)| join_or_none(&p.key_agreement))
                .collect(),
        ));
        out.push(row(
            "Signing",
            parties
                .iter()
                .map(|(_, p)| join_or_none(&p.signing))
                .collect(),
        ));
        out.push(row(
            "PQ offered",
            parties
                .iter()
                .map(|(_, p)| {
                    let c = p.pq.channels();
                    if c.is_empty() {
                        "none".to_string()
                    } else {
                        c.join(", ")
                    }
                })
                .collect(),
        ));
        for (name, p) in &parties {
            out.push(format!("  {name:<13} {}", p.verdict));
        }
    }
    if !s.legs.is_empty() {
        out.push("  Legs used by this run:".to_string());
        for l in &s.legs {
            let name = match l.leg {
                "tsp-vta" => "TSP → VTA",
                "didcomm-vta" => "DIDComm → VTA",
                "didcomm-mediator" => "DIDComm → mediator",
                other => other,
            };
            out.push(format!(
                "    {name:<20} {:<9} {}",
                l.protection.as_str(),
                l.reason
            ));
        }
    }
    if let Some(c) = &s.client {
        out.push(format!("  {:<13} {}", "pnm identity", c.verdict));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmScid:example.com";

    // Real keys of each type, so `KeyType::from_public_multibase` and
    // `crypto_posture`'s length checks see what a live document carries.
    fn ed25519() -> String {
        let (did, _) = vta_cli_common::local_keygen::generate_unbound_admin_did_key();
        did.trim_start_matches("did:key:").to_string()
    }

    fn x25519() -> String {
        prefixed(KeyType::X25519.multicodec_public(), 32)
    }

    fn prefixed(prefix: &[u8], len: usize) -> String {
        let mut bytes = prefix.to_vec();
        bytes.extend(std::iter::repeat_n(3u8, len));
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    fn ml_kem_1024() -> String {
        // A real encapsulation key: the messaging SDK's selection decodes and
        // validates it.
        let pair = affinidi_crypto::ml_kem::generate_ml_kem_1024(None);
        let mut bytes = KeyType::MlKem1024.multicodec_public().to_vec();
        bytes.extend_from_slice(&pair.public_bytes);
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    fn xwing_tsp() -> String {
        // A real key: the TSP sender's key choice (`affinidi_tsp::vid`)
        // decodes and checks it (`keys/_shared/0.5` §10.2).
        let pair = affinidi_crypto::mlkem768_x25519::generate(Some(&[5u8; 32]));
        let mut bytes = KeyType::MlKem768X25519.multicodec_public().to_vec();
        bytes.extend_from_slice(&pair.public_key[..]);
        multibase::encode(multibase::Base::Base58Btc, bytes)
    }

    fn ml_dsa_65() -> String {
        prefixed(KeyType::MlDsa65.multicodec_public(), 1952)
    }

    fn vm(frag: &str, mb: &str) -> Value {
        json!({
            "id": format!("{DID}#{frag}"),
            "type": "Multikey",
            "controller": DID,
            "publicKeyMultibase": mb,
        })
    }

    fn doc(v: Value) -> Document {
        serde_json::from_value(v).expect("fixture is a DID document")
    }

    fn level1_classical() -> Document {
        doc(json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "verificationMethod": [vm("key-0", &ed25519()), vm("key-1", &x25519())],
            "authentication": [format!("{DID}#key-0")],
            "assertionMethod": [format!("{DID}#key-0")],
            "keyAgreement": [format!("{DID}#key-1")],
            "service": [{
                "id": format!("{DID}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": {"uri": "https://m.example.com", "accept": ["didcomm/v2"]}
            }]
        }))
    }

    fn level2(posture: Option<&str>, pq_keys: bool) -> Document {
        let mut vms = vec![
            vm("op", &ed25519()),
            vm("att", &ed25519()),
            vm("ka", &x25519()),
        ];
        let mut auth = vec![json!(format!("{DID}#op"))];
        let mut assertion = vec![json!(format!("{DID}#att"))];
        let mut ka = vec![json!(format!("{DID}#ka"))];
        let mut accept = vec![json!("didcomm/v2")];
        if pq_keys {
            vms.push(vm("op-pq", &ml_dsa_65()));
            vms.push(vm("kem", &ml_kem_1024()));
            vms.push(vm("tsp-kem", &xwing_tsp()));
            vms.push(vm(
                "att-pq",
                &prefixed(KeyType::MlDsa44.multicodec_public(), 1312),
            ));
            auth.push(json!(format!("{DID}#op-pq")));
            assertion.push(json!(format!("{DID}#att-pq")));
            ka.push(json!(format!("{DID}#kem")));
            ka.push(json!(format!("{DID}#tsp-kem")));
            accept.push(json!("didcomm/v2;env=pq-hybrid"));
        }
        let mut d = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "verificationMethod": vms,
            "authentication": auth,
            "assertionMethod": assertion,
            "keyAgreement": ka,
            "keyRoles": {"operational": [format!("{DID}#op")], "attestation": [format!("{DID}#att")]},
            "keyAssurance": {"level": 2},
            "service": [
                {
                    "id": format!("{DID}#didcomm"),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": {"uri": "https://m.example.com", "accept": accept}
                },
                {
                    "id": format!("{DID}#tsp"),
                    "type": "TSPTransport",
                    "serviceEndpoint": "did:web:m.example.com",
                    "encryptionKey": if pq_keys { format!("{DID}#tsp-kem") } else { format!("{DID}#ka") }
                }
            ]
        });
        if let Some(p) = posture {
            d["cryptoPosture"] = json!(p);
        }
        doc(d)
    }

    #[test]
    fn a_single_key_classical_document_is_level_1_with_both_fixes_named() {
        let p = summarize_party(&level1_classical(), true);
        assert_eq!(p.key_assurance_level, Some(1));
        assert!(!p.key_roles);
        assert_eq!(p.effective_posture, CryptoPosture::Classical);
        assert_eq!(p.declared_posture, None);
        assert_eq!(p.key_agreement, vec!["X25519"]);
        assert_eq!(p.signing, vec!["Ed25519"]);
        assert!(!p.pq.any());
        assert_eq!(
            p.verdict,
            format!(
                "PQC: no — classical keys only (raise: pnm did-mgmt dids upgrade --did {DID}, \
                 then pnm did-mgmt dids posture --did {DID} hybrid)"
            )
        );
    }

    #[test]
    fn without_the_upgrade_command_the_hint_names_the_task_not_a_missing_command() {
        let p = summarize_party(&level1_classical(), false);
        assert!(
            p.verdict
                .contains("vta/dids/upgrade to key assurance level 2")
                && !p.verdict.contains("dids upgrade --did"),
            "{}",
            p.verdict
        );
        assert!(
            p.verdict
                .contains(&format!("pnm did-mgmt dids posture --did {DID} hybrid"))
        );
    }

    #[test]
    fn a_level_2_key_role_document_reads_its_declared_level_and_needs_only_posture() {
        let p = summarize_party(&level2(None, false), true);
        assert_eq!(p.key_assurance_level, Some(2));
        assert!(p.key_roles);
        assert_eq!(p.effective_posture, CryptoPosture::Classical);
        assert_eq!(
            p.verdict,
            format!(
                "PQC: no — classical keys only (raise: pnm did-mgmt dids posture --did {DID} hybrid)"
            )
        );
    }

    #[test]
    fn a_hybrid_document_lists_its_pq_key_agreement_and_signing_suites() {
        let p = summarize_party(&level2(Some("hybrid"), true), true);
        assert_eq!(p.declared_posture, Some(CryptoPosture::Hybrid));
        assert_eq!(
            p.effective_posture,
            CryptoPosture::Hybrid,
            "gaps: {:?}",
            p.posture_gaps
        );
        assert_eq!(
            p.key_agreement,
            vec!["X25519", "ML-KEM-1024", "MLKEM768-X25519"]
        );
        assert_eq!(p.signing, vec!["Ed25519", "ML-DSA-65", "ML-DSA-44"]);
        assert!(p.pq.didcomm && p.pq.tsp && p.pq.signing);
        assert_eq!(
            p.verdict,
            "PQC: hybrid — post-quantum TSP, DIDComm, signing, attestation"
        );
    }

    #[test]
    fn pq_keys_without_a_declaration_are_partial_and_name_the_posture_command() {
        let p = summarize_party(&level2(None, true), true);
        assert_eq!(p.effective_posture, CryptoPosture::Classical);
        assert!(p.pq.didcomm && p.pq.tsp);
        assert_eq!(
            p.verdict,
            format!(
                "PQC: partial — post-quantum TSP, DIDComm, signing, attestation offered, posture classical \
                 (raise: pnm did-mgmt dids posture --did {DID} hybrid)"
            )
        );
    }

    #[test]
    fn a_declaration_the_keys_do_not_back_is_capped_and_says_why() {
        let p = summarize_party(&level2(Some("hybrid"), false), true);
        assert_eq!(p.declared_posture, Some(CryptoPosture::Hybrid));
        assert_eq!(p.effective_posture, CryptoPosture::Classical);
        assert!(
            p.verdict
                .contains("declares hybrid but publishes only classical"),
            "{}",
            p.verdict
        );
    }

    #[test]
    fn a_malformed_key_assurance_is_reported_not_guessed() {
        let mut v = serde_json::to_value(level1_classical()).unwrap();
        v["keyAssurance"] = json!({"level": 7});
        let p = summarize_party(&doc(v), true);
        assert_eq!(p.key_assurance_level, None);
        assert!(
            p.verdict.contains("keyAssurance unreadable"),
            "{}",
            p.verdict
        );
    }

    #[test]
    fn didcomm_is_hybrid_only_when_both_ends_opt_in() {
        let hybrid = level2(Some("hybrid"), true);
        let classical = level1_classical();
        assert_eq!(
            didcomm_leg("didcomm-vta", "VTA", Some(&hybrid), Some(&hybrid)).protection,
            Protection::Hybrid
        );
        let l = didcomm_leg("didcomm-vta", "VTA", Some(&classical), Some(&hybrid));
        assert_eq!(l.protection, Protection::Classical);
        assert!(
            l.reason.contains("your pnm identity publishes no ML-KEM"),
            "{}",
            l.reason
        );
        let l = didcomm_leg(
            "didcomm-mediator",
            "mediator",
            Some(&hybrid),
            Some(&classical),
        );
        assert_eq!(l.protection, Protection::Classical);
        assert!(
            l.reason.starts_with("the mediator publishes no hybrid"),
            "{}",
            l.reason
        );
        assert_eq!(
            didcomm_leg("didcomm-vta", "VTA", None, Some(&hybrid)).protection,
            Protection::Unknown
        );
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn tsp_is_hybrid_when_the_vta_publishes_the_hybrid_key() {
        let vta = level2(Some("hybrid"), true);
        let l = tsp_leg(Some(&vta), Some(&level1_classical()));
        assert_eq!(l.protection, Protection::Hybrid, "{}", l.reason);
        assert_eq!(
            l.reason,
            "sealed to the VTA's MLKEM768-X25519 key, signed Ed25519"
        );
        // A classical pnm identity seals to it too: nothing is needed from the
        // sender, and an unresolved client document reads as classical.
        assert_eq!(tsp_leg(Some(&vta), None).protection, Protection::Hybrid);
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn tsp_is_classical_when_the_vta_publishes_only_x25519() {
        let l = tsp_leg(Some(&level2(None, false)), None);
        assert_eq!(l.protection, Protection::Classical);
        assert!(
            l.reason.contains("TSP encryption key is X25519"),
            "{}",
            l.reason
        );
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn tsp_to_a_pq_vta_is_refused_because_pnm_signs_ed25519() {
        // §21.4: a `pq` document's DIDComm service accepts the hybrid profile
        // only; otherwise its effective posture is capped at `hybrid`.
        let mut v = serde_json::to_value(level2(Some("pq"), true)).unwrap();
        v["service"][0]["serviceEndpoint"]["accept"] = json!(["didcomm/v2;env=pq-hybrid"]);
        let vta = doc(v);
        assert_eq!(crypto_posture(&vta).effective, CryptoPosture::Pq);
        let l = tsp_leg(Some(&vta), None);
        assert_eq!(l.protection, Protection::Refused, "{}", l.reason);
        assert!(l.reason.contains("signs Ed25519 only"), "{}", l.reason);
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn tsp_is_unknown_when_the_vta_did_not_resolve() {
        assert_eq!(tsp_leg(None, None).protection, Protection::Unknown);
    }

    #[test]
    fn client_verdicts_name_upgrade_pq_until_the_identity_is_pq_hybrid() {
        let c = client_crypto("did:key:z6Mk", false, None);
        assert_eq!(
            c.verdict,
            "PQC: no — classical did:key, Ed25519 Trust Task proofs (raise: pnm auth upgrade-pq)"
        );
        assert!(!c.pq_hybrid_didcomm);
        // A post-quantum identity minted before the ML-KEM key: signing only,
        // and re-running `pnm auth upgrade-pq` moves it onto one that has it.
        let c = client_crypto("did:peer:2.Vz", true, Some(&level1_classical()));
        assert!(c.post_quantum);
        assert!(!c.pq_hybrid_didcomm);
        assert!(c.verdict.starts_with("PQC: signing"), "{}", c.verdict);
        assert!(c.verdict.contains("upgrade-pq"), "{}", c.verdict);
    }

    /// A post-quantum identity whose document holds ML-KEM-1024 under
    /// `keyAgreement` and a DIDComm service accepting the hybrid envelope
    /// reports DIDComm pq-hybrid, as the messaging SDK decides it, and a
    /// DIDComm leg to a hybrid VTA is hybrid.
    #[test]
    fn a_pq_identity_with_ml_kem_reports_didcomm_pq_hybrid() {
        let doc = level2(Some("hybrid"), true);
        assert!(opts_into_hybrid_didcomm(&doc));
        let c = client_crypto("did:peer:2.Vz", true, Some(&doc));
        assert!(c.post_quantum && c.pq_hybrid_didcomm);
        assert_eq!(
            c.verdict,
            "PQC: yes — did:peer with Ed25519 + ML-DSA-65 Trust Task proofs; \
             DIDComm pq-hybrid (X25519 + ML-KEM-1024)"
        );
        let l = didcomm_leg("didcomm-vta", "VTA", Some(&doc), Some(&doc));
        assert_eq!(l.protection, Protection::Hybrid, "{}", l.reason);
        // A classical identity is never reported pq-hybrid, whatever its
        // document holds: the verdict is about the signing identity.
        let c = client_crypto("did:key:z6Mk", false, Some(&doc));
        assert!(c.verdict.starts_with("PQC: no"), "{}", c.verdict);
    }

    /// The identity `pnm auth upgrade-pq` mints now — resolved as `pnm health`
    /// resolves it, through a `DIDCacheClient`, here on the default
    /// configuration with no size override — reports DIDComm pq-hybrid: its
    /// document holds ML-KEM-1024 under `keyAgreement` and a DIDComm service
    /// accepting `didcomm/v2;env=pq-hybrid`. One minted without a mediator
    /// names no service, so it does not.
    #[tokio::test]
    async fn the_upgrade_pq_identity_reports_didcomm_pq_hybrid() {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let bundle =
            vta_sdk::did_peer::mint_pq_client_peer(Some("did:web:mediator.example")).unwrap();
        let doc = resolver.resolve(&bundle.did).await.unwrap().doc;
        let c = client_crypto(&bundle.did, true, Some(&doc));
        assert!(c.post_quantum && c.pq_hybrid_didcomm, "{}", c.verdict);
        assert!(c.verdict.starts_with("PQC: yes"), "{}", c.verdict);
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["pqHybridDidcomm"], json!(true));

        let bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
        let doc = resolver.resolve(&bundle.did).await.unwrap().doc;
        let c = client_crypto(&bundle.did, true, Some(&doc));
        assert!(!c.pq_hybrid_didcomm, "{}", c.verdict);
    }

    #[test]
    fn the_summary_serializes_camel_case() {
        let s = CryptoSummary {
            vta: Some(summarize_party(&level2(Some("hybrid"), true), true)),
            mediator: Some(summarize_party(&level1_classical(), true)),
            legs: vec![Leg {
                leg: "tsp-vta",
                protection: Protection::Classical,
                reason: "X25519 HPKE, Ed25519".to_string(),
            }],
            client: Some(client_crypto("did:key:z6Mk", false, None)),
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["vta"]["keyAssuranceLevel"], 2);
        assert_eq!(v["vta"]["effectivePosture"], "hybrid");
        assert_eq!(v["vta"]["pq"]["didcomm"], true);
        assert_eq!(v["mediator"]["keyAgreement"], json!(["X25519"]));
        assert_eq!(v["legs"][0]["protection"], "classical");
        assert_eq!(v["client"]["postQuantum"], false);
        let text = render_lines(&s).join("\n");
        assert!(text.contains("ML-KEM-1024"), "{text}");
        assert!(text.contains("TSP → VTA"), "{text}");
    }
}
