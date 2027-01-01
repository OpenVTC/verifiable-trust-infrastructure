//! `keys/sign-document`: a Data Integrity proof over a JSON document, under the
//! cryptosuite the key decides — `eddsa-jcs-2022` for an Ed25519 key,
//! `mldsa44-jcs-2024` / `mldsa65-jcs-2024` for an ML-DSA-44 / -65 one and
//! `mldsa87-jcs-2024` for an ML-DSA-87 one.
//!
//! The signer builds the proof configuration and the hash data itself, so the
//! bytes it signs are two digests the cryptosuite defines as its own domain
//! separation, never bytes a caller chose.
//!
//! Each suite fixes the multibase base of its `proofValue`
//! ([`Cryptosuite::proof_value_base`]): base58btc (`z`) for `eddsa-jcs-2022`
//! and `mldsa87-jcs-2024`, base64url without padding (`u`) for the two W3C
//! Quantum-Resistant suites. `keys/sign-document/0.4`'s schema admits either
//! base for every suite, so the base is held here: [`finish_document`] writes
//! the suite's, and [`verify_document`] refuses any other.
//!
//! Which suites a request may be answered with depends on the version of the
//! task it arrived at ([`DocumentSuites`]): 0.3 defines no ML-DSA-44 or -65
//! suite, so a door at 0.3 still refuses those keys.
//!
//! As for a JWS, the proof is made in phases so the VTA (which signs through its
//! gates) and a service that holds its key build the same bytes:
//! [`prepare_document`], the signature, then [`finish_document`]; and
//! [`sign_document`] is the three in one call.
//!
//! A **proof set** (VTI-KEY-103) is how a node signs an attestation artefact
//! with each of its `attestation` keys, an Ed25519 key and its ML-DSA-44
//! sibling alike: [`prepare_proof_set`], one signature per key, then
//! [`finish_proof_set`]; [`sign_proof_set`] in one call. Every proof is
//! `assertionMethod`, made over the document without `proof`, with one
//! `created`, so each is the proof its key would make alone.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::canonical::{canonicalize, check_i_json};
use crate::{Algorithm, FormatRefusal, PublicKey, SignError, Signer, VerifyError};

/// A Data Integrity cryptosuite this crate makes and verifies proofs with. Each
/// signs with one algorithm, so the key decides the suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cryptosuite {
    /// `eddsa-jcs-2022`: Ed25519 over SHA-256 digests of the JCS forms.
    EddsaJcs2022,
    /// `mldsa87-jcs-2024`: ML-DSA-87 (FIPS 204, pure, empty context) over
    /// SHA-512 digests of the JCS forms — SHA-512 being the hash W3C
    /// Quantum-Resistant Cryptosuites gives a category 5 suite. `proofValue`
    /// is base58btc, as for `eddsa-jcs-2022`.
    MlDsa87Jcs2024,
    /// `mldsa44-jcs-2024` (W3C Quantum-Resistant Cryptosuites): ML-DSA-44 over
    /// SHA-256 digests of the JCS forms; `proofValue` base64url without
    /// padding (`u`). `keys/sign-document/0.4`.
    MlDsa44Jcs2024,
    /// `mldsa65-jcs-2024` (W3C Quantum-Resistant Cryptosuites): ML-DSA-65 over
    /// SHA-384 digests of the JCS forms; `proofValue` base64url without
    /// padding (`u`). `keys/sign-document/0.4`.
    MlDsa65Jcs2024,
}

impl Cryptosuite {
    /// The suite's name, as a proof's `cryptosuite` carries it.
    pub fn name(self) -> &'static str {
        match self {
            Self::EddsaJcs2022 => "eddsa-jcs-2022",
            Self::MlDsa87Jcs2024 => "mldsa87-jcs-2024",
            Self::MlDsa44Jcs2024 => "mldsa44-jcs-2024",
            Self::MlDsa65Jcs2024 => "mldsa65-jcs-2024",
        }
    }

    /// The suite a name spells, if this crate implements it.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "eddsa-jcs-2022" => Some(Self::EddsaJcs2022),
            "mldsa87-jcs-2024" => Some(Self::MlDsa87Jcs2024),
            "mldsa44-jcs-2024" => Some(Self::MlDsa44Jcs2024),
            "mldsa65-jcs-2024" => Some(Self::MlDsa65Jcs2024),
            _ => None,
        }
    }

    /// The suite a key signing with `algorithm` makes, if any: each algorithm
    /// has at most one. Whether a given version of `keys/sign-document` may
    /// answer with it is [`DocumentSuites::for_algorithm`]'s question.
    pub fn for_algorithm(algorithm: Algorithm) -> Option<Self> {
        match algorithm {
            Algorithm::EdDsa => Some(Self::EddsaJcs2022),
            Algorithm::MlDsa44 => Some(Self::MlDsa44Jcs2024),
            Algorithm::MlDsa65 => Some(Self::MlDsa65Jcs2024),
            Algorithm::MlDsa87 => Some(Self::MlDsa87Jcs2024),
            _ => None,
        }
    }

    /// The algorithm the suite signs with.
    pub fn algorithm(self) -> Algorithm {
        match self {
            Self::EddsaJcs2022 => Algorithm::EdDsa,
            Self::MlDsa44Jcs2024 => Algorithm::MlDsa44,
            Self::MlDsa65Jcs2024 => Algorithm::MlDsa65,
            Self::MlDsa87Jcs2024 => Algorithm::MlDsa87,
        }
    }

    /// The multibase base the suite's `proofValue` is written in, and the only
    /// one a proof under it is read in: base58btc (`z`) for `eddsa-jcs-2022`
    /// and `mldsa87-jcs-2024`, base64url without padding (`u`) for
    /// `mldsa44-jcs-2024` and `mldsa65-jcs-2024`, as W3C Quantum-Resistant
    /// Cryptosuites writes every suite it defines (`keys/sign-document/0.4`,
    /// *Cryptosuite*).
    pub fn proof_value_base(self) -> multibase::Base {
        match self {
            Self::EddsaJcs2022 | Self::MlDsa87Jcs2024 => multibase::Base::Base58Btc,
            Self::MlDsa44Jcs2024 | Self::MlDsa65Jcs2024 => multibase::Base::Base64Url,
        }
    }

    /// `proofValue` for `signature` under this suite: multibase, in the
    /// suite's own base.
    pub fn encode_proof_value(self, signature: &[u8]) -> String {
        multibase::encode(self.proof_value_base(), signature)
    }
}

/// The cryptosuites a version of `keys/sign-document` defines, and so the ones
/// a request at that version may be answered with. The key still decides the
/// suite; the version decides whether that suite is one it can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentSuites {
    /// `keys/sign-document/0.1` – `0.3`: `eddsa-jcs-2022` and
    /// `mldsa87-jcs-2024` (0.3; an earlier version's key vocabulary does not
    /// name an ML-DSA-87 key at all). Both write `proofValue` base58btc, which
    /// these versions fix for every proof, so neither ML-DSA-44 nor ML-DSA-65
    /// has a suite here.
    Through0_3,
    /// `keys/sign-document/0.4` and `0.5` (which extends 0.4 and changes only
    /// the `signerDid` bound): 0.3's two, `mldsa44-jcs-2024` and
    /// `mldsa65-jcs-2024`.
    From0_4,
}

impl DocumentSuites {
    /// The suite a key signing with `algorithm` makes, if this version defines
    /// it.
    pub fn for_algorithm(self, algorithm: Algorithm) -> Option<Cryptosuite> {
        Cryptosuite::for_algorithm(algorithm).filter(|suite| self.admits(*suite))
    }

    /// Whether this version defines `suite`.
    pub fn admits(self, suite: Cryptosuite) -> bool {
        match self {
            Self::Through0_3 => matches!(
                suite,
                Cryptosuite::EddsaJcs2022 | Cryptosuite::MlDsa87Jcs2024
            ),
            Self::From0_4 => true,
        }
    }
}

/// The `eddsa-jcs-2022` proof configuration `keys/sign-document` builds (*The
/// proof* item 1), without `proofValue`.
pub fn document_proof_config(
    document: &Value,
    verification_method: &str,
    proof_purpose: &str,
    created: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
) -> Value {
    proof_config(
        Cryptosuite::EddsaJcs2022,
        document,
        verification_method,
        proof_purpose,
        created,
        challenge,
        domain,
    )
}

/// The proof configuration `keys/sign-document` builds under `suite` (*The
/// proof* item 1), without `proofValue`.
pub fn proof_config(
    suite: Cryptosuite,
    document: &Value,
    verification_method: &str,
    proof_purpose: &str,
    created: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
) -> Value {
    let mut config = Map::new();
    if let Some(context) = document.get("@context") {
        config.insert("@context".into(), context.clone());
    }
    config.insert("type".into(), "DataIntegrityProof".into());
    config.insert("cryptosuite".into(), suite.name().into());
    config.insert("created".into(), created.into());
    config.insert("verificationMethod".into(), verification_method.into());
    config.insert("proofPurpose".into(), proof_purpose.into());
    if let Some(c) = challenge {
        config.insert("challenge".into(), c.into());
    }
    if let Some(d) = domain {
        config.insert("domain".into(), d.into());
    }
    Value::Object(config)
}

/// `eddsa-jcs-2022` hash data: `SHA-256(JCS(config)) || SHA-256(JCS(document))`.
pub fn eddsa_jcs_2022_hash_data(document: &Value, config: &Value) -> Result<[u8; 64], String> {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&Sha256::digest(canonicalize(config)?.as_bytes()));
    out[32..].copy_from_slice(&Sha256::digest(canonicalize(document)?.as_bytes()));
    Ok(out)
}

/// `suite`'s hash data: `H(JCS(config)) || H(JCS(document))`, with SHA-256 for
/// `eddsa-jcs-2022` and `mldsa44-jcs-2024` (64 bytes), SHA-384 for
/// `mldsa65-jcs-2024` (96 bytes) and SHA-512 for `mldsa87-jcs-2024` (128
/// bytes).
pub fn hash_data(suite: Cryptosuite, document: &Value, config: &Value) -> Result<Vec<u8>, String> {
    let config = canonicalize(config)?;
    let document = canonicalize(document)?;
    Ok(match suite {
        Cryptosuite::EddsaJcs2022 | Cryptosuite::MlDsa44Jcs2024 => [
            Sha256::digest(config.as_bytes()).as_slice(),
            Sha256::digest(document.as_bytes()).as_slice(),
        ]
        .concat(),
        Cryptosuite::MlDsa65Jcs2024 => [
            Sha384::digest(config.as_bytes()).as_slice(),
            Sha384::digest(document.as_bytes()).as_slice(),
        ]
        .concat(),
        Cryptosuite::MlDsa87Jcs2024 => [
            Sha512::digest(config.as_bytes()).as_slice(),
            Sha512::digest(document.as_bytes()).as_slice(),
        ]
        .concat(),
    })
}

/// The finished proof: `config` with `proofValue` set to `signature`, in the
/// multibase base of the suite `config` names ([`Cryptosuite::proof_value_base`]).
///
/// A configuration naming no suite this crate implements gets base58btc, the
/// base of every suite but the two W3C Quantum-Resistant ones.
pub fn finish_proof(config: Value, signature: &[u8]) -> Value {
    let suite = config
        .get("cryptosuite")
        .and_then(Value::as_str)
        .and_then(Cryptosuite::from_name);
    match suite {
        Some(suite) => finish_proof_in(suite, config, signature),
        None => {
            let mut config = config;
            config["proofValue"] = multibase::encode(multibase::Base::Base58Btc, signature).into();
            config
        }
    }
}

/// The finished proof under `suite`: `config` with `proofValue` set to
/// `signature` in `suite`'s base.
pub fn finish_proof_in(suite: Cryptosuite, mut config: Value, signature: &[u8]) -> Value {
    config["proofValue"] = suite.encode_proof_value(signature).into();
    config
}

/// A document, its proof configuration and the hash data to sign: what is
/// signed, before it is.
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentSigningInput {
    suite: Cryptosuite,
    document: Value,
    config: Value,
    hash_data: Vec<u8>,
}

impl DocumentSigningInput {
    /// The bytes to sign: 64 for `eddsa-jcs-2022` and `mldsa44-jcs-2024`, 96
    /// for `mldsa65-jcs-2024`, 128 for `mldsa87-jcs-2024`.
    pub fn bytes(&self) -> &[u8] {
        &self.hash_data
    }

    /// The proof configuration, without `proofValue`.
    pub fn config(&self) -> &Value {
        &self.config
    }

    /// The cryptosuite the proof is made under.
    pub fn suite(&self) -> Cryptosuite {
        self.suite
    }
}

/// A document and the proof that secures it.
#[derive(Debug, Clone, PartialEq)]
pub struct Secured {
    /// The document with `proof` added.
    pub document: Value,
    /// The proof alone.
    pub proof: Value,
}

/// Build the proof configuration and the hash data for `document` under
/// `suite` — the suite of the key that will sign ([`Cryptosuite::for_algorithm`]).
/// The document must not already carry a proof, and every number in it must
/// survive RFC 8785 exactly. Nothing is signed; a refusal here means nothing
/// ever will be.
pub fn prepare_document(
    suite: Cryptosuite,
    document: &Value,
    verification_method: &str,
    proof_purpose: &str,
    created: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
) -> Result<DocumentSigningInput, FormatRefusal> {
    if document.get("proof").is_some() {
        return Err(FormatRefusal::ProofPresent);
    }
    check_i_json(document).map_err(|_| FormatRefusal::DocumentInvalid("notCanonicalizable"))?;
    let config = proof_config(
        suite,
        document,
        verification_method,
        proof_purpose,
        created,
        challenge,
        domain,
    );
    let hash_data = hash_data(suite, document, &config)
        .map_err(|_| FormatRefusal::DocumentInvalid("notCanonicalizable"))?;
    Ok(DocumentSigningInput {
        suite,
        document: document.clone(),
        config,
        hash_data,
    })
}

/// The secured document: `input`'s document with the proof `signature` makes.
///
/// Takes the input by value: the document it holds becomes the secured one,
/// so a document is copied once between preparing and finishing, not twice.
pub fn finish_document(input: DocumentSigningInput, signature: &[u8]) -> Secured {
    let DocumentSigningInput {
        suite,
        mut document,
        config,
        ..
    } = input;
    let proof = finish_proof_in(suite, config, signature);
    document["proof"] = proof.clone();
    Secured { document, proof }
}

/// A proof over `document` by `signer`, under the suite its key decides
/// ([`Cryptosuite::for_algorithm`]): `eddsa-jcs-2022` for Ed25519,
/// `mldsa44-jcs-2024`, `mldsa65-jcs-2024` or `mldsa87-jcs-2024` for ML-DSA —
/// if `suites`, the version of `keys/sign-document` being answered, defines
/// it. A key whose suite that version does not define is
/// [`SignError::NoCryptosuite`], so a signer answering 0.3 can never put a
/// base64url ML-DSA-44 / -65 proof in its answer.
pub fn sign_document(
    suites: DocumentSuites,
    signer: &dyn Signer,
    document: &Value,
    verification_method: &str,
    proof_purpose: &str,
    created: &str,
    challenge: Option<&str>,
    domain: Option<&str>,
) -> Result<Secured, SignError> {
    let Some(suite) = suites.for_algorithm(signer.algorithm()) else {
        return Err(SignError::NoCryptosuite(signer.algorithm()));
    };
    let input = prepare_document(
        suite,
        document,
        verification_method,
        proof_purpose,
        created,
        challenge,
        domain,
    )?;
    let signature = signer.sign(input.bytes())?;
    Ok(finish_document(input, &signature))
}

/// Verify the proof of `secured` against `key`, under the suite the proof
/// names, which must be the suite of `key`'s algorithm.
///
/// The hash data is built from every member of the proof except `proofValue`,
/// `challenge` and `domain` included: a proof bound to a challenge must not
/// verify as one that is not.
pub fn verify_document(secured: &Value, key: &PublicKey) -> Result<(), VerifyError> {
    let malformed = |m: &str| VerifyError::Malformed(m.to_string());
    let Some(Value::Object(proof)) = secured.get("proof") else {
        return Err(malformed("the document has no single proof object"));
    };
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof") {
        return Err(malformed("the proof is not a Data Integrity proof"));
    }
    let Some(suite) = proof
        .get("cryptosuite")
        .and_then(Value::as_str)
        .and_then(Cryptosuite::from_name)
    else {
        return Err(malformed(
            "the proof is not an eddsa-jcs-2022, mldsa44-jcs-2024, mldsa65-jcs-2024 or \
             mldsa87-jcs-2024 proof",
        ));
    };
    if key.algorithm() != suite.algorithm() {
        return Err(VerifyError::Algorithm {
            expected: key.algorithm(),
            got: suite.name().to_string(),
        });
    }
    let signature = proof_value_signature(suite, proof.get("proofValue"))?;
    let mut options = proof.clone();
    options.remove("proofValue");
    let mut unsecured = secured.clone();
    if let Some(members) = unsecured.as_object_mut() {
        members.remove("proof");
    }
    let hash_data = hash_data(suite, &unsecured, &Value::Object(options))
        .map_err(|_| malformed("the document cannot be canonicalised"))?;
    key.verify(&hash_data, &signature)
}

/// The purpose every proof of a proof set this crate makes is made for: a
/// proof set is how a node signs an attestation artefact with each of its
/// `attestation` keys (VTI-KEY-103), and an attestation is relied on through
/// `assertionMethod` (VTI-KEY-022).
pub const PROOF_SET_PURPOSE: &str = "assertionMethod";

/// One proof of a proof set: the suite it is made under — the suite of the key
/// that will sign it ([`Cryptosuite::for_algorithm`]) — and that key's
/// verification method.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProofSetMember {
    /// The cryptosuite the proof is made under.
    pub suite: Cryptosuite,
    /// The verification method of the key that signs it.
    pub verification_method: String,
}

impl ProofSetMember {
    /// A proof under `suite` by the key at `verification_method`.
    pub fn new(suite: Cryptosuite, verification_method: impl Into<String>) -> Self {
        Self {
            suite,
            verification_method: verification_method.into(),
        }
    }
}

/// A document and, for each proof of the set that will secure it, its
/// configuration and the bytes to sign: what is signed, before it is.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofSetSigningInput {
    document: Value,
    members: Vec<DocumentSigningInput>,
}

impl ProofSetSigningInput {
    /// One input per proof, in the order the members were given: sign each
    /// one's [`DocumentSigningInput::bytes`] with the key of its
    /// `verificationMethod`, and pass the signatures to [`finish_proof_set`]
    /// in the same order.
    pub fn members(&self) -> &[DocumentSigningInput] {
        &self.members
    }
}

/// A document and the proof set that secures it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SecuredSet {
    /// The document with `proof` added, as an array of every proof.
    pub document: Value,
    /// The proofs alone, in the order the members were given.
    pub proofs: Vec<Value>,
}

/// Build, for a Data Integrity **proof set** over `document` (VTI-KEY-103),
/// each proof's configuration and the bytes it signs: one proof per member,
/// every one for [`PROOF_SET_PURPOSE`] and with the same `created`.
///
/// The proofs of a set are independent (W3C Data Integrity, *Proof Sets*):
/// each is computed over the document without any `proof`, so each is exactly
/// the proof [`prepare_document`] would build for its member alone, and none
/// carries a `previousProof`. A verifier may therefore check them in any order,
/// and each keeps its own suite's `proofValue` base.
///
/// Every proof of a set is by one controller (VTI-KEY-103): each member's
/// verification method is a DID URL of the same DID, or a `#fragment`
/// resolved against it, and each proof names its method absolute.
///
/// Refused, so that nothing is ever signed: a document that already carries a
/// proof ([`FormatRefusal::ProofPresent`]: a set is made whole, never added
/// to), an empty set, a verification method that is not a DID URL with a
/// fragment, members of two DIDs (or only `#fragment`s, which name none), two
/// members naming the same verification method once resolved (`#k` and
/// `did:…#k` are one key), and a document RFC 8785 cannot canonicalise.
pub fn prepare_proof_set(
    document: &Value,
    members: &[ProofSetMember],
    created: &str,
) -> Result<ProofSetSigningInput, FormatRefusal> {
    prepare_proof_set_for(document, members, PROOF_SET_PURPOSE, created)
}

/// [`prepare_proof_set`] for proofs made for `proof_purpose` rather than
/// [`PROOF_SET_PURPOSE`]: every proof of the set for that one purpose, with
/// the same `created`, under the same rules.
///
/// For a document a node signs with each of its keys of another relationship:
/// a Trust Task reply from a node whose DID lists an ML-DSA `authentication`
/// key carries an `authentication` proof by its classical operational key and
/// one by that ML-DSA key (`vta/contexts/secrets/2.0` *Conformance* item 10).
pub fn prepare_proof_set_for(
    document: &Value,
    members: &[ProofSetMember],
    proof_purpose: &str,
    created: &str,
) -> Result<ProofSetSigningInput, FormatRefusal> {
    if document.get("proof").is_some() {
        return Err(FormatRefusal::ProofPresent);
    }
    if members.is_empty() {
        return Err(FormatRefusal::InvalidArgument(
            "a proof set needs at least one proof".to_string(),
        ));
    }
    let methods = resolved_methods(members)?;
    let members = members
        .iter()
        .zip(&methods)
        .map(|(m, verification_method)| {
            prepare_document(
                m.suite,
                document,
                verification_method,
                proof_purpose,
                created,
                None,
                None,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ProofSetSigningInput {
        document: document.clone(),
        members,
    })
}

/// The members' verification methods, absolute, once each is checked to be
/// a method of the set's one DID and named once (VTI-KEY-103).
fn resolved_methods(members: &[ProofSetMember]) -> Result<Vec<String>, FormatRefusal> {
    let refuse = |m: String| Err(FormatRefusal::InvalidArgument(m));
    let mut did: Option<&str> = None;
    for member in members {
        let vm = member.verification_method.as_str();
        if vm.starts_with('#') {
            continue;
        }
        let Some((member_did, _)) = vm
            .split_once('#')
            .filter(|(d, f)| d.starts_with("did:") && !f.is_empty())
        else {
            return refuse(format!(
                "a proof set's verification method {vm} is not a DID URL naming a key"
            ));
        };
        match did {
            None => did = Some(member_did),
            Some(d) if d == member_did => {}
            Some(d) => {
                return refuse(format!(
                    "a proof set's proofs are by one controller (VTI-KEY-103), but its members \
                     name {d} and {member_did}"
                ));
            }
        }
    }
    let Some(did) = did else {
        return refuse(
            "a proof set's verification methods are all relative and name no DID".to_string(),
        );
    };
    let mut resolved: Vec<String> = Vec::with_capacity(members.len());
    for member in members {
        let vm = &member.verification_method;
        let absolute = match vm.strip_prefix('#') {
            Some("") => {
                return refuse(format!(
                    "a proof set's verification method {vm} names no key"
                ));
            }
            Some(fragment) => format!("{did}#{fragment}"),
            None => vm.clone(),
        };
        if resolved.contains(&absolute) {
            return refuse(format!(
                "a proof set names the verification method {absolute} twice"
            ));
        }
        resolved.push(absolute);
    }
    Ok(resolved)
}

/// The secured document: `input`'s document with `proof` set to the array of
/// proofs `signatures` make, the signature of member `i` at `signatures[i]`.
///
/// # Errors
/// [`FormatRefusal::InvalidArgument`] when there is not exactly one signature
/// per member; nothing is finished.
pub fn finish_proof_set<S: AsRef<[u8]>>(
    input: ProofSetSigningInput,
    signatures: &[S],
) -> Result<SecuredSet, FormatRefusal> {
    let ProofSetSigningInput {
        mut document,
        members,
    } = input;
    if signatures.len() != members.len() {
        return Err(FormatRefusal::InvalidArgument(format!(
            "a proof set of {} proofs needs {} signatures, got {}",
            members.len(),
            members.len(),
            signatures.len()
        )));
    }
    let proofs: Vec<Value> = members
        .into_iter()
        .zip(signatures)
        .map(|(member, signature)| finish_proof_in(member.suite, member.config, signature.as_ref()))
        .collect();
    document["proof"] = Value::Array(proofs.clone());
    Ok(SecuredSet { document, proofs })
}

/// A proof set over `document` (VTI-KEY-103): one [`PROOF_SET_PURPOSE`] proof
/// per signer, each under the suite its key decides
/// ([`Cryptosuite::for_algorithm`]) and by the verification method paired with
/// it, all with the same `created`. [`prepare_proof_set`], the signatures,
/// then [`finish_proof_set`].
///
/// A signer whose key no suite signs with is [`SignError::NoCryptosuite`].
///
/// The suite is the key's under every suite this crate implements, which is
/// right for an attestation artefact. A set returned as a `keys/sign-document`
/// answer would need that version's [`DocumentSuites`] gate as well, so that a
/// 0.3 answer never carries a base64url ML-DSA-44 proof.
pub fn sign_proof_set(
    signers: &[(&dyn Signer, &str)],
    document: &Value,
    created: &str,
) -> Result<SecuredSet, SignError> {
    let members = signers
        .iter()
        .map(|(signer, vm)| {
            Cryptosuite::for_algorithm(signer.algorithm())
                .map(|suite| ProofSetMember::new(suite, *vm))
                .ok_or(SignError::NoCryptosuite(signer.algorithm()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let input = prepare_proof_set(document, &members, created)?;
    let signatures = input
        .members()
        .iter()
        .zip(signers)
        .map(|(member, (signer, _))| signer.sign(member.bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(finish_proof_set(input, &signatures)?)
}

/// Check that `proof`'s `proofValue` is in the base its `cryptosuite` fixes
/// ([`Cryptosuite::proof_value_base`]), without verifying the signature.
///
/// `keys/sign-document/0.4`'s schema admits base58btc and base64url for every
/// suite, so a schema-valid answer may still carry a proof in the wrong base;
/// a producer, and any verifier, refuses one (*Conformance*). A proof naming a
/// suite this crate does not implement is malformed.
pub fn check_proof_value_base(proof: &Value) -> Result<(), VerifyError> {
    let Some(suite) = proof
        .get("cryptosuite")
        .and_then(Value::as_str)
        .and_then(Cryptosuite::from_name)
    else {
        return Err(VerifyError::Malformed(
            "the proof names no cryptosuite this crate implements".to_string(),
        ));
    };
    proof_value_signature(suite, proof.get("proofValue")).map(|_| ())
}

/// The signature `proof_value` carries, read only in `suite`'s base: a proof
/// whose value is the same bytes in another base is not a proof under that
/// suite, and decoding it anyway would make the base the signer's choice.
fn proof_value_signature(
    suite: Cryptosuite,
    proof_value: Option<&Value>,
) -> Result<Vec<u8>, VerifyError> {
    let proof_value = proof_value
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Malformed("the proof has no proofValue".to_string()))?;
    let (base, signature) = crate::bounded_multibase::decode(proof_value)
        .map_err(|_| VerifyError::Malformed("the proofValue is not multibase".to_string()))?;
    if base != suite.proof_value_base() {
        let wanted = match suite.proof_value_base() {
            multibase::Base::Base58Btc => "base58btc (z)",
            _ => "base64url without padding (u)",
        };
        return Err(VerifyError::Malformed(format!(
            "the proofValue is not in the base {} fixes, {wanted}",
            suite.name()
        )));
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::SigningSecret;

    const VM: &str = "did:key:z6MkExample#z6MkExample";

    fn document() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "did:key:z6MkExample",
            "credentialSubject": { "id": "did:example:agent" }
        })
    }

    fn sign(secret: &SigningSecret) -> Secured {
        sign_document(
            DocumentSuites::From0_4,
            secret,
            &document(),
            VM,
            "assertionMethod",
            "2026-11-11T00:00:00Z",
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn the_proof_configuration_carries_what_the_cryptosuite_signs_over() {
        let config = document_proof_config(
            &document(),
            VM,
            "assertionMethod",
            "2026-11-11T00:00:00Z",
            Some("c"),
            Some("d"),
        );

        assert_eq!(
            config,
            json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "created": "2026-11-11T00:00:00Z",
                "verificationMethod": VM,
                "proofPurpose": "assertionMethod",
                "challenge": "c",
                "domain": "d"
            })
        );
        let bare = document_proof_config(&json!({"a": 1}), VM, "authentication", "t", None, None);
        assert!(
            bare.get("@context").is_none()
                && bare.get("challenge").is_none()
                && bare.get("domain").is_none()
        );
    }

    #[test]
    fn the_hash_data_is_the_two_digests_in_the_order_the_cryptosuite_defines() {
        let document = json!({"b": 1, "a": 2});
        let config = json!({"z": 1});

        let hash_data = eddsa_jcs_2022_hash_data(&document, &config).unwrap();

        assert_eq!(&hash_data[..32], Sha256::digest(br#"{"z":1}"#).as_slice());
        assert_eq!(
            &hash_data[32..],
            Sha256::digest(br#"{"a":2,"b":1}"#).as_slice()
        );
    }

    #[test]
    fn a_signed_document_verifies_and_carries_a_multibase_proof_value() {
        let secret = SigningSecret::ed25519([4; 32]);

        let secured = sign(&secret);

        assert_eq!(secured.document["proof"], secured.proof);
        assert!(
            secured.proof["proofValue"]
                .as_str()
                .unwrap()
                .starts_with('z')
        );
        assert_eq!(
            verify_document(&secured.document, &secret.public_key()),
            Ok(())
        );
    }

    #[test]
    fn making_the_signature_yourself_gives_the_same_proof_as_signing_in_one_call() {
        let secret = SigningSecret::ed25519([4; 32]);

        let input = prepare_document(
            Cryptosuite::EddsaJcs2022,
            &document(),
            VM,
            "assertionMethod",
            "2026-11-11T00:00:00Z",
            None,
            None,
        )
        .unwrap();
        let in_phases = {
            let signature = secret.sign_message(input.bytes());
            finish_document(input, &signature)
        };

        assert_eq!(in_phases, sign(&secret));
        assert_eq!(
            sign(&secret),
            sign(&secret),
            "the same inputs make the same proof"
        );
    }

    #[test]
    fn a_proof_does_not_verify_after_the_document_or_the_proof_changes_or_under_another_key() {
        let secret = SigningSecret::ed25519([4; 32]);
        let secured = sign(&secret).document;

        let mut tampered_document = secured.clone();
        tampered_document["credentialSubject"]["id"] = "did:example:other".into();
        let mut tampered_proof = secured.clone();
        tampered_proof["proof"]["created"] = "2026-11-12T00:00:00Z".into();

        for tampered in [tampered_document, tampered_proof] {
            assert_eq!(
                verify_document(&tampered, &secret.public_key()),
                Err(VerifyError::Signature)
            );
        }
        assert_eq!(
            verify_document(&secured, &SigningSecret::ed25519([5; 32]).public_key()),
            Err(VerifyError::Signature)
        );
    }

    /// A proof bound to a challenge and a domain verifies only with them: both
    /// are part of the signed configuration.
    #[test]
    fn a_challenge_and_a_domain_are_signed_and_cannot_be_dropped_or_swapped() {
        let secret = SigningSecret::ed25519([4; 32]);
        let secured = sign_document(
            DocumentSuites::From0_4,
            &secret,
            &document(),
            VM,
            "authentication",
            "2026-11-11T00:00:00Z",
            Some("nonce-1"),
            Some("example.com"),
        )
        .unwrap()
        .document;
        assert_eq!(verify_document(&secured, &secret.public_key()), Ok(()));

        for edit in [
            |p: &mut Value| {
                p.as_object_mut().unwrap().remove("challenge");
            },
            |p: &mut Value| {
                p["challenge"] = "nonce-2".into();
            },
            |p: &mut Value| {
                p.as_object_mut().unwrap().remove("domain");
            },
            |p: &mut Value| {
                p["domain"] = "evil.example".into();
            },
        ] {
            let mut changed = secured.clone();
            edit(&mut changed["proof"]);
            assert_eq!(
                verify_document(&changed, &secret.public_key()),
                Err(VerifyError::Signature)
            );
        }
    }

    #[test]
    fn a_document_that_already_carries_a_proof_is_refused() {
        let mut signed = document();
        signed["proof"] = json!({});

        assert_eq!(
            prepare_document(
                Cryptosuite::EddsaJcs2022,
                &signed,
                VM,
                "assertionMethod",
                "t",
                None,
                None
            ),
            Err(FormatRefusal::ProofPresent)
        );
    }

    #[test]
    fn a_number_a_double_cannot_hold_is_refused_rather_than_signed_as_another_value() {
        let big = json!({"issuer": "did:key:z6MkExample", "n": 9_007_199_254_740_993u64});

        assert_eq!(
            prepare_document(
                Cryptosuite::EddsaJcs2022,
                &big,
                VM,
                "assertionMethod",
                "t",
                None,
                None
            ),
            Err(FormatRefusal::DocumentInvalid("notCanonicalizable"))
        );
    }

    #[test]
    fn a_key_no_suite_signs_with_makes_no_proof() {
        let p256 = SigningSecret::p256_from_slice(&[5; 32]).unwrap();
        let ml65 = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa65, &[6; 32]).unwrap();

        assert_eq!(
            sign_document(
                DocumentSuites::From0_4,
                &p256,
                &document(),
                VM,
                "assertionMethod",
                "t",
                None,
                None
            ),
            Err(SignError::NoCryptosuite(Algorithm::Es256))
        );
        // Answering 0.3, the one-call signer refuses the key rather than make
        // a proof 0.3 cannot carry.
        assert_eq!(
            sign_document(
                DocumentSuites::Through0_3,
                &ml65,
                &document(),
                VM,
                "assertionMethod",
                "t",
                None,
                None
            ),
            Err(SignError::NoCryptosuite(Algorithm::MlDsa65))
        );
        // The key has a suite, but `keys/sign-document/0.3` does not define
        // it: 0.3 fixes every proofValue as base58btc, which ML-DSA-65's W3C
        // suite does not use.
        assert_eq!(
            DocumentSuites::Through0_3.for_algorithm(ml65.algorithm()),
            None
        );
        assert!(matches!(
            verify_document(
                &sign(&SigningSecret::ed25519([4; 32])).document,
                &p256.public_key()
            ),
            Err(VerifyError::Algorithm { .. })
        ));
    }

    #[test]
    fn a_document_without_a_usable_proof_is_malformed_not_unverified() {
        let key = SigningSecret::ed25519([4; 32]).public_key();
        let mut other_suite = sign(&SigningSecret::ed25519([4; 32])).document;
        other_suite["proof"]["cryptosuite"] = "ecdsa-jcs-2019".into();

        for bad in [document(), json!({"proof": []}), other_suite] {
            assert!(
                matches!(verify_document(&bad, &key), Err(VerifyError::Malformed(_))),
                "{bad}"
            );
        }
    }

    /// eddsa-jcs-2022 carries `proofValue` as base58btc; the same signature
    /// in another multibase base is malformed, not a proof.
    #[test]
    fn a_proof_value_in_another_base_is_malformed() {
        let secret = SigningSecret::ed25519([4; 32]);
        let mut secured = sign(&secret).document;
        let (_, signature) =
            multibase::decode(secured["proof"]["proofValue"].as_str().unwrap()).unwrap();
        for base in [multibase::Base::Base64, multibase::Base::Base16Lower] {
            secured["proof"]["proofValue"] = multibase::encode(base, &signature).into();
            assert!(
                matches!(
                    verify_document(&secured, &secret.public_key()),
                    Err(VerifyError::Malformed(_))
                ),
                "{base:?}"
            );
        }
    }

    /// The `mldsa87-jcs-2024` reference vector (affinidi-data-integrity's
    /// fixture, seed 0x05 × 32): the same configuration, document and seed
    /// give the same proof, byte for byte, and the proof verifies.
    #[test]
    fn an_mldsa87_jcs_2024_proof_reproduces_the_reference_vector() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/mldsa87-jcs-2024.json")).unwrap();
        let seed = hex::decode(fixture["seed_hex"].as_str().unwrap()).unwrap();
        let secret = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa87, &seed).unwrap();
        let expected = &fixture["expected_proof"];
        let mut config = expected.clone();
        config.as_object_mut().unwrap().remove("proofValue");
        let document = &fixture["document"];

        let hash_data = hash_data(Cryptosuite::MlDsa87Jcs2024, document, &config).unwrap();
        let proof = finish_proof(config, &secret.sign_message(&hash_data));

        assert_eq!(&proof, expected);
        let mut secured = document.clone();
        secured["proof"] = proof;
        assert_eq!(verify_document(&secured, &secret.public_key()), Ok(()));
    }

    #[test]
    fn mldsa87_jcs_2024_hash_data_is_two_sha512_digests_config_first() {
        let document = json!({"b": 1, "a": 2});
        let config = json!({"z": 1});

        let bytes = hash_data(Cryptosuite::MlDsa87Jcs2024, &document, &config).unwrap();

        assert_eq!(bytes.len(), 128);
        assert_eq!(&bytes[..64], Sha512::digest(br#"{"z":1}"#).as_slice());
        assert_eq!(&bytes[64..], Sha512::digest(br#"{"a":2,"b":1}"#).as_slice());
        assert_eq!(
            hash_data(Cryptosuite::EddsaJcs2022, &document, &config).unwrap(),
            eddsa_jcs_2022_hash_data(&document, &config).unwrap()
        );
    }

    #[test]
    fn an_ml_dsa_87_key_signs_mldsa87_jcs_2024_the_same_in_phases_and_in_one_call() {
        let secret = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa87, &[6; 32]).unwrap();

        let input = prepare_document(
            Cryptosuite::MlDsa87Jcs2024,
            &document(),
            VM,
            "assertionMethod",
            "2026-11-11T00:00:00Z",
            None,
            None,
        )
        .unwrap();
        assert_eq!(input.bytes().len(), 128);
        let in_phases = {
            let signature = secret.sign_message(input.bytes());
            finish_document(input, &signature)
        };
        let one_call = sign(&secret);

        assert_eq!(in_phases, one_call);
        assert_eq!(one_call.proof["cryptosuite"], "mldsa87-jcs-2024");
        assert_eq!(
            one_call.proof["@context"],
            json!(["https://www.w3.org/ns/credentials/v2"])
        );
        assert_eq!(
            verify_document(&one_call.document, &secret.public_key()),
            Ok(())
        );
    }

    /// The suite a proof names must be its key's: neither key verifies the
    /// other suite's proof, even with the name changed to match.
    #[test]
    fn a_proof_verifies_only_under_its_own_suite_and_key_type() {
        let ed = SigningSecret::ed25519([4; 32]);
        let ml = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa87, &[6; 32]).unwrap();
        let ml_proof = sign(&ml).document;
        let mut renamed = sign(&ed).document;
        renamed["proof"]["cryptosuite"] = "mldsa87-jcs-2024".into();

        assert!(matches!(
            verify_document(&ml_proof, &ed.public_key()),
            Err(VerifyError::Algorithm { .. })
        ));
        assert!(matches!(
            verify_document(&renamed, &ed.public_key()),
            Err(VerifyError::Algorithm { .. })
        ));
        assert!(matches!(
            verify_document(&renamed, &ml.public_key()),
            Err(VerifyError::Signature)
        ));
    }

    #[test]
    fn the_key_decides_the_suite() {
        for (algorithm, suite) in [
            (Algorithm::EdDsa, Some(Cryptosuite::EddsaJcs2022)),
            (Algorithm::MlDsa44, Some(Cryptosuite::MlDsa44Jcs2024)),
            (Algorithm::MlDsa65, Some(Cryptosuite::MlDsa65Jcs2024)),
            (Algorithm::MlDsa87, Some(Cryptosuite::MlDsa87Jcs2024)),
            (Algorithm::Es256, None),
        ] {
            assert_eq!(Cryptosuite::for_algorithm(algorithm), suite);
            assert_eq!(DocumentSuites::From0_4.for_algorithm(algorithm), suite);
            if let Some(suite) = suite {
                assert_eq!(suite.algorithm(), algorithm);
                assert_eq!(Cryptosuite::from_name(suite.name()), Some(suite));
            }
        }
        // No RDFC suite, ever: this crate canonicalises with RFC 8785 only.
        for name in ["mldsa44-rdfc-2024", "mldsa65-rdfc-2024", "eddsa-rdfc-2022"] {
            assert_eq!(Cryptosuite::from_name(name), None, "{name}");
        }
    }

    /// `keys/sign-document/0.3` defines `eddsa-jcs-2022` and
    /// `mldsa87-jcs-2024` only; 0.4 adds the two W3C ML-DSA suites.
    #[test]
    fn a_version_answers_only_with_the_suites_it_defines() {
        for (algorithm, through_0_3) in [
            (Algorithm::EdDsa, Some(Cryptosuite::EddsaJcs2022)),
            (Algorithm::MlDsa87, Some(Cryptosuite::MlDsa87Jcs2024)),
            (Algorithm::MlDsa44, None),
            (Algorithm::MlDsa65, None),
            (Algorithm::Es256, None),
        ] {
            assert_eq!(
                DocumentSuites::Through0_3.for_algorithm(algorithm),
                through_0_3,
                "{algorithm:?}"
            );
        }
    }

    /// The base is the suite's: `z` for `eddsa-jcs-2022` and
    /// `mldsa87-jcs-2024`, `u` (base64url, no padding) for the W3C ML-DSA
    /// suites.
    #[test]
    fn each_suite_fixes_its_proof_value_base() {
        for (suite, base, prefix) in [
            (Cryptosuite::EddsaJcs2022, multibase::Base::Base58Btc, 'z'),
            (Cryptosuite::MlDsa87Jcs2024, multibase::Base::Base58Btc, 'z'),
            (Cryptosuite::MlDsa44Jcs2024, multibase::Base::Base64Url, 'u'),
            (Cryptosuite::MlDsa65Jcs2024, multibase::Base::Base64Url, 'u'),
        ] {
            assert_eq!(suite.proof_value_base(), base, "{suite:?}");
            // 0xfb 0xff: two bytes whose base64 is `-_8` in the URL alphabet
            // and `+/8` in the standard one, unpadded either way.
            let encoded = suite.encode_proof_value(&[0xfb, 0xff]);
            assert!(encoded.starts_with(prefix), "{suite:?}: {encoded}");
            if prefix == 'u' {
                assert_eq!(encoded, "u-_8");
            }
        }
    }

    fn ml_dsa(algorithm: Algorithm) -> SigningSecret {
        SigningSecret::ml_dsa_from_seed(algorithm, &[7; 32]).unwrap()
    }

    /// ML-DSA-44 and ML-DSA-65 sign their W3C suites: the hash data is two
    /// digests of the suite's hash, the proofValue is `u`, the phases and the
    /// one call agree, and the proof verifies.
    #[test]
    fn ml_dsa_44_and_65_keys_sign_their_w3c_suites() {
        for (algorithm, suite, digest_len) in [
            (Algorithm::MlDsa44, Cryptosuite::MlDsa44Jcs2024, 32),
            (Algorithm::MlDsa65, Cryptosuite::MlDsa65Jcs2024, 48),
        ] {
            let secret = ml_dsa(algorithm);
            let input = prepare_document(
                suite,
                &document(),
                VM,
                "assertionMethod",
                "2026-11-11T00:00:00Z",
                None,
                None,
            )
            .unwrap();
            assert_eq!(input.bytes().len(), 2 * digest_len, "{suite:?}");
            let config = canonicalize(input.config()).unwrap();
            let doc = canonicalize(&document()).unwrap();
            let expected: Vec<u8> = match suite {
                Cryptosuite::MlDsa44Jcs2024 => [
                    Sha256::digest(config.as_bytes()).to_vec(),
                    Sha256::digest(doc.as_bytes()).to_vec(),
                ]
                .concat(),
                _ => [
                    Sha384::digest(config.as_bytes()).to_vec(),
                    Sha384::digest(doc.as_bytes()).to_vec(),
                ]
                .concat(),
            };
            assert_eq!(input.bytes(), expected.as_slice(), "{suite:?}");

            let in_phases = {
                let signature = secret.sign_message(input.bytes());
                finish_document(input, &signature)
            };
            let one_call = sign(&secret);
            assert_eq!(in_phases, one_call, "{suite:?}");
            assert_eq!(one_call.proof["cryptosuite"], suite.name());
            let proof_value = one_call.proof["proofValue"].as_str().unwrap();
            assert!(proof_value.starts_with('u'), "{suite:?}");
            assert!(!proof_value.contains(['=', '+', '/']), "{suite:?}");
            assert_eq!(
                verify_document(&one_call.document, &secret.public_key()),
                Ok(())
            );
            assert_eq!(check_proof_value_base(&one_call.proof), Ok(()));
        }
    }

    /// A proof in a base its suite does not fix is malformed, under every
    /// suite and in both directions: the same signature bytes re-encoded `z`
    /// under an ML-DSA-44 / -65 suite, or `u` under `eddsa-jcs-2022` /
    /// `mldsa87-jcs-2024` (`keys/sign-document/0.4`, *Conformance*).
    #[test]
    fn a_proof_value_in_the_other_base_is_refused_under_every_suite() {
        for secret in [
            SigningSecret::ed25519([4; 32]),
            ml_dsa(Algorithm::MlDsa44),
            ml_dsa(Algorithm::MlDsa65),
            ml_dsa(Algorithm::MlDsa87),
        ] {
            let mut secured = sign(&secret).document;
            let (base, signature) =
                multibase::decode(secured["proof"]["proofValue"].as_str().unwrap()).unwrap();
            let other = if base == multibase::Base::Base58Btc {
                multibase::Base::Base64Url
            } else {
                multibase::Base::Base58Btc
            };
            secured["proof"]["proofValue"] = multibase::encode(other, &signature).into();
            assert!(
                matches!(
                    verify_document(&secured, &secret.public_key()),
                    Err(VerifyError::Malformed(_))
                ),
                "{:?}",
                secret.algorithm()
            );
            assert!(matches!(
                check_proof_value_base(&secured["proof"]),
                Err(VerifyError::Malformed(_))
            ));
        }
    }

    // ─── Proof sets (VTI-KEY-103) ───────────────────────────────────────

    const ED_VM: &str = "did:webvh:QmScid:vta.example#attest-ed";
    const ML_VM: &str = "did:webvh:QmScid:vta.example#attest-mldsa";
    const CREATED: &str = "2026-12-15T00:00:00Z";

    /// The `vta-key-roles` template's two attestation keys.
    fn attestation_keys() -> (SigningSecret, SigningSecret) {
        (SigningSecret::ed25519([4; 32]), ml_dsa(Algorithm::MlDsa44))
    }

    fn sign_set(ed: &SigningSecret, ml: &SigningSecret) -> SecuredSet {
        sign_proof_set(&[(ed, ED_VM), (ml, ML_VM)], &document(), CREATED).unwrap()
    }

    /// The document carrying `proof` alone, for [`verify_document`].
    fn with_single(proof: &Value) -> Value {
        let mut doc = document();
        doc["proof"] = proof.clone();
        doc
    }

    /// VTI-KEY-103: an Ed25519 and an ML-DSA-44 attestation key sign one
    /// document as a set. Each proof is `assertionMethod`, carries the same
    /// `created`, names its own key and suite, and verifies alone over the
    /// document without `proof`; neither chains to the other.
    #[test]
    fn vti_key_103_a_proof_set_holds_one_assertion_proof_per_key() {
        let (ed, ml) = attestation_keys();
        let set = sign_set(&ed, &ml);

        assert_eq!(set.document["proof"], Value::Array(set.proofs.clone()));
        assert_eq!(set.proofs.len(), 2);
        for (proof, (suite, vm, key)) in set.proofs.iter().zip([
            (Cryptosuite::EddsaJcs2022, ED_VM, ed.public_key()),
            (Cryptosuite::MlDsa44Jcs2024, ML_VM, ml.public_key()),
        ]) {
            assert_eq!(proof["proofPurpose"], PROOF_SET_PURPOSE);
            assert_eq!(proof["created"], CREATED);
            assert_eq!(proof["cryptosuite"], suite.name());
            assert_eq!(proof["verificationMethod"], vm);
            assert!(proof.get("previousProof").is_none());
            assert_eq!(verify_document(&with_single(proof), &key), Ok(()));
        }
    }

    /// Each proof of a set is the proof the single-proof path makes for its
    /// key: the set changes no proof's bytes.
    #[test]
    fn each_proof_of_a_set_is_the_proof_its_key_makes_alone() {
        let (ed, ml) = attestation_keys();
        let set = sign_set(&ed, &ml);
        for (proof, (secret, vm)) in set.proofs.iter().zip([(&ed, ED_VM), (&ml, ML_VM)]) {
            let alone = sign_document(
                DocumentSuites::From0_4,
                secret,
                &document(),
                vm,
                PROOF_SET_PURPOSE,
                CREATED,
                None,
                None,
            )
            .unwrap();
            assert_eq!(proof, &alone.proof);
        }
    }

    /// Each suite keeps its own `proofValue` base in a set: base58btc for
    /// `eddsa-jcs-2022`, base64url for `mldsa44-jcs-2024`.
    #[test]
    fn vti_key_103_each_proof_keeps_its_suites_proof_value_base() {
        let (ed, ml) = attestation_keys();
        let set = sign_set(&ed, &ml);
        assert!(
            set.proofs[0]["proofValue"]
                .as_str()
                .unwrap()
                .starts_with('z')
        );
        assert!(
            set.proofs[1]["proofValue"]
                .as_str()
                .unwrap()
                .starts_with('u')
        );
        for proof in &set.proofs {
            assert_eq!(check_proof_value_base(proof), Ok(()));
        }
    }

    /// The phases give the set the one call gives, and the same inputs the
    /// same set.
    #[test]
    fn a_proof_set_made_in_phases_is_the_one_signed_in_one_call() {
        let (ed, ml) = attestation_keys();
        let input = prepare_proof_set(
            &document(),
            &[
                ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, ML_VM),
            ],
            CREATED,
        )
        .unwrap();
        let signatures: Vec<Vec<u8>> = input
            .members()
            .iter()
            .zip([&ed, &ml])
            .map(|(member, key)| key.sign_message(member.bytes()))
            .collect();
        let in_phases = finish_proof_set(input, &signatures).unwrap();

        assert_eq!(in_phases, sign_set(&ed, &ml));
        assert_eq!(sign_set(&ed, &ml), sign_set(&ed, &ml));
    }

    /// A set made for another purpose (a Trust Task reply's `authentication`
    /// set) is the same set with that purpose in every proof, each proof still
    /// the one its key would make alone for it, and verifying.
    #[test]
    fn a_proof_set_for_another_purpose_names_it_in_every_proof() {
        let (ed, ml) = attestation_keys();
        let members = [
            ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
            ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, ML_VM),
        ];
        let input =
            prepare_proof_set_for(&document(), &members, "authentication", CREATED).unwrap();
        for member in input.members() {
            assert_eq!(member.config()["proofPurpose"], "authentication");
        }
        let signatures: Vec<Vec<u8>> = input
            .members()
            .iter()
            .zip([&ed, &ml])
            .map(|(member, key)| key.sign_message(member.bytes()))
            .collect();
        let set = finish_proof_set(input, &signatures).unwrap();
        for (proof, key) in set.proofs.iter().zip([&ed, &ml]) {
            let mut alone = document();
            alone["proof"] = proof.clone();
            verify_document(&alone, &key.public_key()).expect("each proof verifies alone");
        }
        assert_eq!(
            prepare_proof_set(&document(), &members, CREATED).unwrap(),
            prepare_proof_set_for(&document(), &members, PROOF_SET_PURPOSE, CREATED).unwrap(),
        );
    }

    /// VTI-KEY-103: a set is made whole over an unsigned document, never added
    /// to one that already carries a proof.
    #[test]
    fn vti_key_103_a_document_that_already_carries_a_proof_gets_no_set() {
        let (ed, ml) = attestation_keys();
        let mut signed = document();
        signed["proof"] = json!({});
        assert_eq!(
            prepare_proof_set(
                &signed,
                &[ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM)],
                CREATED
            ),
            Err(FormatRefusal::ProofPresent)
        );
        let set = sign_set(&ed, &ml);
        assert_eq!(
            sign_proof_set(&[(&ed, ED_VM)], &set.document, CREATED),
            Err(SignError::Format(FormatRefusal::ProofPresent))
        );
    }

    #[test]
    fn an_empty_set_a_repeated_method_and_a_short_signature_list_are_refused() {
        assert!(matches!(
            prepare_proof_set(&document(), &[], CREATED),
            Err(FormatRefusal::InvalidArgument(_))
        ));
        assert!(matches!(
            prepare_proof_set(
                &document(),
                &[
                    ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                    ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, ED_VM),
                ],
                CREATED
            ),
            Err(FormatRefusal::InvalidArgument(_))
        ));
        // Two keys of one suite (an overlap during rotation) are two proofs.
        assert!(
            prepare_proof_set(
                &document(),
                &[
                    ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                    ProofSetMember::new(Cryptosuite::EddsaJcs2022, ML_VM),
                ],
                CREATED
            )
            .is_ok()
        );
        let input = prepare_proof_set(
            &document(),
            &[
                ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, ML_VM),
            ],
            CREATED,
        )
        .unwrap();
        assert!(matches!(
            finish_proof_set(input, &[vec![0u8; 64]]),
            Err(FormatRefusal::InvalidArgument(_))
        ));
    }

    /// VTI-KEY-103: every proof of a set is by one controller. Members of two
    /// DIDs are refused, and so is a set of only `#fragment`s, which names
    /// none.
    #[test]
    fn vti_key_103_a_set_of_two_controllers_is_refused() {
        for members in [
            vec![
                ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                ProofSetMember::new(
                    Cryptosuite::MlDsa44Jcs2024,
                    "did:webvh:QmOther:evil.example#attest-mldsa",
                ),
            ],
            vec![
                ProofSetMember::new(Cryptosuite::EddsaJcs2022, "#attest-ed"),
                ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, "#attest-mldsa"),
            ],
            vec![ProofSetMember::new(
                Cryptosuite::EddsaJcs2022,
                "not-a-did-url",
            )],
        ] {
            assert!(
                matches!(
                    prepare_proof_set(&document(), &members, CREATED),
                    Err(FormatRefusal::InvalidArgument(_))
                ),
                "{members:?}"
            );
        }
    }

    /// A relative and an absolute id for one key are one verification method:
    /// the duplicate is refused, and a relative member is written absolute.
    #[test]
    fn a_relative_and_an_absolute_id_for_one_key_are_a_duplicate() {
        assert!(matches!(
            prepare_proof_set(
                &document(),
                &[
                    ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                    ProofSetMember::new(Cryptosuite::EddsaJcs2022, "#attest-ed"),
                ],
                CREATED
            ),
            Err(FormatRefusal::InvalidArgument(_))
        ));
        let input = prepare_proof_set(
            &document(),
            &[
                ProofSetMember::new(Cryptosuite::EddsaJcs2022, ED_VM),
                ProofSetMember::new(Cryptosuite::MlDsa44Jcs2024, "#attest-mldsa"),
            ],
            CREATED,
        )
        .unwrap();
        assert_eq!(input.members()[1].config()["verificationMethod"], ML_VM);
    }

    /// A key no suite signs with makes no set, and nothing is signed.
    #[test]
    fn a_set_with_a_key_no_suite_signs_with_is_refused() {
        let ed = SigningSecret::ed25519([4; 32]);
        let p256 = SigningSecret::p256_from_slice(&[5; 32]).unwrap();
        assert_eq!(
            sign_proof_set(&[(&ed, ED_VM), (&p256, ML_VM)], &document(), CREATED),
            Err(SignError::NoCryptosuite(Algorithm::Es256))
        );
    }

    /// The `mldsa44-jcs-2024` reference vector (affinidi-data-integrity's
    /// `tests/fixtures/mldsa44-jcs-2024.json` as affinidi-tdk-rs #1231 rewrites
    /// it for 0.10.2, `proofValue` `u`; head 834fe11b, SHA-256 113461ff…;
    /// seed 0x02 × 32): the same configuration, document and seed give the
    /// same proof, byte for byte, and the proof verifies.
    #[test]
    fn an_mldsa44_jcs_2024_proof_reproduces_the_reference_vector() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/mldsa44-jcs-2024.json")).unwrap();
        let seed = hex::decode(fixture["seed_hex"].as_str().unwrap()).unwrap();
        let secret = SigningSecret::ml_dsa_from_seed(Algorithm::MlDsa44, &seed).unwrap();
        let expected = &fixture["expected_proof"];
        let mut config = expected.clone();
        config.as_object_mut().unwrap().remove("proofValue");
        let document = &fixture["document"];

        let hash_data = hash_data(Cryptosuite::MlDsa44Jcs2024, document, &config).unwrap();
        assert_eq!(hash_data.len(), 64);
        let proof = finish_proof(config, &secret.sign_message(&hash_data));

        assert_eq!(&proof, expected);
        let mut secured = document.clone();
        secured["proof"] = proof;
        assert_eq!(verify_document(&secured, &secret.public_key()), Ok(()));
    }
}
