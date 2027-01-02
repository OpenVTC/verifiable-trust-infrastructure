use serde::{Deserialize, Serialize};

// `Eq` alongside `PartialEq`: a fieldless enum is trivially `Eq`, and consumers
// that put a key type in a struct deriving `Eq` (the VTC's stored key bundle)
// need it. Additive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[non_exhaustive]
pub enum KeyType {
    Ed25519,
    X25519,
    /// ECDSA P-256 key for ES256 signing.
    P256,
    /// ML-DSA-44 (FIPS 204) post-quantum signing key: JWS `ML-DSA-44`
    /// (RFC 9964), and the Data Integrity suites W3C Quantum-Resistant
    /// Cryptosuites v1.0 defines for it (`mldsa44-jcs-2024`,
    /// `mldsa44-rdfc-2024`).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204) post-quantum signing key: JWS `ML-DSA-65`
    /// (RFC 9964), and W3C's `mldsa65-*` Data Integrity suites.
    ///
    /// The parameter set Trust Spanning Protocol Rev 3 §8.1 mandates. W3C
    /// defines Data Integrity suites for ML-DSA-44 and ML-DSA-65 and none for
    /// ML-DSA-87.
    ///
    /// Carried alongside [`KeyType::MlDsa44`] because two specifications
    /// require different sets — the parameter set is chosen by whatever
    /// consumes the key, never by the holder. Not duplication to be tidied
    /// away.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204) post-quantum signing key: JWS `ML-DSA-87`
    /// (RFC 9964), and the Data Integrity suite `mldsa87-jcs-2024` (ML-DSA-87
    /// over JCS hash data with SHA-512, `proofValue` base58btc) that
    /// `keys/sign-document/0.3` defines — the specification's own identifier,
    /// not one the W3C draft defines.
    ///
    /// NIST security category 5, the parameter set NSA CNSA 2.0 requires for
    /// national security systems. TSP binds ML-DSA-65 only, so an ML-DSA-87
    /// key signs no TSP message.
    ///
    /// Listed from `keys/_shared/0.3` on
    /// ([`KeyType::listed_before_keys_shared_0_3`]): a `keys/*` door at an
    /// earlier version must refuse or leave out such a key, since its schema
    /// does not admit it.
    MlDsa87,
    /// ML-KEM-1024 (FIPS 203) post-quantum key-agreement key, published in a
    /// DID's `keyAgreement` beside its X25519 key for the hybrid DIDComm
    /// envelope (`didcomm/v2;env=pq-hybrid`); the key's codec picks the
    /// parameter set. NIST security category 5, the set NSA CNSA 2.0 requires.
    ///
    /// Derived from the master seed under its own label with the full 64-byte
    /// seed `d ‖ z`. Never signs.
    ///
    /// Listed from `keys/_shared/0.4` on
    /// ([`KeyType::listed_before_keys_shared_0_4`]).
    MlKem1024,
    /// The `MLKEM768-X25519` hybrid KEM key (HPKE KEM `0x647a`) a party
    /// publishes for the Trust Spanning Protocol only (`keys/_shared/0.5`
    /// §10): a `Multikey` under `keyAgreement`, named by the TSP service's
    /// `encryptionKey`. Never a sealed-transfer key, and never an
    /// `XWingKeyAgreementKey2026`, whatever its bytes.
    ///
    /// The private key is a 32-byte seed from which both halves follow. It is
    /// derived on the key's own path under its own label, never from the
    /// identity's X25519 secret (§10.4). No registered multicodec names the
    /// seed, so [`Self::multicodec_private`] is empty and the exported form is
    /// the unprefixed seed under base64url ([`Self::private_multibase_base`]).
    ///
    /// Listed from `keys/_shared/0.5` on
    /// ([`KeyType::listed_before_keys_shared_0_5`]).
    MlKem768X25519,
    /// The JOSE `HPKE-10-KE` hybrid KEM key (`MLKEM1024-P384`: ML-KEM-1024
    /// with P-384), a post-quantum hybrid key-agreement key
    /// (`keys/_shared/0.6` CONVENTIONS §11). The public key is 1,665 bytes;
    /// the private key is a 32-byte seed from which both halves follow.
    ///
    /// No multicodec is registered for either half, so
    /// [`Self::multicodec_public`] and [`Self::multicodec_private`] are empty:
    /// the multibase forms are `u` plus unpadded base64url of the whole public
    /// key, or of the seed. A reader selects the encoding by `keyType`, never
    /// by prefix ([`KeyType::from_public_multibase`] never returns it). Key
    /// agreement only; never signs.
    ///
    /// Listed from `keys/_shared/0.6` on
    /// ([`KeyType::listed_before_keys_shared_0_6`]).
    MlKem1024P384,
}

impl KeyType {
    /// Whether the `keyType` enumeration of `keys/_shared/0.1` and `0.2` lists
    /// this key type — what `keys/*` versions before `keys/create/0.3`,
    /// `keys/list/0.4` and their siblings may carry. `mldsa87` arrived with
    /// `keys/_shared/0.3`.
    #[must_use]
    pub fn listed_before_keys_shared_0_3(&self) -> bool {
        !matches!(
            self,
            KeyType::MlDsa87
                | KeyType::MlKem1024
                | KeyType::MlKem768X25519
                | KeyType::MlKem1024P384
        )
    }

    /// Whether the `keyType` enumeration of `keys/_shared/0.1` – `0.3` lists
    /// this key type. `mlkem1024` arrived with `keys/_shared/0.4`.
    #[must_use]
    pub fn listed_before_keys_shared_0_4(&self) -> bool {
        !matches!(
            self,
            KeyType::MlKem1024 | KeyType::MlKem768X25519 | KeyType::MlKem1024P384
        )
    }

    /// Whether the `keyType` enumeration of `keys/_shared/0.1` – `0.4` lists
    /// this key type. `mlkem768x25519` arrived with `keys/_shared/0.5`.
    #[must_use]
    pub fn listed_before_keys_shared_0_5(&self) -> bool {
        !matches!(self, KeyType::MlKem768X25519 | KeyType::MlKem1024P384)
    }

    /// Whether the `keyType` enumeration of `keys/_shared/0.1` – `0.5` lists
    /// this key type. `mlkem1024p384` arrived with `keys/_shared/0.6`.
    #[must_use]
    pub fn listed_before_keys_shared_0_6(&self) -> bool {
        !matches!(self, KeyType::MlKem1024P384)
    }

    /// The multibase base this key type's **public** half is encoded under.
    ///
    /// Base58BTC over the multicodec-prefixed bytes, except `MLKEM1024-P384`
    /// (`keys/_shared/0.6` §11.4): no multicodec exists, so the whole public
    /// key goes under base64url (`u`) with no prefix. `MLKEM768-X25519` keeps
    /// its provisional prefix under Base58BTC.
    #[must_use]
    pub fn public_multibase_base(&self) -> multibase::Base {
        match self {
            KeyType::MlKem1024P384 => multibase::Base::Base64Url,
            _ => multibase::Base::Base58Btc,
        }
    }

    /// The multibase base this key type's **private** half is exported under.
    ///
    /// Base58BTC over multicodec-prefixed bytes for every key type with a
    /// private multicodec. `MLKEM768-X25519` has none (`keys/_shared/0.5`
    /// §10.4), nor has `MLKEM1024-P384` (`keys/_shared/0.6` §11), so a 32-byte
    /// seed is exported unprefixed under base64url (`u`): a reader that
    /// decodes a `z` string by its prefix cannot mistake it for another
    /// algorithm's key, and one that reads `keyType` (as it must) knows what
    /// it holds.
    #[must_use]
    pub fn private_multibase_base(&self) -> multibase::Base {
        match self {
            KeyType::MlKem768X25519 | KeyType::MlKem1024P384 => multibase::Base::Base64Url,
            _ => multibase::Base::Base58Btc,
        }
    }
}

/// Which of the two independent quantum-resistance questions a key answers, and
/// how.
///
/// # Why two axes and not one label
///
/// "Is this system post-quantum?" has no single answer, and answering it as
/// though it did is the failure mode worth designing against. **Signature
/// resistance and confidentiality resistance are separate facts**, they migrate
/// on different timetables, and today the second is false almost everywhere:
/// an identity can sign with ML-DSA-44 while still agreeing keys with X25519.
///
/// Collapsing that into one badge produces a claim that is wrong in the
/// direction that matters. A reader shown "post-quantum" for an identity whose
/// key agreement is classical has been told its recorded traffic is safe from
/// harvest-now-decrypt-later, which it is not. The console's own `NamedDid`
/// states the principle for a different case in the same words: being told it
/// **is** would be a lie.
///
/// So a renderer shows both axes or names the one it is showing. A key answers
/// exactly one of them — the axis is decided by what the algorithm can do — and
/// [`KeyType::posture`] returns that answer for a single key. Describing a whole
/// identity means asking every key it publishes, and saying so per axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumPosture {
    /// Signs, and a cryptographically relevant quantum computer does not break
    /// it (FIPS 204 ML-DSA).
    PostQuantumSigning,
    /// Signs, and Shor's algorithm breaks it.
    ClassicalSigning,
    /// Agrees a shared secret, and Shor's algorithm breaks it.
    ClassicalKeyAgreement,
    /// Agrees a shared secret, and a cryptographically relevant quantum
    /// computer does not break it (FIPS 203 ML-KEM, alone or as one half of a
    /// hybrid KEM key).
    PostQuantumKeyAgreement,
}

impl QuantumPosture {
    /// A short phrase for an operator-facing surface, naming the **axis** as
    /// well as the answer so it cannot be read as a claim about the other one.
    pub fn label(&self) -> &'static str {
        match self {
            QuantumPosture::PostQuantumSigning => "post-quantum signing",
            QuantumPosture::ClassicalSigning => "classical signing",
            QuantumPosture::ClassicalKeyAgreement => "classical key agreement",
            QuantumPosture::PostQuantumKeyAgreement => "post-quantum key agreement",
        }
    }

    /// Whether this posture is quantum-resistant **on its own axis**.
    ///
    /// Never sufficient on its own to describe an identity: a `true` here says
    /// nothing about key agreement.
    pub fn is_quantum_resistant(&self) -> bool {
        matches!(
            self,
            QuantumPosture::PostQuantumSigning | QuantumPosture::PostQuantumKeyAgreement
        )
    }
}

impl KeyType {
    /// Which axis this key answers, and how. See [`QuantumPosture`].
    pub fn posture(&self) -> QuantumPosture {
        match self {
            KeyType::Ed25519 | KeyType::P256 => QuantumPosture::ClassicalSigning,
            KeyType::X25519 => QuantumPosture::ClassicalKeyAgreement,
            // No wildcard: `#[non_exhaustive]` binds other crates, not this one.
            // A new key type must state its axis rather than inherit a default,
            // because the default that would be chosen ("classical") is a claim
            // about security, and the wrong one for the next PQC algorithm
            // added.
            KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87 => {
                QuantumPosture::PostQuantumSigning
            }
            KeyType::MlKem1024 | KeyType::MlKem768X25519 | KeyType::MlKem1024P384 => {
                QuantumPosture::PostQuantumKeyAgreement
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[non_exhaustive]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// Whether a key was derived from the BIP-32 seed or imported externally.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum KeyOrigin {
    Derived,
    Imported,
    /// Generated from the system CSPRNG, **never** derived from the BIP-39
    /// master seed and **never** exportable.
    ///
    /// The trade this variant makes: a `Derived` key can always be
    /// reconstructed from the mnemonic, which is what makes the VTA
    /// recoverable — and also what makes "the operator cannot obtain this key"
    /// false. An `Internal` key has no derivation path, so the mnemonic
    /// reveals nothing about it and no export surface will return it.
    ///
    /// The cost is symmetrical and permanent: **there is no way to recover an
    /// internal key.** It is not in a backup, not in the mnemonic, and not
    /// re-derivable. Losing the keyspace loses the key, and anything that key
    /// authorises. Use it where a signature must be attributable to this VTA
    /// and nowhere else; do not use it where losing the key would strand an
    /// identity — see the `did:webvh` refusal in `vta-webvh`.
    Internal,
}

fn default_derived() -> KeyOrigin {
    KeyOrigin::Derived
}

/// What the VTA minted a key **for** — recorded by the VTA itself on the path
/// that creates the key, never taken from a caller (VTI-KEY-021: "A key
/// authorized for one purpose MUST NOT be used for another").
///
/// A key record otherwise says how a key was made ([`KeyOrigin`]) and where it
/// lives (`contextId`), but not what it is for. Without this, "an Ed25519 key in
/// this context" was read as "may be an administrator's credential", and a DID's
/// own verification-method key could be exported and enrolled as an admin
/// `did:key` (#3198). The VTA's guards read the purpose, never the label.
///
/// **Maintainer storage only.** The shared `keys/_shared` `KeyRecord` component
/// has no such member (`additionalProperties: false`), so the VTA strips it from
/// every response, as it does [`KeyRecord::owner_handle`].
///
/// `#[non_exhaustive]`: a new kind of key states its purpose here rather than
/// borrowing the nearest one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum KeyPurpose {
    /// A verification method of a DID document the VTA holds (`did:webvh`,
    /// `did:webs`, `did:scid`, `did:peer`, a template's DID, the VTA's own). It
    /// authenticates, signs or agrees keys only as that DID.
    DidVerificationMethod,
    /// A DID's update authority over its verifiable history — a `did:webvh`
    /// pre-rotation key, a `did:webs` next key. Never a verification method.
    DidUpdate,
    /// The key of a `did:key` the VTA minted as an **administrator's
    /// credential**: the `did:key` is meant to be an ACL subject.
    AdminCredential,
    /// The key of a `did:key` the VTA minted as an identity of its own (an
    /// integration's or a persona's `did:key`): the DID *is* the key.
    DidKeyIdentity,
    /// A free-standing key a caller created or imported (`keys/create`,
    /// `keys/import`), bound to no DID document.
    FreeStanding,
}

impl KeyPurpose {
    /// Whether the key belongs to a DID document other than its own `did:key`
    /// — a verification method or update key of a DID the VTA holds. Such a key
    /// is never anything else's credential (VTI-KEY-021).
    pub fn is_bound_to_a_did_document(&self) -> bool {
        match self {
            KeyPurpose::DidVerificationMethod | KeyPurpose::DidUpdate => true,
            KeyPurpose::AdminCredential | KeyPurpose::DidKeyIdentity | KeyPurpose::FreeStanding => {
                false
            }
        }
    }

    /// The purpose a record written before purposes existed **must** have had,
    /// read from the id the VTA stored it under, or `None` where the id does
    /// not settle it.
    ///
    /// Sound because a DID URL (`did:…#…`) is a key id only the VTA's own DID
    /// paths write: `keys/create`, `keys/import` and `keys/rename` refuse one.
    /// A `did:key`'s own `did:key:<mb>#<mb>` is left open — it was minted both
    /// as admin credentials and as integration identities, and the id cannot
    /// tell which. A key that is not a DID URL was a caller's free-standing key.
    pub fn inferred_from_key_id(key_id: &str) -> Option<KeyPurpose> {
        let Some((did, fragment)) = key_id.split_once('#') else {
            return Some(KeyPurpose::FreeStanding);
        };
        if !did.starts_with("did:") {
            return Some(KeyPurpose::FreeStanding);
        }
        if did.starts_with("did:key:") {
            return None;
        }
        // A pre-rotation key (`#pre-rotation-<n>`, and its retired or staged
        // copies) is update authority, never a verification method.
        if fragment.starts_with("pre-rotation-") {
            return Some(KeyPurpose::DidUpdate);
        }
        Some(KeyPurpose::DidVerificationMethod)
    }
}

impl std::fmt::Display for KeyPurpose {
    /// Agrees with the serde spelling, arm for arm.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyPurpose::DidVerificationMethod => "didVerificationMethod",
            KeyPurpose::DidUpdate => "didUpdate",
            KeyPurpose::AdminCredential => "adminCredential",
            KeyPurpose::DidKeyIdentity => "didKeyIdentity",
            KeyPurpose::FreeStanding => "freeStanding",
        })
    }
}

/// How a client names a key in a `keys/*` 0.2 request (`keys/_shared/0.2`
/// CONVENTIONS §6.3).
///
/// A free-standing key's name is unique only within its owner's namespace, so
/// a bare name means "mine" — the caller's own namespace and nowhere else. A
/// key another owner holds is named with that owner's DID as well, which the
/// VTA uses only to know where to look: whether the caller may act on what it
/// finds is decided exactly as for any other key. A key bound to a DID
/// document is named by its DID URL alone.
///
/// `&str` converts to a `KeyRef` naming the caller's own key (or a DID URL),
/// so existing call sites keep compiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRef<'a> {
    pub key_id: &'a str,
    pub owner: Option<&'a str>,
}

impl<'a> KeyRef<'a> {
    /// `key_id` in the caller's own namespace, or a DID URL.
    pub fn own(key_id: &'a str) -> Self {
        Self {
            key_id,
            owner: None,
        }
    }

    /// `key_id` in `owner`'s namespace.
    pub fn owned_by(owner: &'a str, key_id: &'a str) -> Self {
        Self {
            key_id,
            owner: Some(owner),
        }
    }

    /// `owner` when given, else the caller's own namespace.
    pub fn with_owner(key_id: &'a str, owner: Option<&'a str>) -> Self {
        Self { key_id, owner }
    }
}

impl<'a> From<&'a str> for KeyRef<'a> {
    fn from(key_id: &'a str) -> Self {
        Self::own(key_id)
    }
}

impl<'a> From<&'a String> for KeyRef<'a> {
    fn from(key_id: &'a String) -> Self {
        Self::own(key_id)
    }
}

/// One key as the maintainer holds it — canonical
/// `keys/_shared/0.1/key-record#KeyRecord`.
///
/// The **wire** names are canonical camelCase; the Rust field names are the
/// maintainer's historical snake_case ones, kept so every call site did not
/// have to move in the same change. Snake_case is additionally accepted on
/// *intake* via aliases, so a producer written against the pre-fold shape keeps
/// working while it migrates — emission is canonical either way.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyRecord {
    /// The key's identifier **as the maintainer stores it**.
    ///
    /// For a key bound to a DID document this is its DID URL (`did:…#…`), the
    /// same on the wire. For a free-standing key created since owner
    /// namespaces (`keys/_shared/0.2` CONVENTIONS §6, VTI-B084) it is
    /// `<owner handle>/<name>`, and the wire `keyId` is `<name>` alone — the
    /// VTA translates at the Trust Task boundary, so a record a client holds
    /// always carries the wire form.
    #[serde(alias = "key_id")]
    pub key_id: String,
    /// The DID that owns a free-standing key's namespace
    /// (`keys/_shared/0.2`'s `owner`). Set on the records a `keys/*` 0.2
    /// (`keys/list` 0.3) response carries; absent on a DID-bound key, on a
    /// 0.1 response, and on the stored record, which carries
    /// [`Self::owner_handle`] instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// **Maintainer storage only, never on the wire.** The stable handle of the
    /// owner namespace a free-standing key lives in: `vta` for the VTA's own
    /// keys, otherwise an opaque token the VTA's owner index maps to the
    /// owner's current DID, so an owner's DID rotation moves one index entry
    /// rather than every key. `None` on a stored free-standing record means
    /// the VTA's own namespace. Stripped from every response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(ignore))]
    pub owner_handle: Option<String>,
    #[serde(alias = "derivation_path")]
    pub derivation_path: String,
    #[serde(alias = "key_type")]
    pub key_type: KeyType,
    pub status: KeyStatus,
    #[serde(alias = "public_key")]
    pub public_key: String,
    /// Absent when unset, never `null`.
    ///
    /// The shared `KeyRecord` component types this `string`, so `null` is a
    /// type error rather than a spelling of "no label" — and this component is
    /// returned by `keys/{list,create,show,import,rename,revoke}`, so one
    /// missing `skip_serializing_if` here is a violation on six tasks at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Absent when unset, never `null`. **Absence is not "every scope"** — the
    /// spec is explicit that a key with no context is reachable only by a
    /// caller with unrestricted authority, which is the workspace's own
    /// act-scope rule.
    #[serde(default, alias = "context_id", skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Absent when unset, never `null`; the component types it `integer`.
    #[serde(default, alias = "seed_id", skip_serializing_if = "Option::is_none")]
    pub seed_id: Option<u32>,
    /// Whether the private half may be released to a caller.
    ///
    /// `Some(false)` means every export of this key is refused and it can only
    /// be *used* — signing, key agreement — so the material never leaves.
    ///
    /// **`None` means exportable.** That is the permissive reading and it is
    /// deliberate: it is what every record written before this member existed
    /// already meant, so adding the member cannot silently retract access that
    /// callers already have. `Option<bool>` rather than a `#[serde(default)]`
    /// `bool` for the same reason the spec declares no JSON Schema `default` —
    /// a materialised default would rewrite absent as an explicit `true` on the
    /// next save, turning "never asked" into "asked and allowed".
    ///
    /// Not a statement about recoverability. A whole-store backup is a
    /// different mechanism from an export to a caller, and `vta-backup` reads
    /// the `SeedStore` directly rather than going through `get_key_secret`, so
    /// a non-exportable key still restores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exportable: Option<bool>,
    #[serde(default = "default_derived")]
    pub origin: KeyOrigin,
    /// **Maintainer storage only, never on the wire.** What the VTA minted the
    /// key for ([`KeyPurpose`], VTI-KEY-021), set by the path that created it.
    /// `None` on a record written before purposes existed and not yet
    /// backfilled; read it through [`Self::effective_purpose`]. Stripped from
    /// every response, as [`Self::owner_handle`] is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(ignore))]
    pub purpose: Option<KeyPurpose>,
    #[serde(alias = "created_at")]
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub created_at: std::time::SystemTime,
    #[serde(alias = "updated_at")]
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub updated_at: std::time::SystemTime,
}

impl KeyRecord {
    /// The purpose the VTA recorded, or — for a record written before purposes
    /// existed — the one its stored id settles
    /// ([`KeyPurpose::inferred_from_key_id`]). `None` only for a legacy
    /// `did:key:<mb>#<mb>` record, whose id cannot say whether it was an
    /// administrator's credential or an identity of its own.
    ///
    /// The recorded purpose wins: it survives a `keys/rename`, which the id
    /// does not.
    pub fn effective_purpose(&self) -> Option<KeyPurpose> {
        self.purpose
            .or_else(|| KeyPurpose::inferred_from_key_id(&self.key_id))
    }

    /// Whether this is a key of a DID document the VTA holds — a verification
    /// method or an update key — other than a `did:key`'s own (VTI-KEY-021).
    pub fn is_bound_to_a_did_document(&self) -> bool {
        self.effective_purpose()
            .is_some_and(|p| p.is_bound_to_a_did_document())
    }
}

impl KeyType {
    /// The multicodec prefix for this key type's **public** half, as an
    /// unsigned-varint byte sequence.
    ///
    /// This lives here, beside the enum, for one reason: `KeyType` is
    /// `#[non_exhaustive]`, so a `match` in any *other* crate needs a wildcard
    /// arm — and a wildcard in a codec table is a latent defect. It cannot
    /// produce a correct prefix, so it can only produce a wrong one, and a
    /// multibase string under the wrong prefix round-trips perfectly inside
    /// this workspace and decodes as the wrong algorithm everywhere else.
    ///
    /// `#[non_exhaustive]` binds other crates, not this one, so the match below
    /// is exhaustive and a new `KeyType` is a compile error here until it is
    /// given an arm.
    ///
    /// A type with no registered codec (`mlkem1024p384`) returns an **empty**
    /// prefix. An empty prefix is no evidence of anything: such a key is
    /// selected by `keyType`, never by prefix, and an encoder must use
    /// [`Self::public_multibase_base`] rather than assume a prefixed Base58BTC
    /// form.
    ///
    /// Values verified against `multiformats/multicodec` `table.csv`; the
    /// post-quantum entries are `draft` upstream and pinned by
    /// `affinidi-encoding`'s `pqc_code_points_match_the_multicodec_registry`.
    pub fn multicodec_public(&self) -> &'static [u8] {
        match self {
            KeyType::Ed25519 => &[0xed, 0x01],   // ed25519-pub
            KeyType::X25519 => &[0xec, 0x01],    // x25519-pub
            KeyType::P256 => &[0x80, 0x24],      // p256-pub (0x1200)
            KeyType::MlDsa44 => &[0x90, 0x24],   // mldsa-44-pub (0x1210)
            KeyType::MlDsa65 => &[0x91, 0x24],   // mldsa-65-pub (0x1211)
            KeyType::MlDsa87 => &[0x92, 0x24],   // mldsa-87-pub (0x1212)
            KeyType::MlKem1024 => &[0x8d, 0x24], // mlkem-1024-pub (0x120d)
            // Provisional private-use code (keys/_shared/0.5 §10.1; TSP Rev 3
            // Appendix A). Not in the registry: moves when one is registered.
            KeyType::MlKem768X25519 => &[0x80, 0x80, 0xc0, 0x01], // 0x300000
            // No code is registered (keys/_shared/0.6 §11): empty, so the
            // key is never selected by prefix.
            KeyType::MlKem1024P384 => &[],
        }
    }

    /// The multicodec prefix for this key type's **private** half.
    ///
    /// ML-DSA private material is the 32-byte seed xi, so these are the
    /// `-priv-seed` codecs (0x131a / 0x131b / 0x131c), not the multi-kilobyte expanded
    /// private codecs at 0x1317-0x1318. The seed is what lets an ML-DSA key be
    /// re-derived from the BIP-32 chain, which is the only reason a *derived*
    /// post-quantum key is possible at all — so the choice is load-bearing
    /// rather than a size optimisation.
    ///
    /// Exhaustive for the same reason as [`Self::multicodec_public`].
    pub fn multicodec_private(&self) -> &'static [u8] {
        match self {
            KeyType::Ed25519 => &[0x80, 0x26], // ed25519-priv (0x1300)
            KeyType::X25519 => &[0x82, 0x26],  // x25519-priv (0x1302)
            KeyType::P256 => &[0x86, 0x26],    // p256-priv (0x1306)
            KeyType::MlDsa44 => &[0x9a, 0x26], // mldsa-44-priv-seed (0x131a)
            KeyType::MlDsa65 => &[0x9b, 0x26], // mldsa-65-priv-seed (0x131b)
            KeyType::MlDsa87 => &[0x9c, 0x26], // mldsa-87-priv-seed (0x131c)
            // The expanded 3,168-byte decapsulation key: the registry has no
            // ML-KEM seed codec.
            KeyType::MlKem1024 => &[0x95, 0x26], // mlkem-1024-priv (0x1315)
            // No code names the seed (keys/_shared/0.5 §10.4): exported
            // unprefixed, under `private_multibase_base`.
            KeyType::MlKem768X25519 => &[],
            // The 32-byte seed, unprefixed, under `private_multibase_base`.
            KeyType::MlKem1024P384 => &[],
        }
    }

    /// The key type a multibase-encoded **public** key declares, by its
    /// multicodec prefix.
    ///
    /// The inverse of [`Self::multicodec_public`] for the types that have a
    /// codec. The candidate list below is written out, so a new `KeyType` with
    /// a codec must be added to it by hand. A type with no codec
    /// (`mlkem1024p384`) is never returned: its empty prefix is no evidence.
    ///
    /// **Use this only where the key type is genuinely not carried** — reading
    /// a wire format that predates carrying it, for instance. Where a producer
    /// knows the algorithm, it should say so; the prefix is evidence, but a
    /// field is a statement, and Phase 2's recurring defect was exactly a type
    /// asserted where it should have been carried.
    ///
    /// `None` for a string that is not valid multibase, or whose prefix is not
    /// one this build knows. Both are answers a caller must handle: a key it
    /// cannot classify is not a key it should install.
    pub fn from_public_multibase(multibase_str: &str) -> Option<Self> {
        let (_base, bytes) = crate::bounded_multibase::decode(multibase_str).ok()?;
        [
            KeyType::Ed25519,
            KeyType::X25519,
            KeyType::P256,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
            KeyType::MlKem1024,
            KeyType::MlKem768X25519,
            KeyType::MlKem1024P384,
        ]
        .into_iter()
        // An empty prefix matches every input: a type without a multicodec is
        // selected by `keyType`, never by prefix.
        .find(|k| {
            let prefix = k.multicodec_public();
            !prefix.is_empty() && bytes.starts_with(prefix)
        })
    }
}

impl std::fmt::Display for KeyType {
    /// Must agree with the `rename_all = "lowercase"` serde spelling, arm for
    /// arm.
    ///
    /// Both reach the wire — serde on every REST body and Trust Task payload,
    /// this on log lines, error messages and the CLI's key table — so a
    /// disagreement reads as one key type in an error and a different one in
    /// the document that caused it. `display_matches_serde` pins it.
    ///
    /// Deliberately exhaustive with no wildcard arm, even though the type is
    /// `#[non_exhaustive]`: that attribute binds other crates, not this one, so
    /// a new variant is still a compile error *here* until it is given a
    /// spelling rather than silently acquiring a `Debug`-ish one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyType::Ed25519 => write!(f, "ed25519"),
            KeyType::X25519 => write!(f, "x25519"),
            KeyType::P256 => write!(f, "p256"),
            KeyType::MlDsa44 => write!(f, "mldsa44"),
            KeyType::MlDsa65 => write!(f, "mldsa65"),
            KeyType::MlDsa87 => write!(f, "mldsa87"),
            KeyType::MlKem1024 => write!(f, "mlkem1024"),
            KeyType::MlKem768X25519 => write!(f, "mlkem768x25519"),
            KeyType::MlKem1024P384 => write!(f, "mlkem1024p384"),
        }
    }
}

impl std::fmt::Display for KeyStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyStatus::Active => write!(f, "active"),
            KeyStatus::Revoked => write!(f, "revoked"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PURPOSES: [KeyPurpose; 5] = [
        KeyPurpose::DidVerificationMethod,
        KeyPurpose::DidUpdate,
        KeyPurpose::AdminCredential,
        KeyPurpose::DidKeyIdentity,
        KeyPurpose::FreeStanding,
    ];

    #[test]
    fn key_purpose_display_matches_serde() {
        for p in PURPOSES {
            let serde_spelling = serde_json::to_string(&p).expect("serialises");
            assert_eq!(p.to_string(), serde_spelling.trim_matches('"'));
            assert_eq!(
                serde_json::from_str::<KeyPurpose>(&serde_spelling).unwrap(),
                p
            );
        }
    }

    /// VTI-KEY-021: only a key of another DID's document is bound to it; a
    /// `did:key`'s own key, an admin credential and a free-standing key are not.
    #[test]
    fn vti_key_021_only_a_did_documents_keys_are_bound_to_it() {
        let bound: Vec<_> = PURPOSES
            .into_iter()
            .filter(KeyPurpose::is_bound_to_a_did_document)
            .collect();
        assert_eq!(
            bound,
            [KeyPurpose::DidVerificationMethod, KeyPurpose::DidUpdate]
        );
    }

    #[test]
    fn a_legacy_records_id_settles_its_purpose_where_it_can() {
        use KeyPurpose::*;
        for (id, want) in [
            (
                "did:webvh:QmS:example.com#key-0",
                Some(DidVerificationMethod),
            ),
            (
                "did:webvh:QmS:example.com#key-0@3",
                Some(DidVerificationMethod),
            ),
            ("did:webvh:QmS:example.com#pre-rotation-2", Some(DidUpdate)),
            (
                "did:webs:example.com:EAbc#EKey",
                Some(DidVerificationMethod),
            ),
            ("did:peer:2.Vz6Mk#key-1", Some(DidVerificationMethod)),
            ("did:key:z6MkSelf#z6MkSelf", None),
            ("signing", Some(FreeStanding)),
            ("a1b2c3/signing", Some(FreeStanding)),
            ("not-a-did#frag", Some(FreeStanding)),
        ] {
            assert_eq!(KeyPurpose::inferred_from_key_id(id), want, "{id}");
        }
    }

    /// The recorded purpose wins over the id, so a rename cannot launder a
    /// DID's key into a free-standing one.
    #[test]
    fn a_recorded_purpose_outlives_a_rename() {
        let record: KeyRecord = serde_json::from_value(serde_json::json!({
            "keyId": "renamed",
            "derivationPath": "m/26'/2'/0'/0'",
            "keyType": "ed25519",
            "status": "active",
            "publicKey": "z6MkUnused",
            "purpose": "didVerificationMethod",
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        assert!(record.is_bound_to_a_did_document());
        let legacy = KeyRecord {
            purpose: None,
            ..record
        };
        assert_eq!(legacy.effective_purpose(), Some(KeyPurpose::FreeStanding));
    }

    /// `Display` and serde must spell a `KeyType` identically.
    ///
    /// Both spellings reach the wire — serde on REST bodies and Trust Task
    /// payloads, `Display` on logs, errors and the CLI key table — so a drift
    /// between them reads as one key type in an error message and another in
    /// the document that produced it.
    ///
    /// The list is written out rather than derived, so adding a `KeyType`
    /// without adding it here is a visible omission rather than a silently
    /// smaller test.
    #[test]
    fn display_matches_serde() {
        for kt in [
            KeyType::Ed25519,
            KeyType::X25519,
            KeyType::P256,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
            KeyType::MlKem1024,
            KeyType::MlKem768X25519,
            KeyType::MlKem1024P384,
        ] {
            let serde_spelling = serde_json::to_string(&kt).expect("serialises");
            assert_eq!(
                kt.to_string(),
                serde_spelling.trim_matches('"'),
                "Display and serde disagree for {kt:?}"
            );
        }
    }

    /// The wire spellings must match the `keys/_shared/0.1` `KeyType`
    /// enumeration, which is what the VTA validates its own responses against.
    ///
    /// Pinned literally: a rename here — including one arriving via a change to
    /// `rename_all` — emits a value the published schema does not list, and the
    /// dispatch spine rejects the VTA's *own* response as a schema violation.
    /// That failure surfaces as a 500 on an operation that otherwise succeeded.
    #[test]
    fn key_type_wire_spellings_match_the_published_schema() {
        for (kt, expected) in [
            (KeyType::Ed25519, "ed25519"),
            (KeyType::X25519, "x25519"),
            (KeyType::P256, "p256"),
            (KeyType::MlDsa44, "mldsa44"),
            (KeyType::MlDsa65, "mldsa65"),
            (KeyType::MlDsa87, "mldsa87"),
            (KeyType::MlKem1024, "mlkem1024"),
            (KeyType::MlKem768X25519, "mlkem768x25519"),
            (KeyType::MlKem1024P384, "mlkem1024p384"),
        ] {
            assert_eq!(
                serde_json::to_string(&kt).unwrap(),
                format!("\"{expected}\"")
            );
            assert_eq!(
                serde_json::from_str::<KeyType>(&format!("\"{expected}\"")).unwrap(),
                kt
            );
        }
    }

    /// Every key type has a distinct multicodec pair, and the post-quantum ones
    /// are the registered values.
    ///
    /// The prefixes are unsigned-varint, so they are not the code points read
    /// off the registry table — `0x1210` encodes as `[0x90, 0x24]`. Getting
    /// that conversion wrong produces a multibase string this workspace decodes
    /// perfectly and nobody else can, which is why the expected bytes are
    /// written out rather than computed by the same code that emits them.
    #[test]
    fn multicodecs_are_distinct_and_registered() {
        assert_eq!(KeyType::MlDsa44.multicodec_public(), &[0x90, 0x24]); // 0x1210
        assert_eq!(KeyType::MlDsa65.multicodec_public(), &[0x91, 0x24]); // 0x1211
        assert_eq!(KeyType::MlDsa44.multicodec_private(), &[0x9a, 0x26]); // 0x131a
        assert_eq!(KeyType::MlDsa65.multicodec_private(), &[0x9b, 0x26]); // 0x131b
        assert_eq!(KeyType::MlDsa87.multicodec_public(), &[0x92, 0x24]); // 0x1212
        assert_eq!(KeyType::MlDsa87.multicodec_private(), &[0x9c, 0x26]); // 0x131c
        assert_eq!(KeyType::MlKem1024.multicodec_public(), &[0x8d, 0x24]); // 0x120d
        assert_eq!(KeyType::MlKem1024.multicodec_private(), &[0x95, 0x26]); // 0x1315
        assert_eq!(
            KeyType::MlKem768X25519.multicodec_public(),
            &[0x80, 0x80, 0xc0, 0x01]
        ); // 0x300000, provisional
        assert!(KeyType::MlKem768X25519.multicodec_private().is_empty());

        let all = [
            KeyType::Ed25519,
            KeyType::X25519,
            KeyType::P256,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
            KeyType::MlKem1024,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(
                    a.multicodec_public(),
                    b.multicodec_public(),
                    "{a:?} and {b:?} share a public codec"
                );
                assert_ne!(
                    a.multicodec_private(),
                    b.multicodec_private(),
                    "{a:?} and {b:?} share a private codec"
                );
            }
        }
    }

    /// `mlkem1024p384` has no multicodec: both halves are empty, the private
    /// half is exported as base64url, and it is a hybrid key-agreement key.
    #[test]
    fn mlkem1024p384_has_no_multicodec_and_exports_base64url() {
        assert!(KeyType::MlKem1024P384.multicodec_public().is_empty());
        assert!(KeyType::MlKem1024P384.multicodec_private().is_empty());
        assert_eq!(
            KeyType::MlKem1024P384.private_multibase_base(),
            multibase::Base::Base64Url
        );
        assert_eq!(
            KeyType::MlKem1024.private_multibase_base(),
            multibase::Base::Base58Btc
        );
    }

    /// A type without a public multicodec is never chosen by prefix: an empty
    /// prefix matches every input, so an Ed25519 multikey must stay Ed25519
    /// and no input may classify as `mlkem1024p384`.
    #[test]
    fn from_public_multibase_never_selects_a_type_without_a_multicodec() {
        let mut ed = KeyType::Ed25519.multicodec_public().to_vec();
        ed.extend_from_slice(&[7u8; 32]);
        let ed_mb = multibase::encode(multibase::Base::Base58Btc, &ed);
        assert_eq!(
            KeyType::from_public_multibase(&ed_mb),
            Some(KeyType::Ed25519)
        );

        // A 1,665-byte key under `u`, as the spec encodes it.
        let key = multibase::encode(multibase::Base::Base64Url, [0x5au8; 1665]);
        assert!(key.starts_with('u'));
        assert_ne!(
            KeyType::from_public_multibase(&key),
            Some(KeyType::MlKem1024P384)
        );
        for input in [
            ed_mb.as_str(),
            key.as_str(),
            "zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
            "",
            "!",
        ] {
            assert_ne!(
                KeyType::from_public_multibase(input),
                Some(KeyType::MlKem1024P384),
                "{input:?}"
            );
        }
    }

    /// The public half of `mlkem1024p384` is `u` + base64url of the whole key
    /// with no prefix (§11.4); every other type stays Base58BTC.
    #[test]
    fn public_multibase_base_is_base64url_only_for_mlkem1024p384() {
        assert_eq!(
            KeyType::MlKem1024P384.public_multibase_base(),
            multibase::Base::Base64Url
        );
        for k in [
            KeyType::Ed25519,
            KeyType::X25519,
            KeyType::P256,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
            KeyType::MlKem1024,
            KeyType::MlKem768X25519,
        ] {
            assert_eq!(
                k.public_multibase_base(),
                multibase::Base::Base58Btc,
                "{k:?}"
            );
        }
    }

    /// Older `keys/_shared` versions do not list `mlkem1024p384`; 0.6 does.
    #[test]
    fn mlkem1024p384_is_listed_from_keys_shared_0_6_only() {
        let t = KeyType::MlKem1024P384;
        assert!(!t.listed_before_keys_shared_0_3());
        assert!(!t.listed_before_keys_shared_0_4());
        assert!(!t.listed_before_keys_shared_0_5());
        assert!(!t.listed_before_keys_shared_0_6());
        // Earlier types are listed before 0.6.
        for k in [
            KeyType::MlKem768X25519,
            KeyType::MlKem1024,
            KeyType::Ed25519,
        ] {
            assert!(k.listed_before_keys_shared_0_6(), "{k:?}");
        }
    }

    /// ML-DSA-44 and ML-DSA-65 are both carried on purpose.
    ///
    /// Two specifications mandate different parameter sets — W3C
    /// Quantum-Resistant Cryptosuites defines Data Integrity suites only for
    /// ML-DSA-44, TSP Rev 3 §8.1 requires ML-DSA-65 — so the parameter set is
    /// chosen by whatever consumes the key. This exists to stop them being
    /// "harmonised" into one.
    #[test]
    fn the_two_ml_dsa_parameter_sets_are_distinct() {
        assert_ne!(KeyType::MlDsa44, KeyType::MlDsa65);
        assert_ne!(KeyType::MlDsa44.to_string(), KeyType::MlDsa65.to_string());
    }
}

#[cfg(test)]
mod posture_tests {
    use super::{KeyType, QuantumPosture};

    /// Every key type answers exactly one axis, and the answer is right.
    ///
    /// Pinned as a table because the mapping is a security claim: an entry that
    /// drifts does not fail anything at compile time, it just tells an operator
    /// their classical key is post-quantum.
    #[test]
    fn each_key_type_answers_the_axis_it_can() {
        for (key_type, expected) in [
            (KeyType::Ed25519, QuantumPosture::ClassicalSigning),
            (KeyType::P256, QuantumPosture::ClassicalSigning),
            (KeyType::X25519, QuantumPosture::ClassicalKeyAgreement),
            (KeyType::MlDsa44, QuantumPosture::PostQuantumSigning),
            (KeyType::MlDsa65, QuantumPosture::PostQuantumSigning),
            (KeyType::MlDsa87, QuantumPosture::PostQuantumSigning),
            (KeyType::MlKem1024, QuantumPosture::PostQuantumKeyAgreement),
            (
                KeyType::MlKem768X25519,
                QuantumPosture::PostQuantumKeyAgreement,
            ),
            (
                KeyType::MlKem1024P384,
                QuantumPosture::PostQuantumKeyAgreement,
            ),
        ] {
            assert_eq!(key_type.posture(), expected, "{key_type:?}");
        }
    }

    /// Only the ML-DSA and ML-KEM types are quantum-resistant, and X25519 in
    /// particular is not.
    #[test]
    fn only_ml_dsa_and_ml_kem_are_quantum_resistant() {
        assert!(KeyType::MlKem1024.posture().is_quantum_resistant());
        assert!(KeyType::MlDsa44.posture().is_quantum_resistant());
        assert!(KeyType::MlDsa65.posture().is_quantum_resistant());
        assert!(KeyType::MlDsa87.posture().is_quantum_resistant());
        assert!(!KeyType::Ed25519.posture().is_quantum_resistant());
        assert!(!KeyType::P256.posture().is_quantum_resistant());
        assert!(!KeyType::X25519.posture().is_quantum_resistant());
    }

    /// Every label names its axis.
    ///
    /// A bare "post-quantum" would be read as a claim about the identity, and
    /// for an identity signing with ML-DSA over X25519 key agreement that claim
    /// is false in the direction that matters — it says recorded traffic is safe
    /// from harvest-now-decrypt-later when it is not.
    #[test]
    fn every_label_names_its_axis() {
        for posture in [
            QuantumPosture::PostQuantumSigning,
            QuantumPosture::ClassicalSigning,
            QuantumPosture::ClassicalKeyAgreement,
            QuantumPosture::PostQuantumKeyAgreement,
        ] {
            let label = posture.label();
            assert!(
                label.contains("signing") || label.contains("key agreement"),
                "'{label}' does not say which axis it is about"
            );
        }
    }
}
