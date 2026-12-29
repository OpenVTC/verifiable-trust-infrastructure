//! The stored credential record, and what an authentication tells it.
//!
//! ## Storage format
//!
//! A [`Passkey`] serialises to the JSON object every passkey stored before
//! this crate held them was written as, field for field:
//!
//! ```json
//! { "cred": {
//!     "cred_id": "<base64url>",
//!     "cred": { "type_": "EDDSA", "key": { "EC_OKP": { "curve": "ED25519", "x": "<base64url>" } } },
//!     "counter": 0, "transports": null, "user_verified": true,
//!     "backup_eligible": false, "backup_state": false,
//!     "registration_policy": "required",
//!     "extensions": { … }, "attestation": { "data": "None", "metadata": "None" },
//!     "attestation_format": "none" } }
//! ```
//!
//! with `{"EC_EC2": {"curve": "SECP256R1", "x", "y"}}` for ES256 and
//! `{"RSA": {"n": "<base64url>", "e": [1, 0, 1]}}` for RS256. So records
//! already stored load unchanged, and records written now load in a build
//! from before this crate (a rollback keeps every passkey).
//!
//! The members this crate does not act on (`transports`,
//! `registration_policy`, `extensions`, `attestation`, `attestation_format`,
//! and any other) are kept as JSON and written back as read. A key of a
//! shape this crate does not know is kept too: the record still loads (so
//! one unknown credential never hides its user's others) and only fails to
//! verify.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value, json};

use super::attestation::info::AttestationInfo;
use super::base64url::Base64UrlData;
use super::cose::{CoseAlgorithm, CoseKey};

/// A credential id.
pub type CredentialId = Base64UrlData;

/// A registered credential: its id, public key, and the state an
/// authentication checks and advances (signature counter, backup flags).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Passkey {
    cred: CredentialRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CredentialRecord {
    pub cred_id: CredentialId,
    pub cred: StoredKey,
    pub counter: u32,
    #[serde(default)]
    pub transports: Value,
    #[serde(default)]
    pub user_verified: bool,
    #[serde(default)]
    pub backup_eligible: bool,
    #[serde(default)]
    pub backup_state: bool,
    #[serde(default = "policy_required")]
    pub registration_policy: Value,
    #[serde(default)]
    pub extensions: Value,
    #[serde(default)]
    pub attestation: Value,
    #[serde(default)]
    pub attestation_format: Value,
    /// What the registration recorded about its attestation
    /// ([`AttestationInfo`]); absent on records written before it was.
    /// Kept as JSON, so a shape a later release writes round-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido_attestation: Option<Value>,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

fn policy_required() -> Value {
    json!("required")
}

/// A credential public key as stored: one this crate verifies, or the JSON
/// of one it does not, kept as read.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum StoredKey {
    Known(CoseKey),
    Unknown(Value),
}

#[derive(Serialize)]
struct KeyOut<'a, K: Serialize> {
    type_: &'static str,
    key: &'a K,
}

#[derive(Serialize)]
struct Okp {
    curve: &'static str,
    x: Base64UrlData,
}

#[derive(Serialize)]
struct Ec2 {
    curve: &'static str,
    x: Base64UrlData,
    y: Base64UrlData,
}

#[derive(Serialize)]
struct Rsa<'a> {
    n: Base64UrlData,
    e: &'a [u8],
}

#[derive(Serialize)]
enum KeyBody<'a> {
    #[serde(rename = "EC_OKP")]
    Okp(Okp),
    #[serde(rename = "EC_EC2")]
    Ec2(Ec2),
    #[serde(rename = "RSA")]
    Rsa(Rsa<'a>),
}

// Written member by member, in the order stored records have them.
impl Serialize for StoredKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (type_, body) = match self {
            Self::Unknown(v) => return v.serialize(s),
            Self::Known(CoseKey::Ed25519 { x }) => (
                "EDDSA",
                KeyBody::Okp(Okp {
                    curve: "ED25519",
                    x: x[..].into(),
                }),
            ),
            Self::Known(CoseKey::P256 { x, y }) => (
                "ES256",
                KeyBody::Ec2(Ec2 {
                    curve: "SECP256R1",
                    x: x[..].into(),
                    y: y[..].into(),
                }),
            ),
            Self::Known(CoseKey::Rsa { n, e }) => (
                "RS256",
                KeyBody::Rsa(Rsa {
                    n: n.as_slice().into(),
                    e,
                }),
            ),
        };
        KeyOut { type_, key: &body }.serialize(s)
    }
}

impl<'de> Deserialize<'de> for StoredKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        if !v.is_object() {
            return Err(D::Error::custom("credential key is not an object"));
        }
        Ok(match parse_known(&v) {
            Some(k) => Self::Known(k),
            None => Self::Unknown(v),
        })
    }
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    serde_json::from_value::<Base64UrlData>(v.clone())
        .ok()
        .map(Base64UrlData::into_vec)
}

fn parse_known(v: &Value) -> Option<CoseKey> {
    let alg = v.get("type_")?.as_str()?;
    let key = v.get("key")?;
    let k = match alg {
        "EDDSA" => {
            let okp = key.get("EC_OKP")?;
            (okp.get("curve")?.as_str()? == "ED25519").then_some(())?;
            CoseKey::Ed25519 {
                x: bytes(okp.get("x")?)?.try_into().ok()?,
            }
        }
        "ES256" => {
            let ec2 = key.get("EC_EC2")?;
            (ec2.get("curve")?.as_str()? == "SECP256R1").then_some(())?;
            CoseKey::P256 {
                x: bytes(ec2.get("x")?)?.try_into().ok()?,
                y: bytes(ec2.get("y")?)?.try_into().ok()?,
            }
        }
        "RS256" => {
            let rsa = key.get("RSA")?;
            CoseKey::Rsa {
                n: bytes(rsa.get("n")?)?,
                e: bytes(rsa.get("e")?)?,
            }
        }
        _ => return None,
    };
    // A key that fails validation (a small-order Ed25519 point, a P-256 point
    // off the curve, an RSA modulus out of range) is kept as stored, so the
    // record round-trips, but is never verified against: it reads as unknown.
    k.validate().ok()?;
    Some(k)
}

impl Passkey {
    /// A new record for a credential that just registered.
    pub(crate) fn new(
        cred_id: Vec<u8>,
        key: CoseKey,
        counter: u32,
        user_verified: bool,
        backup_eligible: bool,
        backup_state: bool,
        extensions: Value,
        attestation: Value,
        attestation_format: &str,
        info: &AttestationInfo,
    ) -> Self {
        Self {
            cred: CredentialRecord {
                cred_id: cred_id.into(),
                cred: StoredKey::Known(key),
                counter,
                transports: Value::Null,
                user_verified,
                backup_eligible,
                backup_state,
                registration_policy: policy_required(),
                extensions,
                attestation,
                attestation_format: json!(attestation_format),
                fido_attestation: serde_json::to_value(info).ok(),
                other: Map::new(),
            },
        }
    }

    /// Wrap a record read from a state written before this crate (whose
    /// credential lists hold the inner record).
    pub(crate) fn from_record(cred: CredentialRecord) -> Self {
        Self { cred }
    }

    /// The credential id.
    pub fn cred_id(&self) -> &CredentialId {
        &self.cred.cred_id
    }

    /// The public key, if it is of a kind this crate verifies.
    pub fn public_key(&self) -> Option<&CoseKey> {
        match &self.cred.cred {
            StoredKey::Known(k) => Some(k),
            StoredKey::Unknown(_) => None,
        }
    }

    /// The key's algorithm, if it is one this crate verifies.
    pub fn algorithm(&self) -> Option<CoseAlgorithm> {
        self.public_key().map(CoseKey::algorithm)
    }

    /// The highest signature counter seen.
    pub fn counter(&self) -> u32 {
        self.cred.counter
    }

    /// What the registration recorded about its attestation: `None` for a
    /// record written before attestation was recorded (or one whose member
    /// does not read as an [`AttestationInfo`]).
    pub fn attestation_info(&self) -> Option<AttestationInfo> {
        self.cred
            .fido_attestation
            .as_ref()
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Whether the registration was user-verified.
    pub fn user_verified(&self) -> bool {
        self.cred.user_verified
    }

    /// Whether the credential may be backed up (synced).
    pub fn backup_eligible(&self) -> bool {
        self.cred.backup_eligible
    }

    /// Whether the credential was backed up when last seen.
    pub fn backup_state(&self) -> bool {
        self.cred.backup_state
    }

    /// Apply what an authentication by this credential observed: the new
    /// counter (when it advanced), the backup state, and backup eligibility
    /// becoming true.
    ///
    /// `None` when `result` is for another credential; otherwise whether
    /// anything changed (and so whether the record needs writing back).
    pub fn update_credential(&mut self, result: &AuthenticationResult) -> Option<bool> {
        if result.cred_id != self.cred.cred_id {
            return None;
        }
        let mut changed = false;
        if result.counter > self.cred.counter {
            self.cred.counter = result.counter;
            changed = true;
        }
        if result.backup_state != self.cred.backup_state {
            self.cred.backup_state = result.backup_state;
            changed = true;
        }
        if result.backup_eligible && !self.cred.backup_eligible {
            self.cred.backup_eligible = true;
            changed = true;
        }
        Some(changed)
    }
}

/// What a successful authentication observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResult {
    pub(crate) cred_id: CredentialId,
    pub(crate) needs_update: bool,
    pub(crate) user_verified: bool,
    pub(crate) backup_state: bool,
    pub(crate) backup_eligible: bool,
    pub(crate) counter: u32,
}

impl AuthenticationResult {
    /// The credential that answered.
    pub fn cred_id(&self) -> &CredentialId {
        &self.cred_id
    }
    /// Whether the stored record should be updated with
    /// [`Passkey::update_credential`] and written back.
    pub fn needs_update(&self) -> bool {
        self.needs_update
    }
    /// Whether the UV flag was set.
    pub fn user_verified(&self) -> bool {
        self.user_verified
    }
    /// The BS flag.
    pub fn backup_state(&self) -> bool {
        self.backup_state
    }
    /// The BE flag.
    pub fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }
    /// The signature counter the authenticator reported.
    pub fn counter(&self) -> u32 {
        self.counter
    }
}
