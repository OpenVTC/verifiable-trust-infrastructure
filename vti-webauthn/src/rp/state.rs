//! The server-side state of a ceremony between its start and its finish.
//!
//! Callers store it (it serialises to JSON) and must take it exactly once:
//! the challenge it holds is single-use only because the state is.
//!
//! States written by the code before this crate (`{"rs": …}` for a
//! registration, `{"ast": …}` for an authentication) still deserialise, so a
//! ceremony in flight across an upgrade can finish. States are always
//! written in this crate's own form.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::base64url::Base64UrlData;
use super::cose::CoseAlgorithm;
use super::credential::{CredentialRecord, Passkey};

/// Whether a ceremony requires the UV flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UserVerificationPolicy {
    /// UV must be set.
    Required,
    /// UV is asked for but not required.
    Preferred,
    /// UV is not asked for.
    Discouraged,
}

impl UserVerificationPolicy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Preferred => "preferred",
            Self::Discouraged => "discouraged",
        }
    }

    fn from_legacy(v: Option<&Value>) -> Self {
        match v.and_then(Value::as_str) {
            Some("preferred") => Self::Preferred,
            Some(s) if s.starts_with("discouraged") => Self::Discouraged,
            // "required", and anything unreadable: the strict reading.
            _ => Self::Required,
        }
    }

    pub(crate) fn requires_uv(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// A registration ceremony in flight.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegistration {
    pub(crate) challenge: Base64UrlData,
    /// COSE identifiers offered in `pubKeyCredParams`.
    pub(crate) algorithms: Vec<i64>,
    pub(crate) exclude_credentials: Vec<Base64UrlData>,
    pub(crate) user_verification: UserVerificationPolicy,
}

impl PasskeyRegistration {
    /// The challenge issued.
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// The algorithms a credential may use to finish this ceremony.
    pub fn algorithms(&self) -> Vec<CoseAlgorithm> {
        self.algorithms
            .iter()
            .filter_map(|a| CoseAlgorithm::from_id(*a))
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistrationV1 {
    challenge: Base64UrlData,
    algorithms: Vec<i64>,
    #[serde(default)]
    exclude_credentials: Vec<Base64UrlData>,
    user_verification: UserVerificationPolicy,
}

#[derive(Deserialize)]
struct LegacyRegistration {
    rs: LegacyRs,
}

#[derive(Deserialize)]
struct LegacyRs {
    challenge: Base64UrlData,
    #[serde(default)]
    credential_algorithms: Vec<String>,
    #[serde(default)]
    exclude_credentials: Vec<Base64UrlData>,
    #[serde(default)]
    policy: Option<Value>,
}

fn legacy_alg(name: &str) -> Option<i64> {
    match name {
        "ES256" => Some(-7),
        "RS256" => Some(-257),
        "EDDSA" => Some(-8),
        // Algorithms the earlier code knew and this crate does not verify:
        // dropped, so a credential using one is refused at finish.
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AnyRegistration {
    V1(RegistrationV1),
    Legacy(LegacyRegistration),
}

impl<'de> Deserialize<'de> for PasskeyRegistration {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match AnyRegistration::deserialize(d)? {
            AnyRegistration::V1(r) => Self {
                challenge: r.challenge,
                algorithms: r.algorithms,
                exclude_credentials: r.exclude_credentials,
                user_verification: r.user_verification,
            },
            AnyRegistration::Legacy(LegacyRegistration { rs }) => Self {
                challenge: rs.challenge,
                algorithms: rs
                    .credential_algorithms
                    .iter()
                    .filter_map(|a| legacy_alg(a))
                    .collect(),
                exclude_credentials: rs.exclude_credentials,
                user_verification: UserVerificationPolicy::from_legacy(rs.policy.as_ref()),
            },
        })
    }
}

/// An authentication ceremony in flight.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAuthentication {
    pub(crate) challenge: Base64UrlData,
    pub(crate) credentials: Vec<Passkey>,
    pub(crate) user_verification: UserVerificationPolicy,
    /// Whether a credential registered as not backup eligible may later
    /// report itself eligible (an authenticator that started syncing).
    pub(crate) allow_backup_eligible_upgrade: bool,
}

impl PasskeyAuthentication {
    /// The challenge issued.
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }

    /// The credentials allowed to answer.
    pub fn credentials(&self) -> &[Passkey] {
        &self.credentials
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuthenticationV1 {
    challenge: Base64UrlData,
    credentials: Vec<Passkey>,
    user_verification: UserVerificationPolicy,
    allow_backup_eligible_upgrade: bool,
}

#[derive(Deserialize)]
struct LegacyAuthentication {
    ast: LegacyAst,
}

#[derive(Deserialize)]
struct LegacyAst {
    challenge: Base64UrlData,
    #[serde(default)]
    credentials: Vec<CredentialRecord>,
    #[serde(default)]
    policy: Option<Value>,
    #[serde(default)]
    allow_backup_eligible_upgrade: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AnyAuthentication {
    V1(AuthenticationV1),
    Legacy(LegacyAuthentication),
}

impl<'de> Deserialize<'de> for PasskeyAuthentication {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match AnyAuthentication::deserialize(d)? {
            AnyAuthentication::V1(a) => Self {
                challenge: a.challenge,
                credentials: a.credentials,
                user_verification: a.user_verification,
                allow_backup_eligible_upgrade: a.allow_backup_eligible_upgrade,
            },
            AnyAuthentication::Legacy(LegacyAuthentication { ast }) => Self {
                challenge: ast.challenge,
                credentials: ast
                    .credentials
                    .into_iter()
                    .map(Passkey::from_record)
                    .collect(),
                user_verification: UserVerificationPolicy::from_legacy(ast.policy.as_ref()),
                allow_backup_eligible_upgrade: ast.allow_backup_eligible_upgrade.unwrap_or(true),
            },
        })
    }
}
