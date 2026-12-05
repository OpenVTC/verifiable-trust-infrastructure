//! The JSON a relying party sends to a browser and receives back.
//!
//! Member names and casing are WebAuthn L3's (§5.4, §5.5, and the JSON
//! encodings of §5.1.8–§5.1.10); binary members are unpadded base64url
//! ([`Base64UrlData`]). Optional members are omitted when absent, never
//! sent as `null`. These are exactly the shapes browsers and wallets here
//! have always been sent and have always sent back; the fixture tests pin
//! them.
//!
//! What a client sends is read leniently where clients differ in harmless
//! ways — unknown members are ignored, `userHandle` and `transports` may be
//! `null`, the client extension outputs may be named `extensions` or
//! `clientExtensionResults` or be absent — and checked strictly where it
//! matters (by the ceremony, not here).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::base64url::Base64UrlData;

/// `PublicKeyCredentialType`: the only one is `"public-key"`.
pub const PUBLIC_KEY: &str = "public-key";

/// The value for `navigator.credentials.create`: `{ "publicKey": … }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreationChallengeResponse {
    /// The creation options.
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyCredentialCreationOptions,
}

/// The value for `navigator.credentials.get`: `{ "publicKey": … }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestChallengeResponse {
    /// The request options.
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyCredentialRequestOptions,
}

/// `PublicKeyCredentialCreationOptions` (WebAuthn L3 §5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCreationOptions {
    /// The relying party.
    pub rp: RelyingPartyEntity,
    /// The user account.
    pub user: UserEntity,
    /// The challenge.
    pub challenge: Base64UrlData,
    /// Accepted credential algorithms, in order of preference.
    pub pub_key_cred_params: Vec<PubKeyCredParams>,
    /// Advisory ceremony timeout, milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// Credentials the authenticator must not already hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_credentials: Option<Vec<PublicKeyCredentialDescriptor>>,
    /// Authenticator requirements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_selection: Option<AuthenticatorSelectionCriteria>,
    /// Attestation conveyance preference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    /// Requested extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<RequestRegistrationExtensions>,
}

/// `PublicKeyCredentialRpEntity`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelyingPartyEntity {
    /// Display name.
    pub name: String,
    /// RP ID.
    pub id: String,
}

/// `PublicKeyCredentialUserEntity`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntity {
    /// The user handle.
    pub id: Base64UrlData,
    /// Account name the authenticator shows.
    pub name: String,
    /// Display name the authenticator shows.
    pub display_name: String,
}

/// `PublicKeyCredentialParameters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubKeyCredParams {
    /// Always `"public-key"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// COSE algorithm identifier.
    pub alg: i64,
}

/// `PublicKeyCredentialDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialDescriptor {
    /// Always `"public-key"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// The credential id.
    pub id: Base64UrlData,
    /// Transport hints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// `AuthenticatorSelectionCriteria`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    /// Platform or cross-platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    /// Discoverable credential requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<String>,
    /// WebAuthn L1 form of `residentKey`.
    #[serde(default)]
    pub require_resident_key: bool,
    /// User verification requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

/// The registration extensions requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RequestRegistrationExtensions {
    /// CTAP2 `credProtect` level requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_protection_policy: Option<String>,
    /// Whether to fail when `credProtect` cannot be honoured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce_credential_protection_policy: Option<bool>,
    /// `uvm` extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uvm: Option<bool>,
    /// `credProps` extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_props: Option<bool>,
}

/// `PublicKeyCredentialRequestOptions` (WebAuthn L3 §5.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRequestOptions {
    /// The challenge.
    pub challenge: Base64UrlData,
    /// Advisory ceremony timeout, milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// RP ID.
    pub rp_id: String,
    /// Credentials that may answer.
    #[serde(default)]
    pub allow_credentials: Vec<PublicKeyCredentialDescriptor>,
    /// User verification requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
}

/// A registration response (`PublicKeyCredential` with an
/// `AuthenticatorAttestationResponse`), as a client sends it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPublicKeyCredential {
    /// The credential id, base64url.
    pub id: String,
    /// The credential id.
    pub raw_id: Base64UrlData,
    /// The authenticator's response.
    pub response: AuthenticatorAttestationResponseRaw,
    /// Must be `"public-key"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// Client extension outputs; not relied on.
    #[serde(
        default,
        alias = "clientExtensionResults",
        skip_serializing_if = "Option::is_none"
    )]
    pub extensions: Option<Value>,
}

/// `AuthenticatorAttestationResponse`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAttestationResponseRaw {
    /// CBOR attestation object.
    pub attestation_object: Base64UrlData,
    /// The client data.
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Base64UrlData,
    /// Transports the authenticator reported; informational.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// An authentication response (`PublicKeyCredential` with an
/// `AuthenticatorAssertionResponse`), as a client sends it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredential {
    /// The credential id, base64url.
    pub id: String,
    /// The credential id.
    pub raw_id: Base64UrlData,
    /// The authenticator's response.
    pub response: AuthenticatorAssertionResponseRaw,
    /// Must be `"public-key"`.
    #[serde(rename = "type")]
    pub type_: String,
    /// Client extension outputs; not relied on.
    #[serde(
        default,
        alias = "clientExtensionResults",
        skip_serializing_if = "Option::is_none"
    )]
    pub extensions: Option<Value>,
}

/// `AuthenticatorAssertionResponse`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorAssertionResponseRaw {
    /// Authenticator data.
    pub authenticator_data: Base64UrlData,
    /// The client data.
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Base64UrlData,
    /// The signature.
    pub signature: Base64UrlData,
    /// The user handle, if the authenticator returned one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<Base64UrlData>,
}
