//! Adding, retiring and revoking one key of a role
//! (`vta/dids/keys/{add,retire,revoke}`).

use serde_json::{Value, json};
use vti_specs::vta::dids;

use super::VtaClient;
use super::dids::{HOLDER_BREAK_MEMBER, OWN_KEY_CHANGE_TT_TIMEOUT, holder_break_as_ext};
use crate::error::VtaError;
use crate::trust_tasks;

/// What [`VtaClient::add_role_key`] asks for (`vta/dids/keys/add/1.4`): one
/// more key in a role of a key-role identity. The role's other keys stay.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AddRoleKeyRequest {
    pub did: String,
    /// `attestation`, `operational` or `messaging`.
    pub role: String,
    /// The new key's algorithm.
    pub key_type: String,
    /// Ask for the preview only; nothing is held or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
    /// Add the key although a holder of the identity's keys outside the VTA
    /// does not have it.
    pub acknowledge_holder_break: bool,
}

impl AddRoleKeyRequest {
    pub fn new(
        did: impl Into<String>,
        role: impl Into<String>,
        key_type: impl Into<String>,
    ) -> Self {
        Self {
            did: did.into(),
            role: role.into(),
            key_type: key_type.into(),
            dry_run: false,
            preview_id: None,
            reason: None,
            acknowledge_holder_break: false,
        }
    }

    fn payload(&self) -> Value {
        let mut p = json!({ "did": self.did, "role": self.role, "keyType": self.key_type });
        common(&mut p, self.dry_run, &self.preview_id, &self.reason);
        if self.acknowledge_holder_break {
            // 1.4 has no member for it.
            p[HOLDER_BREAK_MEMBER] = json!(true);
            p = holder_break_as_ext(p);
        }
        p
    }
}

/// What [`VtaClient::retire_role_key`] asks for (`vta/dids/keys/retire/1.5`):
/// take one key out of its role and out of the document. Nothing is said
/// against the key; one that may be in someone else's hands is revoked
/// instead ([`RevokeRoleKeyRequest`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RetireRoleKeyRequest {
    pub did: String,
    /// `attestation`, `operational` or `messaging`.
    pub role: String,
    /// The key, by its full verification method id.
    pub verification_method: String,
    /// Ask for the preview only; nothing is held or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
    /// Retire the key although the VTA cannot tell whether a holder of the
    /// identity's keys outside it has stopped using it.
    pub acknowledge_holder_break: bool,
}

impl RetireRoleKeyRequest {
    pub fn new(
        did: impl Into<String>,
        role: impl Into<String>,
        verification_method: impl Into<String>,
    ) -> Self {
        Self {
            did: did.into(),
            role: role.into(),
            verification_method: verification_method.into(),
            dry_run: false,
            preview_id: None,
            reason: None,
            acknowledge_holder_break: false,
        }
    }

    fn payload(&self) -> Value {
        let mut p = json!({
            "did": self.did,
            "role": self.role,
            "verificationMethod": self.verification_method,
        });
        common(&mut p, self.dry_run, &self.preview_id, &self.reason);
        if self.acknowledge_holder_break {
            p[HOLDER_BREAK_MEMBER] = json!(true);
        }
        p
    }
}

/// What [`VtaClient::revoke_role_key`] asks for (`vta/dids/keys/revoke/1.5`):
/// withdraw one key of a role that may be in someone else's hands. The document
/// keeps the key, marked as not to be trusted since `compromised_since`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RevokeRoleKeyRequest {
    pub did: String,
    /// `attestation`, `operational` or `messaging`.
    pub role: String,
    /// The key, by its full verification method id.
    pub verification_method: String,
    /// RFC 3339; published in the document.
    pub compromised_since: String,
    /// Ask for the preview only; nothing is held or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
}

impl RevokeRoleKeyRequest {
    pub fn new(
        did: impl Into<String>,
        role: impl Into<String>,
        verification_method: impl Into<String>,
        compromised_since: impl Into<String>,
    ) -> Self {
        Self {
            did: did.into(),
            role: role.into(),
            verification_method: verification_method.into(),
            compromised_since: compromised_since.into(),
            dry_run: false,
            preview_id: None,
            reason: None,
        }
    }

    fn payload(&self) -> Value {
        let mut p = json!({
            "did": self.did,
            "role": self.role,
            "verificationMethod": self.verification_method,
            "compromisedSince": self.compromised_since,
        });
        common(&mut p, self.dry_run, &self.preview_id, &self.reason);
        p
    }
}

fn common(p: &mut Value, dry_run: bool, preview_id: &Option<String>, reason: &Option<String>) {
    if dry_run {
        p["dryRun"] = json!(true);
    }
    if let Some(id) = preview_id {
        p["previewId"] = json!(id);
    }
    if let Some(r) = reason {
        p["reason"] = json!(r);
    }
}

impl VtaClient {
    /// `vta/dids/keys/add/1.4`: preview (`dry_run`) or apply one more key in a
    /// role. Applying holds for the preview's approval and the caller's
    /// step-up, as [`Self::rotate_role_key`] does.
    #[allow(deprecated)] // superseded by 1.5, which the VTA does not serve yet
    pub async fn add_role_key(&self, request: &AddRoleKeyRequest) -> Result<Value, VtaError> {
        self.role_key_change::<dids::keys::add::v1_4::Response>(
            trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4,
            request.payload(),
        )
        .await
    }

    /// `vta/dids/keys/retire/1.5`: preview (`dry_run`) or apply the retirement
    /// of one key. Applying holds as [`Self::add_role_key`] does.
    pub async fn retire_role_key(&self, request: &RetireRoleKeyRequest) -> Result<Value, VtaError> {
        self.role_key_change::<dids::keys::retire::v1_5::Response>(
            trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5,
            request.payload(),
        )
        .await
    }

    /// `vta/dids/keys/revoke/1.5`: preview (`dry_run`) or apply the revocation
    /// of one key. Applying holds as [`Self::add_role_key`] does.
    pub async fn revoke_role_key(&self, request: &RevokeRoleKeyRequest) -> Result<Value, VtaError> {
        self.role_key_change::<dids::keys::revoke::v1_5::Response>(
            trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5,
            request.payload(),
        )
        .await
    }

    /// Send `payload` and answer the response, read against `R`.
    async fn role_key_change<R: serde::de::DeserializeOwned + serde::Serialize>(
        &self,
        uri: &str,
        payload: Value,
    ) -> Result<Value, VtaError> {
        let answer = self
            .dispatch_trust_task(uri, payload, OWN_KEY_CHANGE_TT_TIMEOUT)
            .await?;
        serde_json::from_value::<R>(answer)
            .and_then(serde_json::to_value)
            .map_err(|e| {
                VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every request matches its schema, the preview and the apply alike.
    #[test]
    #[allow(deprecated)] // as `add_role_key`
    fn the_requests_match_their_schemas() {
        for (dry_run, preview_id) in [(true, None), (false, Some("0123456789abcdef".to_string()))] {
            let mut add = AddRoleKeyRequest::new("did:webvh:Qm:c.example", "messaging", "x25519");
            add.dry_run = dry_run;
            add.preview_id = preview_id.clone();
            add.reason = Some("replacing it".into());
            assert!(add.payload().get("ext").is_none());
            add.acknowledge_holder_break = true;
            let p = add.payload();
            assert_eq!(p["ext"]["org.openvtc.holder-break"]["acknowledge"], true);
            serde_json::from_value::<dids::keys::add::v1_4::Payload>(p).unwrap();

            let mut retire = RetireRoleKeyRequest::new(
                "did:webvh:Qm:c.example",
                "messaging",
                "did:webvh:Qm:c.example#key-2",
            );
            retire.dry_run = dry_run;
            retire.preview_id = preview_id.clone();
            assert!(retire.payload().get(HOLDER_BREAK_MEMBER).is_none());
            retire.acknowledge_holder_break = true;
            let p = retire.payload();
            assert_eq!(p[HOLDER_BREAK_MEMBER], true);
            serde_json::from_value::<dids::keys::retire::v1_5::Payload>(p).unwrap();

            let mut revoke = RevokeRoleKeyRequest::new(
                "did:webvh:Qm:c.example",
                "messaging",
                "did:webvh:Qm:c.example#key-2",
                "2026-12-01T00:00:00Z",
            );
            revoke.dry_run = dry_run;
            revoke.preview_id = preview_id;
            serde_json::from_value::<dids::keys::revoke::v1_5::Payload>(revoke.payload()).unwrap();
        }
    }
}
