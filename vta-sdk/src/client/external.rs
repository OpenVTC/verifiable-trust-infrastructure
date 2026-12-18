//! External-account Trust Task client methods (`external/*/0.1`) — the VTA as
//! the key authority for cloud and third-party accounts.
//!
//! Every method takes the task's generated payload type and returns its
//! generated response type (`vti_specs::external`), so a caller
//! cannot build a request the schema would refuse.
//!
//! Two helpers carry the family's sealed material:
//! [`seal_external_secret`] seals an account's secret in the client, to a
//! wrapping key from `keys/import-wrapping-key`, for
//! [`VtaClient::external_accounts_secret_set`]; [`IssueSealingKey`] is the
//! fresh key an `external/credentials/issue/0.5` request carries and opens what
//! [`VtaClient::external_credentials_issue`] returns (and
//! [`open_external_credential`] what an older VTA answering 0.4 or 0.3
//! returns).

use serde::Serialize;
use serde::de::DeserializeOwned;
use vti_specs::external as ext;

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds). A probe dials the provider, so it gets more.
const EXTERNAL_TT_TIMEOUT: u64 = 30;
const EXTERNAL_PROBE_TIMEOUT: u64 = 90;

impl VtaClient {
    async fn external_call<P: Serialize, R: DeserializeOwned>(
        &self,
        uri: &str,
        payload: &P,
        timeout: u64,
    ) -> Result<R, VtaError> {
        let payload = serde_json::to_value(payload)
            .map_err(|e| VtaError::Validation(format!("{uri} request: {e}")))?;
        let answer = self.dispatch_trust_task(uri, payload, timeout).await?;
        serde_json::from_value(answer).map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// `external/accounts/list/0.2`.
    pub async fn external_accounts_list(
        &self,
        req: &ext::accounts::list::v0_2::Payload,
    ) -> Result<ext::accounts::list::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_LIST_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/get/0.2`.
    pub async fn external_accounts_get(
        &self,
        req: &ext::accounts::get::v0_2::Payload,
    ) -> Result<ext::accounts::get::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_GET_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/create/0.2`. May be held for other administrators'
    /// consent under the VTA's approvals policy.
    pub async fn external_accounts_create(
        &self,
        req: &ext::accounts::create::v0_2::Payload,
    ) -> Result<ext::accounts::create::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/update/0.2`.
    pub async fn external_accounts_update(
        &self,
        req: &ext::accounts::update::v0_2::Payload,
    ) -> Result<ext::accounts::update::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/secret/set/0.1`. Fetch a wrapping key with
    /// [`VtaClient::get_wrapping_key`], seal the secret to it with
    /// [`seal_external_secret`], and send its `keyId` as `wrappingKeyId`: the
    /// VTA opens with that key only and spends it either way. The answer is
    /// only a fingerprint.
    pub async fn external_accounts_secret_set(
        &self,
        req: &ext::accounts::secret::set::v0_1::Payload,
    ) -> Result<ext::accounts::secret::set::v0_1::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/bindings/grant/0.2`.
    pub async fn external_accounts_bindings_grant(
        &self,
        req: &ext::accounts::bindings::grant::v0_2::Payload,
    ) -> Result<ext::accounts::bindings::grant::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/bindings/revoke/0.2`.
    pub async fn external_accounts_bindings_revoke(
        &self,
        req: &ext::accounts::bindings::revoke::v0_2::Payload,
    ) -> Result<ext::accounts::bindings::revoke::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_BINDINGS_REVOKE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/setup/0.1`.
    pub async fn external_accounts_setup(
        &self,
        req: &ext::accounts::setup::v0_1::Payload,
    ) -> Result<ext::accounts::setup::v0_1::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_SETUP_0_1,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/probe/0.2`. A provider refusal is a report with
    /// `ok: false`, not an error.
    pub async fn external_accounts_probe(
        &self,
        req: &ext::accounts::probe::v0_2::Payload,
    ) -> Result<ext::accounts::probe::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_PROBE_0_2,
            req,
            EXTERNAL_PROBE_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/keys/rotate/0.2`.
    pub async fn external_accounts_keys_rotate(
        &self,
        req: &ext::accounts::keys::rotate::v0_2::Payload,
    ) -> Result<ext::accounts::keys::rotate::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_KEYS_ROTATE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/suspend/0.2` — the kill switch.
    pub async fn external_accounts_suspend(
        &self,
        req: &ext::accounts::suspend::v0_2::Payload,
    ) -> Result<ext::accounts::suspend::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/resume/0.2`.
    pub async fn external_accounts_resume(
        &self,
        req: &ext::accounts::resume::v0_2::Payload,
    ) -> Result<ext::accounts::resume::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESUME_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/archive/0.2`.
    pub async fn external_accounts_archive(
        &self,
        req: &ext::accounts::archive::v0_2::Payload,
    ) -> Result<ext::accounts::archive::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/restore/0.2` — lands the account suspended.
    pub async fn external_accounts_restore(
        &self,
        req: &ext::accounts::restore::v0_2::Payload,
    ) -> Result<ext::accounts::restore::v0_2::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/accounts/delete/0.1` — archived accounts only.
    pub async fn external_accounts_delete(
        &self,
        req: &ext::accounts::delete::v0_1::Payload,
    ) -> Result<ext::accounts::delete::v0_1::Response, VtaError> {
        self.external_call(
            trust_tasks::TASK_EXTERNAL_ACCOUNTS_DELETE_0_1,
            req,
            EXTERNAL_TT_TIMEOUT,
        )
        .await
    }

    /// `external/credentials/issue/0.5`: a credential under `scope`, or — for an
    /// `s3-static-presign` account — a batch of at most 64 presigned requests
    /// under `presign`, whose sealed cleartext is a
    /// [`PresignedRequests`](crate::sealed_transfer::ExternalCredentialPayload::PresignedRequests)
    /// set. Keep it in memory only.
    ///
    /// `req` carries `sealingKey`: a fresh ML-KEM-1024 encapsulation key made
    /// for this request alone ([`IssueSealingKey::generate`]). The VTA seals the
    /// answer to it with sealed transfer v3 and to nothing else, so it opens
    /// only with that key's [`IssueSealingKey::open`], which refuses any other
    /// version. A retry of this call — and the transport's own — sends `req`
    /// unchanged, key included; a new request takes a new key.
    ///
    /// A VTA that does not serve 0.5 (`unsupportedType` /
    /// `unsupportedVersion`) refuses before it does anything, and is asked the
    /// same request without `sealingKey` at 0.4, then 0.3, which seal to the
    /// caller's DID instead (0.4 v2 to a published X-Wing key, else v1 to its
    /// X25519 key; 0.3 always v1). [`IssueAnswer::sealed_to`] says which: open
    /// a [`IssueSeal::CallerDid`] answer with [`open_external_credential`] (or
    /// [`open_external_credential_pq`] when the DID publishes an X-Wing key).
    ///
    /// A batch whose sealed answer would not fit is refused with
    /// `external/credentials/issue:responseTooLarge` ([`VtaError::Rejected`]),
    /// which cost none of the binding's rate;
    /// [`Self::external_credentials_issue_presign`] splits it for you.
    pub async fn external_credentials_issue(
        &self,
        req: &ext::credentials::issue::v0_5::Payload,
    ) -> Result<IssueAnswer, VtaError> {
        match self
            .external_call(
                trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5,
                req,
                EXTERNAL_TT_TIMEOUT,
            )
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {}
            other => {
                return other.map(|response| IssueAnswer {
                    response,
                    sealed_to: IssueSeal::RequestKey,
                });
            }
        }
        // 0.4 and 0.3, still served by older VTAs: 0.5's request less
        // `sealingKey`, and the same response.
        let mut older = serde_json::to_value(req)
            .map_err(|e| VtaError::Validation(format!("issue request: {e}")))?;
        if let Some(o) = older.as_object_mut() {
            o.remove("sealingKey");
        }
        let response = match self
            .external_call(
                trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4,
                &older,
                EXTERNAL_TT_TIMEOUT,
            )
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                self.external_call(
                    trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
                    &older,
                    EXTERNAL_TT_TIMEOUT,
                )
                .await?
            }
            other => other?,
        };
        Ok(IssueAnswer {
            response,
            sealed_to: IssueSeal::CallerDid,
        })
    }

    /// A presign batch at `external/credentials/issue/0.5`, split as its consumer
    /// item 5 says: on `responseTooLarge`, ask for the first `maxOperations`
    /// operations when the VTA names it, else the first half, then for the rest.
    /// Returns one answer per part, in order, each beside the key it is sealed
    /// to; their sets together hold one presigned request per operation asked.
    ///
    /// Every request this sends — the first included — carries a fresh
    /// [`IssueSealingKey`] of its own, so `req`'s `sealingKey` is not used: a
    /// key is made for one request only (0.5's `sealingKey`). Open each answer
    /// with the key beside it ([`IssuedPart::open`]).
    ///
    /// Each part is a new request for fewer operations, never the refused one
    /// sent again, so this is not a retry loop: it ends when every operation is
    /// answered, or when one operation alone does not fit — which is returned,
    /// not asked again. A part refused `responseTooLarge` is split again, the
    /// first part included; a count the VTA named for one part is only a first
    /// guess for the next. A part carries the batch's `uploadId` only when one of
    /// its operations needs it (Conformance item 4), so cutting `upload-part`s
    /// from a `head` does not make the `head` an `invalidBatch`.
    #[cfg(feature = "sealed-transfer")]
    pub async fn external_credentials_issue_presign(
        &self,
        req: &ext::credentials::issue::v0_5::Payload,
    ) -> Result<Vec<IssuedPart>, VtaError> {
        use ext::credentials::issue::v0_5;
        let base = serde_json::to_value(req)
            .map_err(|e| VtaError::Validation(format!("issue request: {e}")))?;
        let ops = base
            .get("presign")
            .and_then(|p| p.get("requests"))
            .and_then(|r| r.as_array())
            .cloned()
            .ok_or_else(|| VtaError::Validation("not a presign request".into()))?;
        let too_large = v0_5::error_codes::RESPONSE_TOO_LARGE.code;
        let mut answers = Vec::new();
        let mut rest = ops.as_slice();
        let mut take = rest.len();
        while !rest.is_empty() {
            let n = take.min(rest.len());
            let key = IssueSealingKey::generate();
            let mut part = presign_part(&base, &rest[..n]);
            part["sealingKey"] = serde_json::Value::String(key.sealing_key().to_string());
            let p: v0_5::Payload = serde_json::from_value(part)
                .map_err(|e| VtaError::Validation(format!("issue request: {e}")))?;
            let answer = self.external_credentials_issue(&p).await;
            match answer {
                Ok(answer) => {
                    answers.push(IssuedPart { answer, key });
                    rest = &rest[n..];
                    take = n;
                }
                Err(VtaError::Rejected {
                    code,
                    message,
                    details,
                }) if code == too_large => match presign_split_at(n, details.as_ref()) {
                    Some(k) => take = k,
                    None => {
                        return Err(VtaError::Rejected {
                            code,
                            message,
                            details,
                        });
                    }
                },
                Err(e) => return Err(e),
            }
        }
        Ok(answers)
    }
}

/// What [`VtaClient::external_credentials_issue`] answered.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IssueAnswer {
    /// The response: 0.5's generated type, which 0.4's and 0.3's share.
    pub response: ext::credentials::issue::v0_5::Response,
    /// What `response.sealedCredential` is sealed to.
    pub sealed_to: IssueSeal,
}

impl IssueAnswer {
    /// The armored `sealedCredential`, whichever shape the response took.
    pub fn sealed_credential(&self) -> Option<&str> {
        use ext::credentials::issue::v0_5::Response;
        match &self.response {
            Response::Variant0 {
                sealed_credential, ..
            } => Some(sealed_credential.as_str()),
            Response::Variant1 {
                sealed_credential, ..
            } => Some(sealed_credential.as_str()),
            _ => None,
        }
    }
}

/// What an issued credential is sealed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssueSeal {
    /// Answered at 0.5: sealed transfer v3 to the request's `sealingKey`, and
    /// nothing else (Conformance item 13). Only that key opens it.
    RequestKey,
    /// Answered at 0.4 or 0.3 by a VTA that does not serve 0.5: sealed to the
    /// caller's DID — v2 to a published X-Wing key at 0.4, else v1 to its
    /// X25519 key-agreement key.
    CallerDid,
}

/// One part of a presign batch [`VtaClient::external_credentials_issue_presign`]
/// asked for: the answer, and the key its request carried.
#[cfg(feature = "sealed-transfer")]
#[derive(Debug)]
#[non_exhaustive]
pub struct IssuedPart {
    /// The VTA's answer.
    pub answer: IssueAnswer,
    /// The fresh key the part's request carried as `sealingKey`.
    pub key: IssueSealingKey,
}

#[cfg(feature = "sealed-transfer")]
impl IssuedPart {
    /// Open the part's credential: with [`Self::key`] when the VTA answered at
    /// 0.5 (v3 only), else with the caller's X25519 key-agreement secret (v1
    /// only — a caller whose DID publishes an X-Wing key opens a 0.4 answer
    /// with [`open_external_credential_pq`] instead).
    pub fn open(
        &self,
        x25519_secret: &[u8; 32],
    ) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
        let armored = self.answer.sealed_credential().ok_or_else(|| {
            VtaError::Protocol("the VTA answered with no sealedCredential".into())
        })?;
        match self.answer.sealed_to {
            IssueSeal::RequestKey => self.key.open(armored),
            IssueSeal::CallerDid => open_external_credential(armored, x25519_secret),
        }
    }
}

/// A fresh ML-KEM-1024 key pair for one `external/credentials/issue/0.5`
/// request: its encapsulation key is the request's `sealingKey`, and its
/// decapsulation key opens the answer — and nothing else ever.
///
/// Make one per request, put [`Self::sealing_key`] in it, and keep this in
/// memory until the answer is opened; a retry of the same request document
/// carries the same key, a new request a new one. The decapsulation key is
/// zeroized on drop and `Debug` never prints it.
#[cfg(feature = "sealed-transfer")]
pub struct IssueSealingKey {
    secret: crate::sealed_transfer::MlKem1024Secret,
    sealing_key: String,
}

#[cfg(feature = "sealed-transfer")]
impl IssueSealingKey {
    /// A new key pair, from the system's CSPRNG.
    pub fn generate() -> Self {
        let (secret, public) = crate::sealed_transfer::generate_mlkem1024_keypair();
        Self {
            secret,
            sealing_key: public.to_multibase(),
        }
    }

    /// The request's `sealingKey`: base58btc (`z`) of the raw 1568-byte
    /// encapsulation key, with no multicodec prefix.
    pub fn sealing_key(&self) -> &str {
        &self.sealing_key
    }

    /// Open the answer to the request that carried this key. Only a v3 bundle
    /// sealed to it opens; a v2 or v1 bundle, or one sealed to another key, is
    /// refused unopened (`external/credentials/issue/0.5` consumer rules).
    pub fn open(
        &self,
        armored: &str,
    ) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
        open_external_credential_v3(armored, &self.secret)
    }
}

#[cfg(feature = "sealed-transfer")]
impl std::fmt::Debug for IssueSealingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssueSealingKey")
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "sealed-transfer")] // only the presign client uses it
/// One part of a presign batch: `base` (a serialised `issue/0.3` payload) asking
/// for `ops` only. `uploadId` is kept only when one of `ops` needs it — a batch
/// names it exactly when an operation acts on an existing multipart upload
/// (`issue/0.3` Conformance item 4, consumer item 5), so a part cut away from
/// those operations leaves it out, or the VTA refuses it `invalidBatch`.
fn presign_part(base: &serde_json::Value, ops: &[serde_json::Value]) -> serde_json::Value {
    let mut part = base.clone();
    part["presign"]["requests"] = serde_json::Value::Array(ops.to_vec());
    if !ops.iter().any(presign_op_needs_upload_id)
        && let Some(presign) = part["presign"].as_object_mut()
    {
        presign.remove("uploadId");
    }
    part
}

#[cfg(feature = "sealed-transfer")] // only the presign client uses it
/// Whether a serialised `PresignRequest` acts on an existing multipart upload,
/// and so needs the batch's `uploadId` (`issue/0.3` Conformance item 4).
fn presign_op_needs_upload_id(op: &serde_json::Value) -> bool {
    matches!(
        op.get("operation").and_then(|o| o.as_str()),
        Some("upload-part" | "list-parts" | "complete-multipart" | "abort-multipart")
    )
}

/// How many of a refused batch's `len` operations to ask for first after
/// `external/credentials/issue:responseTooLarge` (`issue/0.3` consumer item 5):
/// `details.maxOperations` when the custodian gave one smaller than the batch,
/// else half. `None` when one operation alone did not fit, which no split helps.
pub fn presign_split_at(len: usize, details: Option<&serde_json::Value>) -> Option<usize> {
    if len <= 1 {
        return None;
    }
    let named = details
        .and_then(|d| d.get("maxOperations"))
        .and_then(|m| m.as_u64())
        .and_then(|m| usize::try_from(m).ok())
        .filter(|&m| (1..len).contains(&m));
    Some(named.unwrap_or(len / 2))
}

/// Seal an external account's secret in the client, to `wrapping_did_key` (the
/// `wrappingKey` of a fresh `keys/import-wrapping-key` answer) — or to its
/// `kemKey` under the post-quantum v2 when the answer (`0.2`) carried one, or to its
/// `mlKem1024Key` under the post-quantum v3 when the answer (`0.3`) carried
/// that, which is preferred — naming the
/// account it is for — and, for `s3-static-presign`, the access key id it
/// belongs to. Returns the armor `secret/set` carries.
#[cfg(feature = "sealed-transfer")]
pub async fn seal_external_secret(
    wrapping_did_key: &str,
    kem_key: Option<&str>,
    ml_kem_1024_key: Option<&str>,
    context: &str,
    account: &str,
    secret: &str,
    access_key_id: Option<&str>,
) -> Result<String, VtaError> {
    use crate::sealed_transfer::{
        AssertionProof, ExternalSecretPayload, InMemoryNonceStore, ProducerAssertion, Recipient,
        SealedPayloadV1, armor, generate_ed25519_keypair, seal_payload_to,
    };
    let recipient = Recipient::for_published_key(wrapping_did_key, kem_key, ml_kem_1024_key)
        .map_err(|e| VtaError::Validation(format!("wrapping key is not usable: {e}")))?;
    // The request carrying the bundle is authenticated, and the wrapping key is
    // single-use and seconds old, so `PinnedOnly` is the honest assertion: no
    // producer key is claimed that the VTA could check.
    let (_seed, producer) = generate_ed25519_keypair();
    // A random v4 UUID's bytes: 122 random bits, unique per bundle.
    let bundle_id = uuid::Uuid::new_v4().into_bytes();
    let payload = SealedPayloadV1::ExternalSecret(Box::new(ExternalSecretPayload {
        context: context.to_string(),
        account: account.to_string(),
        secret: secret.to_string(),
        access_key_id: access_key_id.map(str::to_string),
    }));
    let bundle = seal_payload_to(
        &recipient,
        bundle_id,
        ProducerAssertion {
            producer_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer),
            proof: AssertionProof::PinnedOnly,
        },
        &payload,
        &InMemoryNonceStore::new(),
    )
    .await
    .map_err(|e| VtaError::Protocol(format!("sealing the secret failed: {e}")))?;
    Ok(armor::encode(&bundle))
}

/// Open the answer to an `external/credentials/issue/0.5` request with the
/// decapsulation key of the `sealingKey` that request carried: only a v3 bundle
/// sealed to that key opens, and a v2 or v1 answer — or one sealed to any other
/// key — is refused unopened, whoever sealed or relayed it.
/// [`IssueSealingKey::open`] is this, for a key made with
/// [`IssueSealingKey::generate`].
///
/// As with [`open_external_credential`], the bundle's integrity anchor is the
/// proof on the `#response` that carried it.
#[cfg(feature = "sealed-transfer")]
pub fn open_external_credential_v3(
    armored: &str,
    sealing_secret: &crate::sealed_transfer::MlKem1024Secret,
) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
    use crate::sealed_transfer::{PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_v3};
    let bundles = armor::decode(armored)
        .map_err(|e| VtaError::Protocol(format!("sealed credential armor: {e}")))?;
    let [bundle] = bundles.as_slice() else {
        return Err(VtaError::Protocol(
            "expected exactly one sealed bundle".into(),
        ));
    };
    let opened = open_bundle_v3(
        sealing_secret,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .map_err(|e| VtaError::Protocol(format!("sealed credential did not open: {e}")))?;
    match opened.payload {
        SealedPayloadV1::ExternalCredential(c) => Ok(*c),
        _ => Err(VtaError::Protocol(
            "the sealed bundle is not an external credential".into(),
        )),
    }
}

/// Open an issued credential as a consumer whose DID publishes an X-Wing
/// key-agreement method, answered at `external/credentials/issue/0.4`
/// (consumer item 6): only a v2 bundle sealed to its X-Wing key opens, and a v1
/// answer is refused unopened — whoever sealed or relayed it, since a classical
/// seal is open to anyone who records it once a quantum computer exists.
///
/// `xwing_secret` is the secret of the published method. It must be a key of
/// its own (`keys/_shared/0.4` CONVENTIONS §7.4): an X-Wing key computable from
/// the DID's X25519 key-agreement secret protects nothing a v1 seal does not.
/// As with [`open_external_credential`], the bundle's integrity anchor is the
/// proof on the `#response` that carried it.
#[cfg(feature = "sealed-transfer")]
pub fn open_external_credential_pq(
    armored: &str,
    xwing_secret: &crate::sealed_transfer::XWingSecret,
) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
    use crate::sealed_transfer::{PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_v2};
    let bundles = armor::decode(armored)
        .map_err(|e| VtaError::Protocol(format!("sealed credential armor: {e}")))?;
    let [bundle] = bundles.as_slice() else {
        return Err(VtaError::Protocol(
            "expected exactly one sealed bundle".into(),
        ));
    };
    let opened = open_bundle_v2(
        xwing_secret,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .map_err(|e| VtaError::Protocol(format!("sealed credential did not open: {e}")))?;
    match opened.payload {
        SealedPayloadV1::ExternalCredential(c) => Ok(*c),
        _ => Err(VtaError::Protocol(
            "the sealed bundle is not an external credential".into(),
        )),
    }
}

/// Open an issued credential of either sealed-transfer version, by the version
/// its armor names: v1 with `x25519_secret`, v2 with `xwing_secret`.
///
/// For a consumer whose DID does **not** publish an X-Wing key-agreement method
/// today but may soon (a rotation in flight): it takes whichever seal the VTA
/// chose. A consumer whose DID does publish one uses
/// [`open_external_credential_pq`] instead, which refuses v1 — here a v1 bundle
/// is no downgrade only because nothing asked for more.
#[cfg(feature = "sealed-transfer")]
pub fn open_external_credential_either(
    armored: &str,
    x25519_secret: &[u8; 32],
    xwing_secret: &crate::sealed_transfer::XWingSecret,
) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
    use crate::sealed_transfer::{
        PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_by_version,
    };
    let bundles = armor::decode(armored)
        .map_err(|e| VtaError::Protocol(format!("sealed credential armor: {e}")))?;
    let [bundle] = bundles.as_slice() else {
        return Err(VtaError::Protocol(
            "expected exactly one sealed bundle".into(),
        ));
    };
    let opened = open_bundle_by_version(
        x25519_secret,
        Some(xwing_secret),
        // A v3 answer is sealed to the key an `issue/0.5` request carried, and
        // opens only with `open_external_credential_v3`; here it is refused.
        None,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .map_err(|e| VtaError::Protocol(format!("sealed credential did not open: {e}")))?;
    match opened.payload {
        SealedPayloadV1::ExternalCredential(c) => Ok(*c),
        _ => Err(VtaError::Protocol(
            "the sealed bundle is not an external credential".into(),
        )),
    }
}

/// Open an issued credential with the consumer's X25519 key-agreement secret.
///
/// The bundle's producer assertion is `PinnedOnly`: its integrity anchor is the
/// proof on the `#response` that carried it, which the client verified before
/// returning it. Do not open a bundle that did not arrive that way.
#[cfg(feature = "sealed-transfer")]
pub fn open_external_credential(
    armored: &str,
    x25519_secret: &[u8; 32],
) -> Result<crate::sealed_transfer::ExternalCredentialPayload, VtaError> {
    use crate::sealed_transfer::{
        PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_with_policy,
    };
    let bundles = armor::decode(armored)
        .map_err(|e| VtaError::Protocol(format!("sealed credential armor: {e}")))?;
    let [bundle] = bundles.as_slice() else {
        return Err(VtaError::Protocol(
            "expected exactly one sealed bundle".into(),
        ));
    };
    let opened = open_bundle_with_policy(
        x25519_secret,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .map_err(|e| VtaError::Protocol(format!("sealed credential did not open: {e}")))?;
    match opened.payload {
        SealedPayloadV1::ExternalCredential(c) => Ok(*c),
        _ => Err(VtaError::Protocol(
            "the sealed bundle is not an external credential".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "sealed-transfer")]
    use super::presign_part;
    use super::presign_split_at;
    use serde_json::json;

    /// `issue/0.3` Conformance item 4 and consumer item 5: a part keeps the
    /// batch's `uploadId` only when one of its operations needs it. Splitting
    /// the checks-and-completion batch of consumer item 4 must not leave a lone
    /// `head` carrying it, which the VTA would refuse `invalidBatch`.
    #[cfg(feature = "sealed-transfer")] // `presign_part` is the presign client's
    #[test]
    fn a_part_without_a_multipart_operation_leaves_the_upload_id_out() {
        let base = json!({
            "account": "a", "context": "c", "ttlSeconds": 300, "sealingKey": "z1",
            "presign": {
                "prefix": "rooms/x/", "objectKey": "o", "uploadId": "U",
                "requests": [],
            },
        });
        let list = json!({ "operation": "list-parts" });
        let complete = json!({ "operation": "complete-multipart", "contentLength": 9 });
        let head = json!({ "operation": "head" });
        let abort = json!({ "operation": "abort-multipart" });

        let first = presign_part(&base, &[list.clone(), complete.clone()]);
        assert_eq!(first["presign"]["uploadId"], "U");
        assert_eq!(first["presign"]["requests"], json!([list, complete]));

        let rest = presign_part(&base, std::slice::from_ref(&head));
        assert!(rest["presign"].get("uploadId").is_none(), "{rest}");
        assert_eq!(rest["presign"]["requests"], json!([head]));
        assert_eq!(rest["presign"]["objectKey"], "o");

        let with_abort = presign_part(&base, &[head.clone(), abort]);
        assert_eq!(with_abort["presign"]["uploadId"], "U");

        // A batch that never had one gains none.
        let mut plain = base.clone();
        plain["presign"].as_object_mut().unwrap().remove("uploadId");
        let p = presign_part(&plain, &[json!({ "operation": "create-multipart" })]);
        assert!(p["presign"].get("uploadId").is_none());
        // Every part of the presign is still a valid 0.5 payload.
        serde_json::from_value::<vti_specs::external::credentials::issue::v0_5::Payload>(rest)
            .expect("conforms to issue 0.5");
    }

    /// `issue/0.3` consumer item 5: to `maxOperations` when given, else in half;
    /// a single operation that does not fit is not split further.
    #[test]
    fn a_refused_batch_splits_to_max_operations_or_in_half() {
        let d = json!({ "maxOperations": 40 });
        assert_eq!(presign_split_at(64, Some(&d)), Some(40));
        assert_eq!(presign_split_at(64, None), Some(32));
        assert_eq!(presign_split_at(64, Some(&json!({}))), Some(32));
        // A value that would not shrink the batch is not one to follow.
        assert_eq!(presign_split_at(30, Some(&d)), Some(15));
        assert_eq!(presign_split_at(3, None), Some(1));
        assert_eq!(presign_split_at(1, None), None);
        assert_eq!(presign_split_at(1, Some(&d)), None);
    }
}
