//! Key + seed management methods on [`VtaClient`].

use super::{
    CreateKeyRequest, CreateKeyResponse, GetKeySecretResponse, ImportKeyRequest, ImportKeyResponse,
    InvalidateKeyResponse, ListKeysResponse, ListSeedsResponse, RenameKeyResponse,
    RotateSeedResponse, SignResponse, VtaClient, WrappingKeyResponse,
};
use crate::error::VtaError;
use crate::keys::{KeyRecord, KeyRef, KeyType};
use crate::protocols::key_management::derive_and_sign::DeriveAndSignResultBody;
use crate::protocols::key_management::derive_and_sign_document::DeriveAndSignDocumentResultBody;
use crate::protocols::key_management::revoke::{KeySecretLeft, secrets_left};
use crate::protocols::key_management::sign::SignAlgorithm;
use crate::trust_tasks;

/// The largest page `keys/list/0.3` allows (its schema's `limit.maximum`).
/// The client checks every request against the schema before sending, so a
/// larger `limit` is refused locally; [`VtaClient::list_all_keys`] pages at
/// this size.
pub const KEYS_LIST_MAX_LIMIT: u64 = 100;

/// The most pages [`VtaClient::list_all_keys`] reads before deciding the VTA
/// is misbehaving: a cursor that never ends must not spin a client. At the
/// maximum page size this is 100,000 keys.
const KEYS_LIST_MAX_PAGES: usize = 1000;

/// `{ "keyId", "keyOwner"? }` — how every `keys/*` 0.2 request names a key.
#[cfg(feature = "client")]
fn key_body(key: KeyRef<'_>) -> serde_json::Value {
    let mut body = serde_json::json!({ "keyId": key.key_id });
    if let Some(owner) = key.owner {
        body["keyOwner"] = owner.into();
    }
    body
}

/// Refuse a `keys/sign-document` answer whose proof is not in the
/// `proofValue` base its cryptosuite fixes (`keys/sign-document/0.4` and 0.5,
/// *Conformance*: a producer **MUST** refuse one). Their schemas admit `z` and
/// `u` under every suite, so the schema check the response already passed does
/// not catch a proof in the wrong one.
#[cfg(feature = "client")]
fn check_document_proof_base(
    response: &crate::protocols::key_management::sign_document::SignDocumentResponse,
) -> Result<(), VtaError> {
    let proof = serde_json::to_value(&response.proof)
        .map_err(|e| VtaError::Protocol(format!("keys/sign-document proof: {e}")))?;
    vta_signing::di::check_proof_value_base(&proof)
        .map_err(|e| VtaError::Protocol(format!("keys/sign-document returned a proof: {e}")))
}

#[cfg(feature = "client")]
impl VtaClient {
    /// Ask each of `versions`, newest first — `keys/*` versions over
    /// `keys/_shared/0.4` (`mlkem1024`) or `0.3` (`mldsa87`) — until the VTA
    /// serves one. A VTA answers `unsupportedType` / `unsupportedVersion`
    /// before doing anything, so each later request is the first one asked
    /// again at a version it serves, not a retry of work that may have
    /// happened; and an earlier response is the current one less the new enum
    /// values, so it decodes into the same type.
    pub(crate) async fn rpc_tt_newest<T: serde::de::DeserializeOwned>(
        &self,
        versions: &[&str],
        body: serde_json::Value,
        timeout: u64,
    ) -> Result<T, VtaError> {
        let (last, newer) = versions
            .split_last()
            .ok_or_else(|| VtaError::Protocol("no trust task version to ask".into()))?;
        for version in newer {
            match self.rpc_tt(version, body.clone(), timeout).await {
                Err(VtaError::UnsupportedTaskType { .. }) => {}
                other => return other,
            }
        }
        self.rpc_tt(last, body, timeout).await
    }

    /// [`Self::rpc_tt_newest`] over `versions`, and last `before_owners`: the
    /// version of the same `keys/*` task from before keys had owners
    /// (VTI-B084), which is all that a VTA of the VTI-Fig release serves.
    ///
    /// Without `keyOwner` the two requests are the same bytes and can differ in
    /// what a bare name means. From 0.2 on (`keys/list` 0.3) it is a key of the
    /// caller's own namespace. Before, it was whichever key of the VTA had that
    /// name, which may be somebody else's. A VTA that knows owners still does so
    /// at the old version: when the caller's own namespace has no such key, it
    /// takes one stored under that name before owners, whoever owns it. The
    /// caller's access to it is checked, but it is not the key that was meant.
    /// So this client never asks the old version of a VTA that knows owners:
    ///
    /// - the old version is sent only after every newer one was answered
    ///   `unsupportedType` / `unsupportedVersion`. A VTA that serves one of them
    ///   answers it, and any answer ends the asking, a `permissionDenied` or a
    ///   `notFound` included;
    /// - nor is it sent when the refusal names a newer version as served, or
    ///   names versions without the old one;
    /// - a VTA that serves only the old version has no owners: a name belongs to
    ///   one key in the whole VTA, and the VTA checks the caller's access to
    ///   that key's context as it always did.
    ///
    /// A request that names an owner is never sent without it. It ends in
    /// [`VtaError::UnsupportedTaskType`], which says that the VTA is the older
    /// side. The old answers lack only members that are optional here
    /// ([`KeyRecord::owner`], the wrapping key's `kemKey`).
    async fn rpc_keys<T: serde::de::DeserializeOwned>(
        &self,
        versions: &[&str],
        before_owners: &str,
        body: serde_json::Value,
        timeout: u64,
    ) -> Result<T, VtaError> {
        let names_owner = body.get("keyOwner").is_some() || body.get("owner").is_some();
        let refused = match self.rpc_tt_newest(versions, body.clone(), timeout).await {
            Err(e @ VtaError::UnsupportedTaskType { .. }) if !names_owner => e,
            other => return other,
        };
        if let VtaError::UnsupportedTaskType {
            served_versions, ..
        } = &refused
        {
            let serves = |uri: &str| served_versions.iter().any(|v| v == uri);
            if versions.iter().any(|v| serves(v))
                || !(served_versions.is_empty() || serves(before_owners))
            {
                return Err(refused);
            }
        }
        self.rpc_tt(before_owners, body, timeout).await
    }

    /// Ask for a new key of `key_type` at each of `versions`, newest first,
    /// that lists the type. They are the versions over `keys/_shared/0.4`, 0.3
    /// and 0.2, in that order, and `before_owners` is the one over 0.1. A VTA
    /// that serves only versions without the type is then reported as older
    /// than this client, not the request as invalid.
    async fn rpc_new_key<T: serde::de::DeserializeOwned>(
        &self,
        key_type: &KeyType,
        versions: [&[&str]; 3],
        before_owners: &str,
        body: serde_json::Value,
    ) -> Result<T, VtaError> {
        let [shared_0_4, shared_0_3, shared_0_2] = versions;
        if key_type.listed_before_keys_shared_0_3() {
            let all = [shared_0_4, shared_0_3, shared_0_2].concat();
            self.rpc_keys(&all, before_owners, body, 30).await
        } else if key_type.listed_before_keys_shared_0_4() {
            let listed = [shared_0_4, shared_0_3].concat();
            self.rpc_tt_newest(&listed, body, 30).await
        } else {
            self.rpc_tt_newest(shared_0_4, body, 30).await
        }
    }

    // ── Key methods ─────────────────────────────────────────────────

    /// Create a key.
    ///
    /// Trust-task leg note: `spec/vta/keys/create/1.0` auto-generates the
    /// key id from the derivation path, so an explicit `req.key_id` only
    /// takes effect on the REST leg — exactly as it did on the legacy
    /// DIDComm message, which never carried `key_id` either.
    pub async fn create_key(&self, req: CreateKeyRequest) -> Result<CreateKeyResponse, VtaError> {
        // Built from the canonical body rather than a hand-rolled map: the map
        // spelled its members snake_case and carried `mnemonic` before the
        // registry had a member for it, so it was one rename away from
        // silently dropping the create-from-a-phrase path (see #884's
        // `update_acl`, the same failure with different members).
        // `internal` and `derivation_path` are forwarded, not dropped.
        //
        // `internal` was hardcoded `None` here while `CreateKeyRequest::internal`
        // was never read, so `pnm keys create --internal` printed its whole
        // non-recoverable-key warning, made the operator type "i understand this
        // key cannot be recovered", and then minted an ordinary derived key —
        // one that *is* in backups and *is* exportable. The operator was told
        // the opposite of what happened.
        //
        // `derivation_path` was `unwrap_or_default()`, sending `""` for absent.
        // The operation layer reads `""` as absent, so it worked; but the wire
        // then carried a member the caller never set, and the empty string is
        // meaningless to any other maintainer.
        let body = crate::protocols::key_management::create::CreateKeyBody {
            internal: req.internal,
            key_id: req.key_id.clone(),
            key_type: req.key_type.clone(),
            derivation_path: req.derivation_path.clone(),
            mnemonic: req.mnemonic.clone(),
            label: req.label.clone(),
            context_id: req.context_id.clone(),
        };
        // `keys/create/0.4` (`mlkem1024`), else 0.3 (`mldsa87`), else 0.2
        // from a VTA that predates both, else 0.1 from one that predates
        // owners.
        let wrapped: crate::protocols::key_management::create::CreateKeyResponseBody = self
            .rpc_new_key(
                &req.key_type,
                [
                    &[trust_tasks::TASK_KEYS_CREATE_0_4],
                    &[trust_tasks::TASK_KEYS_CREATE_0_3],
                    &[trust_tasks::TASK_KEYS_CREATE_0_2],
                ],
                trust_tasks::TASK_KEYS_CREATE_0_1,
                serde_json::to_value(&body)?,
            )
            .await?;
        let key = wrapped.key;
        Ok(CreateKeyResponse {
            origin: key.origin,
            key_id: key.key_id,
            key_type: key.key_type,
            derivation_path: key.derivation_path,
            public_key: key.public_key,
            status: key.status,
            label: key.label,
            created_at: key.created_at,
        })
    }

    /// Import an externally-created private key.
    ///
    /// `keys/import/0.3` on **every** transport, or 0.2 when the request
    /// carries `private_key_jwe` (0.3 has no JWE carrier) or the VTA does not
    /// serve 0.3. The carrier is a
    /// confidentiality decision the VTA enforces rather than a formatting one:
    /// `private_key_sealed` and `private_key_jwe` encrypt to the VTA and are
    /// accepted anywhere, while the cleartext `private_key_multibase` is
    /// accepted only where the transport is confidential end-to-end — DIDComm
    /// and TSP — and refused over REST, whose TLS terminates wherever the
    /// operator terminates it.
    ///
    /// The multibase carrier used to fork onto the legacy
    /// `key-management/1.0/import-key` message here. That was dead: the VTA has
    /// never routed that type, so the call failed with `unsupported message
    /// type` on DIDComm and was refused outright on REST. It works now.
    pub async fn import_key(&self, req: ImportKeyRequest) -> Result<ImportKeyResponse, VtaError> {
        let body = crate::protocols::key_management::import::ImportKeyBody {
            key_type: req.key_type.clone(),
            private_key_sealed: req.private_key_sealed.clone(),
            private_key_jwe: req.private_key_jwe.clone(),
            private_key_multibase: req.private_key_multibase.clone(),
            label: req.label.clone(),
            context_id: req.context_id.clone(),
        };
        let value = serde_json::to_value(&body)?;
        // `keys/import/0.3` is 0.2 without the JWE carrier (post-quantum plan
        // step 4: a JWE is sealed by a classical key agreement only). A request
        // with no JWE asks 0.3; a VTA that does not serve 0.3 yet
        // (`unsupportedType` / `unsupportedVersion`) refuses before doing
        // anything, so the same request is asked at 0.2, whose response is
        // 0.3's. A JWE request can only be 0.2, or 0.1 of a VTA that predates
        // owners. `keys/import/0.4` is 0.3 over
        // `keys/_shared/0.3` (`mldsa87`), and 0.5 over `keys/_shared/0.4`
        // (`mlkem1024`), each asked first the same way.
        let wrapped: crate::protocols::key_management::create::CreateKeyResponseBody =
            if req.private_key_jwe.is_none() {
                self.rpc_new_key(
                    &req.key_type,
                    [
                        &[trust_tasks::TASK_KEYS_IMPORT_0_5],
                        &[trust_tasks::TASK_KEYS_IMPORT_0_4],
                        &[
                            trust_tasks::TASK_KEYS_IMPORT_0_3,
                            trust_tasks::TASK_KEYS_IMPORT_0_2,
                        ],
                    ],
                    trust_tasks::TASK_KEYS_IMPORT_0_1,
                    value,
                )
                .await?
            } else {
                self.rpc_keys(
                    &[trust_tasks::TASK_KEYS_IMPORT_0_2],
                    trust_tasks::TASK_KEYS_IMPORT_0_1,
                    value,
                    30,
                )
                .await?
            };
        Ok(ImportKeyResponse {
            key_id: wrapped.key.key_id,
            key_type: wrapped.key.key_type,
            public_key: wrapped.key.public_key,
            status: wrapped.key.status,
            label: wrapped.key.label,
            origin: wrapped.key.origin,
            created_at: wrapped.key.created_at,
        })
    }

    /// `keys/list/0.2` — one page of key records. Pass the previous page's
    /// `next_cursor` as `cursor` (`None` for the first page); a page carrying
    /// no `next_cursor` is the last. `limit` is at most
    /// [`KEYS_LIST_MAX_LIMIT`]; to read every key, use [`Self::list_all_keys`].
    pub async fn list_keys(
        &self,
        cursor: Option<&str>,
        limit: u64,
        status: Option<&str>,
        context_id: Option<&str>,
    ) -> Result<ListKeysResponse, VtaError> {
        self.list_keys_of(cursor, limit, status, context_id, None)
            .await
    }

    /// `keys/list/0.3`, read to the end: every key record matching `status`
    /// and `context_id`, paged by the cursor at [`KEYS_LIST_MAX_LIMIT`]. Only
    /// an absent `nextCursor` ends it; a listing that does not end within
    /// 1000 pages is refused rather than returned partial.
    ///
    /// Use this, not one [`Self::list_keys`] call with a large `limit`, when
    /// the caller needs every key: the specification caps a page at 100.
    pub async fn list_all_keys(
        &self,
        status: Option<&str>,
        context_id: Option<&str>,
    ) -> Result<Vec<KeyRecord>, VtaError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..KEYS_LIST_MAX_PAGES {
            let page = self
                .list_keys(cursor.as_deref(), KEYS_LIST_MAX_LIMIT, status, context_id)
                .await?;
            all.extend(page.keys);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(all),
            }
        }
        Err(VtaError::Protocol(format!(
            "keys/list did not end after {KEYS_LIST_MAX_PAGES} pages; refusing to return a \
             partial list"
        )))
    }

    /// [`Self::list_keys`] narrowed to one owner's namespace — `keys/list/0.3`,
    /// whose records carry `owner`.
    pub async fn list_keys_of(
        &self,
        cursor: Option<&str>,
        limit: u64,
        status: Option<&str>,
        context_id: Option<&str>,
        owner: Option<&str>,
    ) -> Result<ListKeysResponse, VtaError> {
        // `keys/list/0.5` lists `mlkem1024` keys and 0.4 `mldsa87` keys; a VTA
        // serving only an earlier version leaves them out of its answer.
        self.rpc_keys(
            &[
                trust_tasks::TASK_KEYS_LIST_0_5,
                trust_tasks::TASK_KEYS_LIST_0_4,
                trust_tasks::TASK_KEYS_LIST_0_3,
            ],
            trust_tasks::TASK_KEYS_LIST_0_2,
            serde_json::to_value(crate::protocols::key_management::list::ListKeysBody {
                cursor: cursor.map(str::to_string),
                limit: Some(limit),
                status: status
                    .map(str::to_string)
                    .and_then(|s| serde_json::from_value(serde_json::Value::String(s)).ok()),
                context_id: context_id.map(str::to_string),
                owner: owner.map(str::to_string),
            })?,
            30,
        )
        .await
    }

    /// `keys/show/0.2`. A key this caller may not read is answered exactly as
    /// one that does not exist, so both are [`VtaError::NotFound`].
    pub async fn get_key<'a>(&self, key: impl Into<KeyRef<'a>>) -> Result<KeyRecord, VtaError> {
        let key = key.into();
        let key_id = key.key_id;
        // Canonical `keys/show/0.1` answers `{ key }`, with `key: null` for a
        // key the maintainer does not hold — a successful answer, not an error.
        // This method promises a record, so absence becomes `NotFound` here
        // rather than a decode failure the caller cannot interpret.
        let wrapped: crate::protocols::key_management::get::GetKeyResponseBody = self
            .rpc_keys(
                &[
                    trust_tasks::TASK_KEYS_SHOW_0_4,
                    trust_tasks::TASK_KEYS_SHOW_0_3,
                    trust_tasks::TASK_KEYS_SHOW_0_2,
                ],
                trust_tasks::TASK_KEYS_SHOW_0_1,
                key_body(key),
                30,
            )
            .await?;
        wrapped
            .key
            .ok_or_else(|| VtaError::NotFound(format!("no key record for `{key_id}`")))
    }

    /// Export one key's private half.
    ///
    /// `keys/export-secret/0.1`. This used to dispatch
    /// `vta/seeds/export-mnemonic/1.0`, which exported no mnemonic and no seed
    /// — a per-key secret export wearing the name of the thing it was migrated
    /// from, in the wrong family, with no published spec, and gated on **global
    /// Admin** so that wanting one key meant holding authority over every other
    /// context in the VTA. The replacement is admin of the key's own scope.
    ///
    /// The response is private key material in the clear: never log it, never
    /// cache it in a shared store, never put it in a diagnostic bundle.
    pub async fn get_key_secret<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
    ) -> Result<GetKeySecretResponse, VtaError> {
        let key = key.into();
        self.rpc_keys(
            &[
                trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4,
                trust_tasks::TASK_KEYS_EXPORT_SECRET_0_3,
                trust_tasks::TASK_KEYS_EXPORT_SECRET_0_2,
            ],
            trust_tasks::TASK_KEYS_EXPORT_SECRET_0_1,
            serde_json::to_value(crate::protocols::key_management::secret::GetKeySecretBody {
                key_id: key.key_id.to_string(),
                key_owner: key.owner.map(str::to_string),
            })?,
            30,
        )
        .await
    }

    /// Sign a payload using a VTA-managed key.
    ///
    /// Sends the base64url-encoded payload to the VTA, which derives the key,
    /// signs in memory, and returns the signature. Key material never leaves VTA.
    pub async fn sign<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        payload: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<SignResponse, VtaError> {
        use base64::Engine;
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let mut body = key_body(key.into());
        body["payload"] = payload_b64.into();
        // `keys/sign/0.3` lists `ML-DSA-87`; 0.2 does not, so an ML-DSA-87
        // request is asked at 0.3 only.
        let listed_before_0_3 = algorithm.listed_before_keys_shared_0_3();
        body["algorithm"] = serde_json::to_value(algorithm)?;
        if listed_before_0_3 {
            self.rpc_keys(
                &[
                    trust_tasks::TASK_KEYS_SIGN_0_3,
                    trust_tasks::TASK_KEYS_SIGN_0_2,
                ],
                trust_tasks::TASK_KEYS_SIGN_0_1,
                body,
                30,
            )
            .await
        } else {
            self.rpc_tt(trust_tasks::TASK_KEYS_SIGN_0_3, body, 30).await
        }
    }

    /// `keys/sign-sshsig/0.1` — an SSHSIG signature over `message_hash` (the
    /// format git verifies for SSH commit signing), made by a key that never
    /// leaves the VTA.
    ///
    /// The VTA builds the signed data from `namespace`, `hash_algorithm` and
    /// the digest — see
    /// [`signed_data`](crate::protocols::key_management::sign_sshsig::signed_data)
    /// — and returns the raw signature. The caller assembles the armoured
    /// SSHSIG blob from it and the public key it already holds, and should
    /// verify the signature over the same signed data before using it.
    ///
    /// Needs the `sign-sshsig` capability. A VTA may still accept `sign` for a
    /// transition period; grant `sign-sshsig`.
    pub async fn sign_sshsig<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        algorithm: crate::protocols::key_management::sign_sshsig::SignSshsigAlgorithm,
        namespace: &str,
        hash_algorithm: crate::protocols::key_management::sign_sshsig::SshsigHashAlgorithm,
        message_hash: &[u8],
    ) -> Result<crate::protocols::key_management::sign_sshsig::SignSshsigResponse, VtaError> {
        use crate::protocols::key_management::sign_sshsig::SignSshsigPayload;
        use base64::Engine;
        let key = key.into();
        let payload = SignSshsigPayload::builder()
            .key_id(key.key_id)
            .key_owner(
                key.owner
                    .map(str::parse)
                    .transpose()
                    .map_err(|e| VtaError::Validation(format!("keyOwner: {e}")))?,
            )
            .algorithm(algorithm)
            .namespace(namespace)
            .hash_algorithm(hash_algorithm)
            .message_hash(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(message_hash));
        let payload = SignSshsigPayload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("keys/sign-sshsig request: {e}")))?;
        self.rpc_keys(
            &[trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_2],
            trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_1,
            serde_json::to_value(payload)
                .map_err(|e| VtaError::Protocol(format!("encode keys/sign-sshsig: {e}")))?,
            30,
        )
        .await
    }

    /// `keys/sign-jws/0.1` — a compact JWS over the JSON object `payload`,
    /// with the protected `header` members given (never `alg`, `crit`, `b64`,
    /// `jwk`, `jku` or `x5u`), made by a key that never leaves the VTA.
    ///
    /// The VTA sets `alg` from the key and serialises header and payload
    /// itself (RFC 8785), so use the returned `jws` as it is — and verify it
    /// against the key's public half before relying on it.
    ///
    /// Needs the `sign-jws` capability; `sign` does not confer it.
    pub async fn sign_jws<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        header: serde_json::Map<String, serde_json::Value>,
        payload: serde_json::Map<String, serde_json::Value>,
    ) -> Result<crate::protocols::key_management::sign_jws::SignJwsResponse, VtaError> {
        use crate::protocols::key_management::sign_jws::SignJwsPayload;
        let mut body = key_body(key.into());
        body["payload"] = serde_json::Value::Object(payload);
        if !header.is_empty() {
            body["header"] = serde_json::Value::Object(header);
        }
        // Read back through the generated type, so a request the schema
        // refuses is refused here rather than by the VTA.
        let payload: SignJwsPayload = serde_json::from_value(body)
            .map_err(|e| VtaError::Validation(format!("keys/sign-jws request: {e}")))?;
        // `keys/sign-jws/0.3` signs with an ML-DSA-87 key too; the request is
        // the same at 0.2, which a VTA that predates 0.3 is asked instead.
        self.rpc_keys(
            &[
                trust_tasks::TASK_KEYS_SIGN_JWS_0_3,
                trust_tasks::TASK_KEYS_SIGN_JWS_0_2,
            ],
            trust_tasks::TASK_KEYS_SIGN_JWS_0_1,
            serde_json::to_value(payload)
                .map_err(|e| VtaError::Protocol(format!("encode keys/sign-jws: {e}")))?,
            30,
        )
        .await
    }

    /// `keys/sign-http-message/0.1` — an RFC 9421 HTTP message signature over
    /// `components` of a `message_type` message, valid for `lifetime_secs`
    /// seconds, made by a key that never leaves the VTA.
    ///
    /// Each component carries its value already canonicalised (RFC 9421
    /// §2.1, §2.2); one must be `@authority` or `@target-uri`, and a message
    /// with content should cover its `content-digest` (RFC 9530). The VTA
    /// writes `created`, `expires`, `alg` and `keyid` (the key's DID URL), so
    /// add the answer's `signature_input` and `signature` to the message as
    /// they are — and verify them first with
    /// [`crate::protocols::key_management::sign_http_message::verify`].
    /// For a label, `keyid`, nonce or tag, build the request with
    /// [`crate::protocols::key_management::sign_http_message::payload`] and
    /// send it with [`Self::sign_http_message_with`].
    ///
    /// Needs the `sign-http-message` capability; `sign` does not confer it.
    pub async fn sign_http_message<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        message_type: crate::protocols::key_management::sign_http_message::MessageType,
        components: &[crate::protocols::key_management::sign_http_message::Component],
        lifetime_secs: u64,
    ) -> Result<
        crate::protocols::key_management::sign_http_message::SignHttpMessageResponse,
        VtaError,
    > {
        let payload = crate::protocols::key_management::sign_http_message::payload(
            key.into(),
            message_type,
            components,
            lifetime_secs,
        )
        .map_err(|e| VtaError::Validation(format!("keys/sign-http-message request: {e}")))?;
        self.sign_http_message_with(payload).await
    }

    /// `keys/sign-http-message/0.1` with a request built by the caller.
    pub async fn sign_http_message_with(
        &self,
        payload: crate::protocols::key_management::sign_http_message::SignHttpMessagePayload,
    ) -> Result<
        crate::protocols::key_management::sign_http_message::SignHttpMessageResponse,
        VtaError,
    > {
        self.rpc_tt(
            trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1,
            serde_json::to_value(payload)
                .map_err(|e| VtaError::Protocol(format!("encode keys/sign-http-message: {e}")))?,
            30,
        )
        .await
    }

    /// `keys/sign-document/0.5` — a Data Integrity proof over `document` from a
    /// key that never leaves the VTA, made as the DID the document names in
    /// `issuer` or `controller`, under the suite the key decides:
    /// `eddsa-jcs-2022` (Ed25519), `mldsa44-jcs-2024` / `mldsa65-jcs-2024`
    /// (ML-DSA-44 / -65, `proofValue` base64url) or `mldsa87-jcs-2024`
    /// (ML-DSA-87). The signer may be a DID of up to 4,096 characters, so an
    /// ML-DSA-65 or -87 key's own `did:key` signs. A VTA that predates 0.5 is
    /// asked 0.4 (signer DIDs of up to 2,048 characters), then 0.3, then 0.2.
    /// `proof_purpose` is `assertionMethod` when `None`.
    ///
    /// A proof whose `proofValue` is not in the base its suite fixes is
    /// refused ([`VtaError::Protocol`]), as the specification requires of a
    /// producer.
    ///
    /// Use the returned `document` exactly as it is: the proof covers every
    /// member sent. Needs the `sign-document` capability; `sign` does not
    /// confer it.
    pub async fn sign_document<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        document: serde_json::Value,
        proof_purpose: Option<&str>,
    ) -> Result<crate::protocols::key_management::sign_document::SignDocumentResponse, VtaError>
    {
        use crate::protocols::key_management::sign_document::SignDocumentPayload;
        let mut body = key_body(key.into());
        body["document"] = document;
        if let Some(purpose) = proof_purpose {
            body["proofPurpose"] = purpose.into();
        }
        // Read back through the generated type, so a request the schema
        // refuses is refused here; sent as built, so the document is carried
        // whole.
        serde_json::from_value::<SignDocumentPayload>(body.clone())
            .map_err(|e| VtaError::Validation(format!("keys/sign-document request: {e}")))?;
        // `keys/sign-document/0.6` admits a signer DID of up to 8,192
        // characters (trust-tasks-tf #1648), 0.5 of up to 4,096, 0.4 also signs
        // with an ML-DSA-44 or -65 key (`mldsa44-jcs-2024`,
        // `mldsa65-jcs-2024`), 0.3 with an ML-DSA-87 one (`mldsa87-jcs-2024`);
        // the request is the same at each, so a VTA that predates a version is
        // asked the one before it. An earlier version's response is a 0.6 one
        // too: each only narrows what 0.6 admits.
        let response: crate::protocols::key_management::sign_document::SignDocumentResponse = self
            .rpc_keys(
                &[
                    trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6,
                    trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_5,
                    trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_4,
                    trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
                    trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2,
                ],
                trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1,
                body,
                30,
            )
            .await?;
        check_document_proof_base(&response)?;
        Ok(response)
    }

    /// `keys/sign-csr/0.1` — a PKCS#10 certificate signing request (PEM) for a
    /// key that never leaves the VTA, naming `subject` (in encoded order:
    /// element 0 is the first RDN, conventionally `C`) and, optionally,
    /// subject alternative names.
    ///
    /// The VTA builds the request from these and the key's own public key.
    /// Check that `publicKey` in the answer is the key you meant to certify
    /// before submitting the request to a CA.
    ///
    /// Needs the `sign-csr` capability; `sign` does not confer it.
    pub async fn sign_csr<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        subject: Vec<crate::protocols::key_management::sign_csr::SignCsrRdnAttribute>,
        subject_alt_names: Option<
            crate::protocols::key_management::sign_csr::SignCsrSubjectAltNames,
        >,
    ) -> Result<crate::protocols::key_management::sign_csr::SignCsrResponse, VtaError> {
        use crate::protocols::key_management::sign_csr::SignCsrPayload;
        let key = key.into();
        let payload = SignCsrPayload::builder()
            .key_id(key.key_id)
            .key_owner(
                key.owner
                    .map(str::parse)
                    .transpose()
                    .map_err(|e| VtaError::Validation(format!("keyOwner: {e}")))?,
            )
            .subject(subject)
            .subject_alt_names(subject_alt_names);
        let payload = SignCsrPayload::try_from(payload)
            .map_err(|e| VtaError::Validation(format!("keys/sign-csr request: {e}")))?;
        self.rpc_keys(
            &[trust_tasks::TASK_KEYS_SIGN_CSR_0_2],
            trust_tasks::TASK_KEYS_SIGN_CSR_0_1,
            serde_json::to_value(payload)
                .map_err(|e| VtaError::Protocol(format!("encode keys/sign-csr: {e}")))?,
            30,
        )
        .await
    }

    /// Ephemerally derive a key at `derivation_path` and sign `payload` —
    /// **without persisting a key record**. Super-admin only, and the path must
    /// lie inside `m/26'/9'` (the VTA's delegated-identity subtree). Returns the
    /// derived public key + signature.
    ///
    /// The signature is over
    /// [`opaque_signing_input`](crate::protocols::key_management::sign::opaque_signing_input)
    /// of `payload`, so verify it over that. Use
    /// [`derive_and_sign_document`](Self::derive_and_sign_document) to sign a
    /// document.
    ///
    /// This is how a client (e.g. a fleet manager whose fleet seed *is* this
    /// VTA's seed) acts as a derived child identity — e.g. a per-VTA super-admin
    /// at `m/26'/9'/<idx>'` — so the seed never leaves the VTA. REST:
    /// `POST /keys/derive-and-sign`; DIDComm: the `keys/derive-and-sign/1.0`
    /// trust task.
    pub async fn derive_and_sign(
        &self,
        key_type: KeyType,
        derivation_path: &str,
        payload: &[u8],
        algorithm: SignAlgorithm,
    ) -> Result<DeriveAndSignResultBody, VtaError> {
        use base64::Engine;
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let body = serde_json::json!({
            "keyType": serde_json::to_value(&key_type)?,
            "derivationPath": derivation_path,
            "payload": payload_b64,
            "algorithm": algorithm,
        });
        self.rpc_tt(trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_0_1, body.clone(), 30)
            .await
    }

    /// Derive a key at `derivation_path` and attach an `eddsa-jcs-2022`
    /// Data-Integrity proof to `document`, signed **as the derived key** —
    /// persisting no key record. Super-admin only, inside `m/26'/9'`. Returns
    /// the signer `did:key` + the signed document. This is how a fleet manager has its fleet VTA sign an
    /// auth document as a per-VTA super-admin without the seed leaving the VTA.
    pub async fn derive_and_sign_document(
        &self,
        key_type: KeyType,
        derivation_path: &str,
        document: serde_json::Value,
        proof_purpose: Option<&str>,
    ) -> Result<DeriveAndSignDocumentResultBody, VtaError> {
        // Built from the canonical body, not a hand-rolled map. The map spelled
        // `proofPurpose` unconditionally, so an unset purpose went on the wire
        // as `null` and `keys/derive-and-sign-document/0.1` — which types it
        // `"string"` — rejected the request. Omitting the member is what
        // selects the `assertionMethod` default, so the *documented* way to
        // call this was the one that could not work. Same defect as #919's
        // `keys/create`, and the same fix: let the body struct's
        // `skip_serializing_if` decide what reaches the wire.
        let body = serde_json::to_value(
            crate::protocols::key_management::derive_and_sign_document::DeriveAndSignDocumentBody {
                key_type,
                derivation_path: derivation_path.to_string(),
                document,
                proof_purpose: proof_purpose.map(str::to_string),
            },
        )?;
        self.rpc_tt(
            trust_tasks::TASK_KEYS_DERIVE_AND_SIGN_DOCUMENT_0_1,
            body.clone(),
            30,
        )
        .await
    }

    pub async fn invalidate_key<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
    ) -> Result<InvalidateKeyResponse, VtaError> {
        self.invalidate_key_with_reason(key, None).await
    }

    /// [`Self::invalidate_key`] with the `reason` member of `keys/revoke/0.1`.
    pub async fn invalidate_key_with_reason<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        reason: Option<&str>,
    ) -> Result<InvalidateKeyResponse, VtaError> {
        let mut body = key_body(key.into());
        if let Some(r) = reason {
            body["reason"] = serde_json::Value::String(r.to_string());
        }
        self.rpc_keys(
            &[trust_tasks::TASK_KEYS_REVOKE_0_2],
            trust_tasks::TASK_KEYS_REVOKE_0_1,
            body,
            30,
        )
        .await
    }

    /// [`Self::invalidate_key_with_reason`], with the VTA's word on a stored
    /// secret it did not destroy: the key is revoked and the secret may still
    /// be there. Show it to whoever revoked the key.
    pub async fn invalidate_key_reporting<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        reason: Option<&str>,
    ) -> Result<(InvalidateKeyResponse, Vec<KeySecretLeft>), VtaError> {
        let mut body = key_body(key.into());
        if let Some(r) = reason {
            body["reason"] = serde_json::Value::String(r.to_string());
        }
        let mut reply: serde_json::Value = self
            .rpc_keys(
                &[trust_tasks::TASK_KEYS_REVOKE_0_2],
                trust_tasks::TASK_KEYS_REVOKE_0_1,
                body,
                30,
            )
            .await?;
        let left = secrets_left(&reply["ext"].take());
        let key = serde_json::from_value(reply)
            .map_err(|e| VtaError::Protocol(format!("revoke response decode: {e}")))?;
        Ok((key, left))
    }

    pub async fn rename_key<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        new_key_id: &str,
    ) -> Result<RenameKeyResponse, VtaError> {
        let mut body = key_body(key.into());
        body["newKeyId"] = new_key_id.into();
        self.rpc_keys(
            &[trust_tasks::TASK_KEYS_RENAME_0_2],
            trust_tasks::TASK_KEYS_RENAME_0_1,
            body,
            30,
        )
        .await
    }

    /// Set whether a key's private half may be released.
    ///
    /// `exportable` is the state the key should be in afterwards, **not a
    /// delta**, so a retry of a lost `false` lands on `false` rather than
    /// toggling back. There is deliberately no toggle form.
    ///
    /// The two directions do not cost the same. Imposing the restriction needs
    /// admin of the key's context; lifting it needs strictly more — super-admin
    /// or a live step-up. A restriction the party who imposed it can lift
    /// unilaterally protects against accident but not against a compromised
    /// caller holding that party's credentials, which is the case it exists for.
    pub async fn set_key_exportability<'a>(
        &self,
        key: impl Into<KeyRef<'a>>,
        exportable: bool,
    ) -> Result<
        crate::protocols::key_management::set_exportability::SetKeyExportabilityResultBody,
        VtaError,
    > {
        let mut body = key_body(key.into());
        body["exportable"] = exportable.into();
        self.rpc_keys(
            &[
                trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4,
                trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_3,
                trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_2,
            ],
            trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_1,
            body,
            30,
        )
        .await
    }

    // ── Import key methods ──────────────────────────────────────────

    /// A fresh, single-use wrapping key to seal a private key to before
    /// [`import_key`](Self::import_key) — `keys/import-wrapping-key/0.2`.
    ///
    /// The key is an Ed25519 `did:key` plus, from a VTA that seals v2, an
    /// X-Wing `kemKey`: seal under the post-quantum v2 to `kemKey` when it is
    /// present, otherwise to the `did:key`'s X25519 counterpart
    /// ([`crate::sealed_transfer::Recipient::for_published_key`] chooses),
    /// before `expiresAt`, and use it once. Reachable over every transport, though a
    /// DIDComm or TSP client does not need it: those carry the cleartext
    /// `privateKeyMultibase` end-to-end encrypted.
    ///
    /// **The reply's proof is always verified, and must be the VTA's.** This
    /// task exists for transports with an intermediary that sees plaintext, and
    /// that intermediary could hand back a key of its own and read whatever is
    /// sealed to it. So a client with no identity to verify against is refused
    /// here, and the unsigned-reply staging control
    /// ([`trusting_unsigned_replies`](Self::trusting_unsigned_replies)) does not
    /// apply to this task.
    pub async fn get_wrapping_key(&self) -> Result<WrappingKeyResponse, VtaError> {
        #[cfg(feature = "test-loopback")]
        let loopback = self.loopback.is_some();
        #[cfg(not(feature = "test-loopback"))]
        let loopback = false;
        if self.identity.is_none() && !loopback {
            return Err(VtaError::Protocol(
                "a wrapping key cannot be used unverified, and this client has no VTA DID to \
                 verify the reply against — build the client with an identity"
                    .into(),
            ));
        }
        // 0.3 (`mlKem1024Key`), else 0.2 from a VTA that predates it: the
        // request is the same empty object, and 0.2's answer is 0.3's without
        // the member, so one response type reads both.
        self.rpc_keys(
            &[
                trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_3,
                trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_2,
            ],
            trust_tasks::TASK_KEYS_IMPORT_WRAPPING_KEY_0_1,
            serde_json::json!({}),
            30,
        )
        .await
    }

    // ── Seed methods ────────────────────────────────────────────────

    pub async fn list_seeds(&self) -> Result<ListSeedsResponse, VtaError> {
        self.rpc_tt(trust_tasks::TASK_SEEDS_LIST_1_0, serde_json::json!({}), 30)
            .await
    }

    /// Refused here, and nothing is sent, whatever the VTA's version
    /// (`SEED_ROTATION_REFUSED`): an earlier VTA would carry it out and not
    /// start again.
    pub async fn rotate_seed(
        &self,
        mnemonic: Option<String>,
    ) -> Result<RotateSeedResponse, VtaError> {
        let _ = mnemonic;
        Err(VtaError::Conflict(
            crate::protocols::seed_management::rotate::SEED_ROTATION_REFUSED.into(),
        ))
    }
}

#[cfg(all(test, feature = "test-loopback", feature = "client"))]
mod exportability_tests {
    use crate::client::loopback::RecordingSink;
    use std::sync::Arc;

    /// The producer side of `keys/set-exportability`: the URI it dispatches and
    /// the body it builds.
    ///
    /// Worth pinning because this method is the only way an operator can reach
    /// the task — the VTA served it for a release with no client and no CLI, so
    /// nothing would have noticed a wrong URI here.
    #[tokio::test]
    async fn it_sends_the_state_absolutely_under_the_right_uri() {
        let sink = Arc::new(RecordingSink::new());
        let client = crate::client::VtaClient::loopback(sink.clone());

        // The response will not deserialize from `null`; the request was
        // captured before that, which is what this test is asking about.
        let _ = client.set_key_exportability("app-signing-key", false).await;

        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4);
        assert_eq!(payload["keyId"], "app-signing-key");
        assert_eq!(
            payload["exportable"], false,
            "a boolean, not a string: `\"false\"` is truthy in several languages \
             and would invert the request"
        );
        assert!(
            payload.get("toggle").is_none(),
            "the state is absolute — a toggle would make a retried request undo itself"
        );
    }

    /// #2583: the operator's reason reaches `keys/revoke/0.1`, and
    /// `acl/revoke/0.3` for an entry deletion, so the audit row can carry it.
    #[tokio::test]
    async fn a_revocation_carries_its_reason() {
        let sink = Arc::new(RecordingSink::new());
        let client = crate::client::VtaClient::loopback(sink.clone());

        let _ = client
            .invalidate_key_with_reason("k1", Some("leaked in a log"))
            .await;
        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_KEYS_REVOKE_0_2);
        assert_eq!(payload["keyId"], "k1");
        assert_eq!(payload["reason"], "leaked in a log");

        let _ = client.invalidate_key("k2").await;
        let (_, payload) = sink.recorded().pop().expect("dispatched");
        assert!(payload.get("reason").is_none(), "{payload}");

        let _ = client
            .delete_acl_with_reason("did:key:z6Mk", Some("left the team"))
            .await;
        let (uri, payload) = sink.recorded().pop().expect("dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_ACL_REVOKE_0_3);
        assert_eq!(payload["subject"], "did:key:z6Mk");
        assert_eq!(payload["reason"], "left the team");
    }

    /// The other direction reaches the same task. It is the one the VTA gates
    /// harder, and a client that spelled it differently would fail at the far
    /// end rather than here.
    #[tokio::test]
    async fn releasing_uses_the_same_task() {
        let sink = Arc::new(RecordingSink::new());
        let client = crate::client::VtaClient::loopback(sink.clone());

        let _ = client.set_key_exportability("app-signing-key", true).await;

        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4);
        assert_eq!(payload["exportable"], true);
    }
}

#[cfg(test)]
mod list_limit_tests {
    /// [`super::KEYS_LIST_MAX_LIMIT`] is the pinned `keys/list/0.3` schema's
    /// own maximum: a page size above it is refused before anything is sent
    /// (`pnm contexts reprovision` asked for 10000 and never reached the VTA).
    #[test]
    fn the_page_size_is_the_specification_maximum() {
        let schema = vti_specs::schema_index::schema_for(crate::trust_tasks::TASK_KEYS_LIST_0_3)
            .expect("keys/list/0.3 is pinned");
        let schema: serde_json::Value = serde_json::from_str(schema).unwrap();
        let max = schema
            .pointer("/properties/limit/maximum")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| panic!("no limit maximum in {schema}"));
        assert_eq!(super::KEYS_LIST_MAX_LIMIT, max);
    }
}
