//! Client surface for the `git-ns/*` Trust Tasks — a community's governance of
//! the forge repositories it has bound.
//!
//! # Two kinds of call
//!
//! **Changes are signed Trust Tasks.** A grant, a revoke, a bind or an
//! adoption is authorized by the *signer's* git rights, which the VTC reads
//! from its own records when the document arrives — not by a bearer token. So
//! these methods take a [`HolderKey`] rather than the client's own key. A community
//! administrator's session does not stand in for a git right: an administrator
//! who holds none grants nothing.
//!
//! They go the way every Trust Task this client sends goes: over the DIDComm
//! or TSP session when the client holds one ([`VtcClient::connect_tsp`],
//! [`VtcClient::connect_didcomm`]), otherwise signed with the key and posted to
//! `POST {base}/trust-tasks`. The document is the same on every transport —
//! signed, addressed to the community, and bound to its sender: over a session
//! the VTC takes it only when its proof, its `issuer` and the envelope's
//! sender are one DID, so the key must be the session's own identity, and a
//! call whose key names another DID is refused here before anything is sent.
//! A refusal reads the same either way — [`task_error`] and
//! [`step_up_request`] recover its code and details from the
//! `trust-task-error` document whichever transport carried it.
//!
//! **Reads are signed Trust Tasks too**, and go the same way: a member's
//! `git-ns/view`, and the administrator's reads — `git-ns/view/0.7` with
//! `scope: administrator` or `breakGlass: true`, `git-ns/namespace/list/0.3`
//! and `git-ns/repo/list/0.3` — which the VTC answers to a namespace's
//! administrators only, from the signer's standing, never from a bearer token.
//!
//! Every task is sent at its current version. A task trust-tasks-tf #1544
//! gave a new version (DIDs of up to 4,096 characters, `git-ns/_shared/0.7`)
//! falls back to the version before it for a community that answers the
//! current one `unsupportedType` ([`superseded_by`]); a document signed ahead
//! with [`VtcClient::git_ns_sign`] is sent at the version it was signed at.
//!
//! The payload and response types are the specification's own, generated
//! into `vti_specs::git_ns` and re-exported here as [`specs`].

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{HolderKey, VtcClient, VtcError};

/// The generated `git-ns/*` wire types.
pub use vti_specs::git_ns as specs;

use specs::account::{
    link::v0_1 as link, link_status::v0_1 as link_status, unlink::v0_1 as unlink,
};
use specs::drift::resolve::v0_5 as drift_resolve;
use specs::namespace::{
    bind::v0_2 as bind, list::v0_3 as namespace_list, reseat::v0_5 as reseat,
    unbind::v0_1 as unbind,
};

/// `git-ns/namespace/reseat/0.5`, the only reseat version the VTC serves.
pub const RESEAT_TYPE_URI: &str = <reseat::Payload as trust_tasks_rs::Payload>::TYPE_URI;
use specs::repo::{
    adopt::v0_4 as adopt, archive::v0_4 as archive, create::v0_5 as create,
    list::v0_3 as repo_list, transfer::v0_4 as transfer,
};
use specs::right::{
    break_glass::v0_3 as break_glass, grant::v0_5 as grant, ratify::v0_3 as ratify,
    revoke::v0_5 as revoke,
};
use specs::roles::reproject::v0_2 as reproject;
use specs::view::v0_7 as view;

/// `git-ns/view/0.7`'s type URI: a member's view, or with `scope:
/// administrator` the administrator's.
pub const GIT_NS_VIEW_TYPE: &str = <view::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `git-ns/namespace/list/0.3`: the namespaces the signer administers.
pub const GIT_NS_NAMESPACE_LIST_TYPE: &str =
    <namespace_list::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `git-ns/repo/list/0.3`: the repositories in the namespaces the signer
/// administers.
pub const GIT_NS_REPO_LIST_TYPE: &str = <repo_list::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The version a current `git-ns/*` Type URI superseded, for a community
/// that does not serve the current one yet: trust-tasks-tf #1544 gave every
/// task whose wire carries a DID a version over `git-ns/_shared/0.7`, whose
/// DIDs admit 4,096 characters (an ML-DSA-65 or -87 `did:key`).
pub fn superseded_by(type_uri: &str) -> Option<&'static str> {
    const OLDER: [(&str, &str); 19] = [
        (
            "https://trusttasks.org/spec/git-ns/namespace/list/0.3",
            "https://trusttasks.org/spec/git-ns/namespace/list/0.2",
        ),
        (
            "https://trusttasks.org/spec/git-ns/repo/list/0.3",
            "https://trusttasks.org/spec/git-ns/repo/list/0.2",
        ),
        (
            "https://trusttasks.org/spec/git-ns/account/list/0.3",
            "https://trusttasks.org/spec/git-ns/account/list/0.2",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/break-glass/0.3",
            "https://trusttasks.org/spec/git-ns/right/break-glass/0.2",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/ratify/0.3",
            "https://trusttasks.org/spec/git-ns/right/ratify/0.2",
        ),
        (
            "https://trusttasks.org/spec/git-ns/repo/adopt/0.4",
            "https://trusttasks.org/spec/git-ns/repo/adopt/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/repo/transfer/0.4",
            "https://trusttasks.org/spec/git-ns/repo/transfer/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/repo/archive/0.4",
            "https://trusttasks.org/spec/git-ns/repo/archive/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/list/0.4",
            "https://trusttasks.org/spec/git-ns/right/list/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/issued-by-departed/0.4",
            "https://trusttasks.org/spec/git-ns/right/issued-by-departed/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/projection/show/0.4",
            "https://trusttasks.org/spec/git-ns/projection/show/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/activity/list/0.4",
            "https://trusttasks.org/spec/git-ns/activity/list/0.3",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/grant/0.5",
            "https://trusttasks.org/spec/git-ns/right/grant/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/right/revoke/0.5",
            "https://trusttasks.org/spec/git-ns/right/revoke/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/repo/create/0.5",
            "https://trusttasks.org/spec/git-ns/repo/create/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/drift/resolve/0.5",
            "https://trusttasks.org/spec/git-ns/drift/resolve/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/namespace/reseat/0.5",
            "https://trusttasks.org/spec/git-ns/namespace/reseat/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/bridge/job/list/0.5",
            "https://trusttasks.org/spec/git-ns/bridge/job/list/0.4",
        ),
        (
            "https://trusttasks.org/spec/git-ns/view/0.7",
            "https://trusttasks.org/spec/git-ns/view/0.6",
        ),
    ];
    OLDER
        .iter()
        .find(|(current, _)| *current == type_uri)
        .map(|(_, older)| *older)
}

impl VtcClient {
    /// Sign one `git-ns/*` document as `key` and send it; returns the
    /// response document's payload.
    ///
    /// Over the client's session when it holds one — `key` must then be the
    /// session's identity — otherwise signed with `key` and posted to the
    /// document endpoint.
    ///
    /// A refusal carries the `trust-task-error` document — as
    /// [`VtcError::Refused`] over a session, as [`VtcError::Http`]'s body over
    /// HTTPS — so a caller can read its `code`, the specification's
    /// (`git-ns:lastOwner`, `git-ns:escalation`, …), with [`task_error`].
    ///
    /// A community that refuses `type_uri` as `unsupportedType` and served the
    /// version before it ([`superseded_by`]) is asked again at that version,
    /// and its answer read as `type_uri`'s — every such answer is one the
    /// current version admits. A request the older version cannot carry (a
    /// DID longer than 2,048 characters) is then refused by the community as
    /// `malformedRequest`.
    pub async fn git_ns_task<P: Serialize, R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: &P,
        key: &HolderKey,
    ) -> Result<R, VtcError> {
        let err = match self.git_ns_task_at::<P, R>(type_uri, payload, key).await {
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        let Some(older) = superseded_by(type_uri) else {
            return Err(err);
        };
        if task_error(&err).is_none_or(|(code, _)| code != "unsupportedType") {
            return Err(err);
        }
        let answer: Value = self.git_ns_task_at(older, payload, key).await?;
        serde_json::from_value(answer).map_err(|e| VtcError::Http {
            status: 200,
            body: format!("{older} response does not fit {type_uri}'s schema: {e}"),
        })
    }

    /// [`Self::git_ns_task`] at `type_uri` alone.
    async fn git_ns_task_at<P: Serialize, R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: &P,
        key: &HolderKey,
    ) -> Result<R, VtcError> {
        #[cfg(feature = "didcomm")]
        if self.documents.is_some() {
            let payload = serde_json::to_value(payload)
                .map_err(|e| VtcError::Url(format!("serialise {type_uri} payload: {e}")))?;
            return self
                .git_ns_over_session(type_uri, payload, key.holder_did())
                .await;
        }
        let doc = self.git_ns_sign(type_uri, payload, key).await?;
        self.git_ns_post_signed(type_uri, &doc, false).await
    }

    /// Sign one `git-ns/*` document as `key`, without sending it — for a task
    /// that may be refused for want of an operation-bound step-up, where the
    /// same operation must be sent again once the gesture is recorded (the
    /// gesture is bound to the payload's digest; a re-signed document has a
    /// new `id` and `issuedAt`, but the same payload, so either works —
    /// sending the same one over HTTPS keeps the audit trail to one document).
    pub async fn git_ns_sign<P: Serialize>(
        &self,
        type_uri: &str,
        payload: &P,
        key: &HolderKey,
    ) -> Result<String, VtcError> {
        let payload = serde_json::to_value(payload)
            .map_err(|e| VtcError::Url(format!("serialise {type_uri} payload: {e}")))?;
        vta_sdk::trust_task_sign::build_signed_with(type_uri, payload, key, &self.vtc_did)
            .await
            .map_err(|e| VtcError::Signing(e.to_string()))
    }

    /// Send a document [`Self::git_ns_sign`] produced; returns the response
    /// document's payload.
    ///
    /// Over HTTPS the document is posted as it stands. Over a session its
    /// payload goes in the document the session signs — the same DID, which
    /// must be the one `doc` names as `issuer`, addressed to the same
    /// community, so it is the same operation with the same payload digest.
    pub async fn git_ns_send_signed<R: DeserializeOwned>(
        &self,
        type_uri: &str,
        doc: &str,
    ) -> Result<R, VtcError> {
        #[cfg(feature = "didcomm")]
        if self.documents.is_some() {
            let parsed: Value = serde_json::from_str(doc)
                .map_err(|e| VtcError::InvalidPayload(format!("not a Trust Task document: {e}")))?;
            let member = |name: &str| parsed.get(name).and_then(Value::as_str);
            if member("type") != Some(type_uri) {
                return Err(VtcError::InvalidPayload(format!(
                    "the document is not a {type_uri} document"
                )));
            }
            if member("recipient") != Some(self.vtc_did.as_str()) {
                return Err(VtcError::InvalidPayload(format!(
                    "the document is not addressed to {}",
                    self.vtc_did
                )));
            }
            let issuer = member("issuer")
                .ok_or_else(|| VtcError::InvalidPayload("the document names no issuer".into()))?
                .to_string();
            let payload = parsed.get("payload").cloned().unwrap_or(Value::Null);
            return self.git_ns_over_session(type_uri, payload, &issuer).await;
        }
        self.git_ns_post_signed(type_uri, doc, false).await
    }

    /// [`Self::git_ns_send_signed`] for an answer the caller will act on as the
    /// community's own — a key to seal to. Over a session the transport
    /// authenticates the community; over HTTPS, where TLS ends wherever the
    /// operator ends it, the reply's proof must verify as [`Self::vtc_did`]'s,
    /// or the answer is refused.
    pub async fn git_ns_send_signed_authenticated<R: DeserializeOwned>(
        &self,
        type_uri: &str,
        doc: &str,
    ) -> Result<R, VtcError> {
        #[cfg(feature = "didcomm")]
        if self.documents.is_some() {
            return self.git_ns_send_signed(type_uri, doc).await;
        }
        self.git_ns_post_signed(type_uri, doc, true).await
    }

    /// One `git-ns/*` task over the client's session, attributed to
    /// `signer_did`.
    ///
    /// The session signs the document as its own DID and the VTC binds that
    /// proof to the envelope's sender, so a task meant to be signed as any
    /// other DID cannot go this way: it is refused here, before anything is
    /// sent, rather than arrive attributed to the wrong member.
    #[cfg(feature = "didcomm")]
    async fn git_ns_over_session<R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: Value,
        signer_did: &str,
    ) -> Result<R, VtcError> {
        let (Some(documents), Some(session_did)) = (&self.documents, &self.session_did) else {
            return Err(VtcError::Session("this client holds no session".into()));
        };
        let base = |d: &str| d.split('#').next().unwrap_or(d).to_string();
        if base(signer_did) != base(session_did) {
            return Err(VtcError::Signing(format!(
                "{type_uri} is to be signed as {signer_did}, but this client's session is                  {session_did}; over a session the VTC accepts a document only from the DID                  that signed it"
            )));
        }
        let reply = documents
            .dispatch_trust_task_document(type_uri, payload, crate::SESSION_TIMEOUT_SECS)
            .await
            .map_err(|e| VtcError::Session(e.to_string()))?;
        let refused = reply
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with("https://trusttasks.org/spec/trust-task-error/"));
        if refused {
            return Err(VtcError::Refused {
                document: reply.to_string(),
            });
        }
        let payload = reply.get("payload").cloned().unwrap_or(Value::Null);
        serde_json::from_value(payload).map_err(|e| VtcError::Http {
            status: 200,
            body: format!("{type_uri} response does not fit its schema: {e}"),
        })
    }

    /// POST a signed `git-ns/*` document to the document endpoint.
    async fn git_ns_post_signed<R: DeserializeOwned>(
        &self,
        type_uri: &str,
        doc: &str,
        verify_reply: bool,
    ) -> Result<R, VtcError> {
        let doc = doc.to_string();
        if self.base_url.is_empty() {
            return Err(VtcError::NoRestTransport("a git-ns task"));
        }
        let resp = self
            .http
            .post(format!("{}/trust-tasks", self.base_url))
            .header("content-type", "application/json")
            .body(doc)
            .send()
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if verify_reply && (200..300).contains(&status) {
            self.verify_reply_is_ours(&text).await?;
        }
        let doc: trust_tasks_rs::TrustTask<Value> =
            serde_json::from_str(&text).map_err(|e| VtcError::Http {
                status,
                body: format!("not a Trust Task document ({e}): {text}"),
            })?;
        if doc.type_uri.slug() == "trust-task-error" || !(200..300).contains(&status) {
            return Err(VtcError::Http { status, body: text });
        }
        serde_json::from_value(doc.payload).map_err(|e| VtcError::Http {
            status,
            body: format!("{type_uri} response does not fit its schema: {e}"),
        })
    }

    /// The reply `text` carries a proof that verifies, over the document as
    /// received, as this community's DID.
    async fn verify_reply_is_ours(&self, text: &str) -> Result<(), VtcError> {
        let received: Value = serde_json::from_str(text)
            .map_err(|e| VtcError::InvalidPayload(format!("not a Trust Task document: {e}")))?;
        let resolver = vta_sdk::resolver::shared_did_resolver_from_env().await.ok();
        let vm = vta_sdk::trust_task_proof::TrustTaskVmResolver::from_optional(resolver);
        let signer = vta_sdk::trust_task_proof::verify_trust_task_proof_value(&received, &vm)
            .await
            .map_err(|e| {
                VtcError::InvalidPayload(format!(
                    "the answer from {} is unsigned or its proof does not verify ({e}); it is \
                     not believed",
                    self.vtc_did
                ))
            })?;
        if signer != self.vtc_did {
            return Err(VtcError::InvalidPayload(format!(
                "the answer claiming to come from {} is signed by {signer}",
                self.vtc_did
            )));
        }
        Ok(())
    }

    /// `git-ns/namespace/bind/0.2`. `mode` is `bridge` or `manual`.
    pub async fn git_ns_bind(
        &self,
        forge: &str,
        owner: &str,
        mode: &str,
        key: &HolderKey,
    ) -> Result<bind::Response, VtcError> {
        let payload = serde_json::json!({ "forge": forge, "owner": owner, "mode": mode });
        self.git_ns_task(
            <bind::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/namespace/unbind/0.1`.
    pub async fn git_ns_unbind(
        &self,
        namespace: &str,
        key: &HolderKey,
    ) -> Result<unbind::Response, VtcError> {
        let payload = serde_json::json!({ "namespace": namespace });
        self.git_ns_task(
            <unbind::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/repo/create/0.5`.
    pub async fn git_ns_create_repo(
        &self,
        payload: &create::Payload,
        key: &HolderKey,
    ) -> Result<create::Response, VtcError> {
        self.git_ns_task(
            <create::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            payload,
            key,
        )
        .await
    }

    /// `git-ns/repo/adopt/0.4` — a nested repository path
    /// (`gitlab.com/acme/platform/tools/cli`) included.
    pub async fn git_ns_adopt(
        &self,
        resource: &str,
        owners: &[String],
        key: &HolderKey,
    ) -> Result<adopt::Response, VtcError> {
        let payload = serde_json::json!({ "resource": resource, "owners": owners });
        self.git_ns_task(
            <adopt::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/repo/transfer/0.4` — hand `key`'s ownership of `resource` to
    /// `to`.
    pub async fn git_ns_transfer(
        &self,
        resource: &str,
        to: &str,
        key: &HolderKey,
    ) -> Result<transfer::Response, VtcError> {
        let payload = serde_json::json!({ "resource": resource, "to": to });
        self.git_ns_task(
            <transfer::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/repo/archive/0.4`.
    pub async fn git_ns_archive(
        &self,
        resource: &str,
        key: &HolderKey,
    ) -> Result<archive::Response, VtcError> {
        let payload = serde_json::json!({ "resource": resource });
        self.git_ns_task(
            <archive::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/right/grant/0.5` — separation of duties: an elevated right
    /// (`git.ns.admin`, `git.repo.create`, `git.repo.own`) is refused
    /// `git-ns:selfGrantNotAllowed` when the subject is the signer.
    pub async fn git_ns_grant(
        &self,
        payload: &grant::Payload,
        key: &HolderKey,
    ) -> Result<grant::Response, VtcError> {
        self.git_ns_task(
            <grant::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            payload,
            key,
        )
        .await
    }

    /// `git-ns/right/revoke/0.5`.
    pub async fn git_ns_revoke(
        &self,
        payload: &revoke::Payload,
        key: &HolderKey,
    ) -> Result<revoke::Response, VtcError> {
        self.git_ns_task(
            <revoke::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            payload,
            key,
        )
        .await
    }

    /// `git-ns/right/ratify/0.3` — ratify another member's break-glass.
    pub async fn git_ns_ratify(
        &self,
        payload: &ratify::Payload,
        key: &HolderKey,
    ) -> Result<ratify::Response, VtcError> {
        self.git_ns_task(
            <ratify::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            payload,
            key,
        )
        .await
    }

    /// `git-ns/view/0.7` — what `key`'s DID may see as a member: the
    /// namespaces and repositories within `resource`, the records it holds or
    /// governs (each with its `breakGlass`), every unratified break-glass
    /// record it administers, and its own linked forge accounts. With
    /// `administrator`, every record and reason in the namespaces it
    /// administers (`git-ns/view:notAdministrator` when it administers none
    /// there); with `break_glass`, only break-glass records (ratified ones
    /// included).
    pub async fn git_ns_view(
        &self,
        resource: Option<&str>,
        administrator: bool,
        break_glass: bool,
        key: &HolderKey,
    ) -> Result<view::Response, VtcError> {
        let mut payload = serde_json::Map::new();
        if let Some(r) = resource {
            payload.insert("resource".into(), r.into());
        }
        if administrator {
            payload.insert("scope".into(), "administrator".into());
        }
        if break_glass {
            payload.insert("breakGlass".into(), true.into());
        }
        self.git_ns_task(GIT_NS_VIEW_TYPE, &Value::Object(payload), key)
            .await
    }

    /// `git-ns/namespace/list/0.3` — the namespaces `key`'s DID administers,
    /// or only `namespace`, with admins, bridge, role map and forge status.
    pub async fn git_ns_namespace_list(
        &self,
        namespace: Option<&str>,
        key: &HolderKey,
    ) -> Result<Value, VtcError> {
        let payload = match namespace {
            Some(n) => serde_json::json!({ "namespace": n }),
            None => serde_json::json!({}),
        };
        self.git_ns_task(GIT_NS_NAMESPACE_LIST_TYPE, &payload, key)
            .await
    }

    /// `git-ns/repo/list/0.3` — the repositories in the namespaces `key`'s DID
    /// administers, or in `namespace` only, with owners, right counts,
    /// bootstrap, sync and the bridge's report.
    pub async fn git_ns_repo_list(
        &self,
        namespace: Option<&str>,
        key: &HolderKey,
    ) -> Result<Value, VtcError> {
        let payload = match namespace {
            Some(n) => serde_json::json!({ "namespace": n }),
            None => serde_json::json!({}),
        };
        self.git_ns_task(GIT_NS_REPO_LIST_TYPE, &payload, key).await
    }

    /// `git-ns/drift/resolve/0.5` — adopt or revert one reported drift item.
    /// An adopt names the member who receives the right (`subject`); the VTC
    /// adopts nothing unless the account is still linked to exactly them.
    pub async fn git_ns_drift_resolve(
        &self,
        payload: &drift_resolve::Payload,
        key: &HolderKey,
    ) -> Result<drift_resolve::Response, VtcError> {
        self.git_ns_task(GIT_NS_DRIFT_RESOLVE_TYPE, payload, key)
            .await
    }

    /// `git-ns/namespace/reseat/0.5` — a community administrator restores an
    /// admin to a headless namespace.
    pub async fn git_ns_reseat(
        &self,
        namespace: &str,
        subject: &str,
        statement: &str,
        key: &HolderKey,
    ) -> Result<reseat::Response, VtcError> {
        let payload = serde_json::json!({
            "namespace": namespace,
            "subject": subject,
            "statement": statement,
        });
        self.git_ns_task(RESEAT_TYPE_URI, &payload, key).await
    }

    /// `git-ns/roles/reproject/0.2` — a community administrator or namespace
    /// admin has the bridge re-apply the forge roles of a namespace's
    /// repositories, or of one repository. No right changes.
    pub async fn git_ns_reproject(
        &self,
        resource: &str,
        reason: Option<&str>,
        key: &HolderKey,
    ) -> Result<reproject::Response, VtcError> {
        let mut payload = serde_json::json!({ "resource": resource });
        if let Some(r) = reason {
            payload["reason"] = serde_json::json!(r);
        }
        self.git_ns_task(
            <reproject::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/account/link/0.1`.
    pub async fn git_ns_link_account(
        &self,
        forge: &str,
        key: &HolderKey,
    ) -> Result<link::Response, VtcError> {
        let payload = serde_json::json!({ "forge": forge });
        self.git_ns_task(
            <link::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/account/link-status/0.1` — where a link `key`'s DID began with
    /// [`Self::git_ns_link_account`] stands. Anyone else's `link_id` is
    /// answered `git-ns/account/link-status:unknownLink`, as a missing one is.
    pub async fn git_ns_link_status(
        &self,
        link_id: &str,
        key: &HolderKey,
    ) -> Result<link_status::Response, VtcError> {
        let payload = serde_json::json!({ "linkId": link_id });
        self.git_ns_task(
            <link_status::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }

    /// `git-ns/account/unlink/0.1` — remove the account linked to `key`'s DID
    /// on `forge`. With `account_id`, only if that is still the account
    /// linked there (`git-ns/account/unlink:notLinked` otherwise).
    pub async fn git_ns_unlink_account(
        &self,
        forge: &str,
        account_id: Option<&str>,
        key: &HolderKey,
    ) -> Result<unlink::Response, VtcError> {
        let mut payload = serde_json::json!({ "forge": forge });
        if let Some(id) = account_id {
            payload["accountId"] = serde_json::json!(id);
        }
        self.git_ns_task(
            <unlink::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            &payload,
            key,
        )
        .await
    }
}

/// The type URI of `git-ns/right/break-glass/0.3`.
pub const GIT_NS_BREAK_GLASS_TYPE: &str =
    <break_glass::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type URI of `git-ns/right/grant/0.5`. Signed with
/// [`VtcClient::git_ns_sign`] and sent with [`VtcClient::git_ns_send_signed`]
/// when the caller must be able to answer an operation-bound step-up and
/// re-send the identical document — a self-grant under single-administrator
/// mode, which carries `ext.org.openvtc.selfGrantWaived` in its answer.
pub const GIT_NS_GRANT_TYPE: &str = <grant::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type URI of `git-ns/repo/create/0.5` (see [`GIT_NS_GRANT_TYPE`]).
pub const GIT_NS_REPO_CREATE_TYPE: &str = <create::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type URI of `git-ns/repo/adopt/0.4` (see [`GIT_NS_GRANT_TYPE`]).
pub const GIT_NS_REPO_ADOPT_TYPE: &str = <adopt::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type URI of `git-ns/drift/resolve/0.5` (see [`GIT_NS_GRANT_TYPE`]).
pub const GIT_NS_DRIFT_RESOLVE_TYPE: &str =
    <drift_resolve::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The `ext.org.openvtc.selfGrantWaived` member of a `git-ns/*` answer: present
/// exactly when the VTC, in single-administrator mode, recorded an elevated
/// right for the signer themselves because nobody else could grant it
/// (VTI-APV-022).
pub fn self_grant_waived(answer: &Value) -> Option<&Value> {
    answer
        .get("ext")?
        .get("org.openvtc")?
        .get("selfGrantWaived")
        .filter(|v| v.is_object())
}

/// The type URI of `auth/step-up/approve-response/0.7`: the answer, signed by
/// the actor with its `assertionMethod` key, to the operation-bound step-up a
/// signed change can be refused for. The passkey assertion it carries is in
/// addition to that proof, never instead of it.
pub const STEP_UP_APPROVE_RESPONSE_TYPE: &str =
    <vti_specs::auth::step_up::approve_response::v0_7::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The type URI of `auth/passkey/enroll/redeem/start/0.1`: a member redeeming
/// a community administrator's invite to enrol a step-up passkey, signed as
/// the member the invite names.
pub const STEP_UP_PASSKEY_REDEEM_START_TYPE: &str =
    <vti_specs::auth::passkey::enroll::redeem::start::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The `trust-task-error` document a refusal carries, whichever transport
/// carried it: [`VtcError::Refused`] over a session, [`VtcError::Http`]'s body
/// over HTTPS.
fn refusal_document(err: &VtcError) -> Option<Value> {
    let text = match err {
        VtcError::Http { body, .. } => body,
        VtcError::Refused { document } => document,
        _ => return None,
    };
    serde_json::from_str(text).ok()
}

/// The inline `auth/step-up/approve-request` a refusal carries as
/// `details.stepUpRequest`, when it is one: the operation needs a passkey
/// gesture bound to it before the same operation is sent again.
pub fn step_up_request(err: &VtcError) -> Option<Value> {
    refusal_document(err)?
        .pointer("/payload/details/stepUpRequest")
        .cloned()
}

/// The `code` and `message` of the `trust-task-error` document a refusal
/// carries, on any transport, when it is one.
pub fn task_error(err: &VtcError) -> Option<(String, String)> {
    let doc = refusal_document(err)?;
    let code = doc.pointer("/payload/code")?.as_str()?.to_string();
    let message = doc
        .pointer("/payload/message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Some((code, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every current Type URI this client sends names, as the version it
    /// falls back to, one pinned in `vti-specs`; no older one falls further.
    #[test]
    fn superseded_by_names_the_pinned_version_before_each_current_one() {
        for current in [
            GIT_NS_VIEW_TYPE,
            GIT_NS_NAMESPACE_LIST_TYPE,
            GIT_NS_REPO_LIST_TYPE,
            RESEAT_TYPE_URI,
            GIT_NS_GRANT_TYPE,
            GIT_NS_REPO_CREATE_TYPE,
            GIT_NS_REPO_ADOPT_TYPE,
            GIT_NS_DRIFT_RESOLVE_TYPE,
            GIT_NS_BREAK_GLASS_TYPE,
        ] {
            let older = superseded_by(current).unwrap_or_else(|| panic!("{current}"));
            assert!(vti_specs::schema_index::is_pinned(older), "{older}");
            assert_eq!(
                older.rsplit_once('/').unwrap().0,
                current.rsplit_once('/').unwrap().0
            );
            assert_eq!(superseded_by(older), None);
        }
    }

    fn refusal(code: &str) -> String {
        serde_json::json!({
            "type": "https://trusttasks.org/spec/trust-task-error/0.1",
            "payload": {
                "code": code,
                "message": "no",
                "details": { "stepUpRequest": { "boundTo": "sha-256:abc" } },
            },
        })
        .to_string()
    }

    /// A refusal reads the same whichever transport carried it: the code and
    /// the inline step-up request come off a session's `Refused` document as
    /// they do off the document endpoint's body.
    #[test]
    fn a_refusal_reads_alike_over_a_session_and_over_https() {
        let over_session = VtcError::Refused {
            document: refusal("git-ns:lastOwner"),
        };
        let over_https = VtcError::Http {
            status: 403,
            body: refusal("git-ns:lastOwner"),
        };
        for err in [&over_session, &over_https] {
            assert_eq!(
                task_error(err),
                Some(("git-ns:lastOwner".to_string(), "no".to_string()))
            );
            assert_eq!(
                step_up_request(err).and_then(|r| r["boundTo"].as_str().map(str::to_string)),
                Some("sha-256:abc".to_string())
            );
        }
        assert_eq!(task_error(&VtcError::Session("down".into())), None);
    }
}
