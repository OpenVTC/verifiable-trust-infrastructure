//! Calling a room's host, as the member's agent.
//!
//! # Why this exists at all
//!
//! Every host-served room verb — `rooms/create`, `rooms/records/*`,
//! `rooms/epoch/*` — needs a channel to the host. The surfaces people actually
//! use hold a channel to their own agent and to no third party: a browser
//! extension's bridge passes a task type and a payload and addresses everything
//! to the wallet's own VTA, so a document naming a host is simply not sendable
//! from there. `rooms/keys/backfill` and `rooms/owner/register` move that call
//! to the party that *can* make it, and this module is how it makes it.
//!
//! # What is here, and what is not
//!
//! **Carriage is not here.** Choosing a transport from what the host advertises,
//! applying that transport's binding, and deciding whether a reply is evidence
//! all live in [`crate::operations::outbound`], because none of it is about
//! rooms — it was here only because this was the first caller to need it, and a
//! second caller would have copied it. What stays is the part that *is* about
//! rooms: the document, the refusal to write to a host caught contradicting
//! itself, and reading a room reply's three outcomes apart.
//!
//! Signing also stays, and cannot move: [`vta_sdk::client::VtaClient`] signs
//! from a `ClientIdentity` carrying a raw `private_key_multibase`, and **a VTA
//! never holds its own keys in that shape** — it derives, signs and zeroizes
//! behind [`crate::operations::keys::sign_payload`], where the context gates
//! live. The document is signed here, through the same `Signer` seam
//! `RoomKeySigner` uses, and only the bytes travel.

use serde_json::Value;
use vti_common::error::AppError;

use crate::operations::outbound::{Outbound, ReplyTrust};
use crate::operations::room_issuance::{SigningContext, VtaKeySigner};

/// Build the Trust-Task document that carries `task` to a host.
///
/// Extracted so the outbound shape is assertable without a live host — the same
/// reason `webvh_host::build_request_document` exists, and for the same
/// class of bug: a malformed document is refused by the far side in words about
/// the *payload*, and nothing local would have caught it.
pub fn build_room_task(task: &str, host: &str, issuer: &str, payload: Value) -> Value {
    serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": task,
        // Addressed to the host per SPEC §4.8. A host authorizes from the
        // document's own proof, but an unaddressed document is one a stricter
        // peer is entitled to refuse.
        "recipient": host,
        "issuer": issuer,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    })
}

/// Read a host's reply, distinguishing the three things it can be.
///
/// A room host answers a Trust Task with the task's own `#response`, or with a
/// `trust-task-error` document carrying its refusal. The second is **not** a
/// transport failure and must not be flattened into one: the host's own code and
/// reason are the operator-facing half of every `hostRefused` this family
/// declares, and a 502 in their place tells an operator their network is broken
/// when their room policy declined.
pub fn read_reply(doc: &Value, expected: &str, host: &str) -> Result<Value, AppError> {
    read_reply_typed(doc, expected, host).map_err(RoomTaskError::into_app_error)
}

/// Why a room task sent to a host did not produce its response.
///
/// Two outcomes a caller must not confuse. A **refusal** is the host's answer:
/// the task definitely did not take effect there. **Anything else** — a host
/// that could not be reached, a reply that could not be read — leaves the
/// outcome unknown: the host may have acted and the answer been lost. A caller
/// whose local state must follow the host's (an epoch advance) keeps its
/// pending change on the second and discards it only on the first.
#[derive(Debug)]
#[non_exhaustive]
pub enum RoomTaskError {
    /// The host answered with a `trust-task-error`.
    Refused {
        host: String,
        code: String,
        reason: String,
    },
    /// No usable answer: the outcome at the host is unknown.
    Unknown(AppError),
}

impl RoomTaskError {
    /// The error every caller that does not distinguish the two has always seen.
    pub fn into_app_error(self) -> AppError {
        match self {
            Self::Refused { host, code, reason } => {
                AppError::Forbidden(format!("room host `{host}` refused: {code}: {reason}"))
            }
            Self::Unknown(e) => e,
        }
    }
}

/// [`read_reply`], keeping a refusal apart from everything else.
pub fn read_reply_typed(doc: &Value, expected: &str, host: &str) -> Result<Value, RoomTaskError> {
    let doc_type = doc.get("type").and_then(Value::as_str).unwrap_or_default();

    if doc_type == expected {
        return Ok(doc.get("payload").cloned().unwrap_or(Value::Null));
    }

    if doc_type.starts_with("https://trusttasks.org/spec/trust-task-error/") {
        let payload = doc.get("payload").cloned().unwrap_or(Value::Null);
        let code = payload
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("unspecified");
        let reason = payload
            .get("reason")
            .or_else(|| payload.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("no reason given");
        return Err(RoomTaskError::Refused {
            host: host.to_string(),
            code: code.to_string(),
            reason: reason.to_string(),
        });
    }

    // `doc_type` is the host's to choose: it goes to the log, bounded and
    // escaped, under a correlation id — never into the caller's refusal
    // (VTI-B094).
    Err(RoomTaskError::Unknown(
        vti_common::error::internal_with_correlation(
            &format!(
                "room host `{host}` answered a different task than `{expected}`; a reply that \
                 threads to our request but answers a different task is a contract break \
                 rather than a task failure"
            ),
            vti_common::error::quote_untrusted(doc_type, vti_common::error::MAX_REFLECTED_CHARS),
        ),
    ))
}

/// Room tasks that only READ a room. Everything else is treated as a write.
///
/// The list is by URI rather than by a flag on the task, because the decision it
/// feeds is this agent's and not the specification's: a host is entitled to
/// serve all of these, and what changes is whether *this* agent is willing to
/// hand it more material.
///
/// It is an allowlist of reads, not a list of writes (SEC-4254 VTI-B093). A
/// hand-kept list of writes went stale as soon as a new write version shipped:
/// `rooms/create/0.2`/`0.3`, `rooms/revocations/put/0.1`, `rooms/records/put/0.4`/`0.5`
/// and `rooms/epoch/prune/0.2` all reached caught hosts. Here, a task nobody
/// classified is refused on a caught host, and the cost of a missed entry is
/// a refused read on a host already caught, not a write to one.
const READ_ROOM_TASKS: &[&str] = &[
    vti_rooms::wire::ROOMS_INFO_V3_TYPE,
    vti_rooms::wire::ROOMS_INFO_V4_TYPE,
    vti_rooms::wire::ROOMS_INFO_V5_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_LIST_V7_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_LIST_V8_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_GET_V3_TYPE,
    vti_rooms::wire::ROOMS_RECORDS_GET_V4_TYPE,
    vti_rooms::wire::ROOMS_EPOCH_CHAIN_V2_TYPE,
    vti_rooms::wire::ROOMS_EPOCH_CHAIN_V3_TYPE,
    vti_rooms::wire::ROOMS_EPOCH_COMMITS_TYPE,
    vti_rooms::wire::ROOMS_BLOBS_GET_V2_TYPE,
    vti_rooms::wire::ROOMS_BLOBS_CHUNK_TYPE,
    vti_rooms::wire::ROOMS_USAGE_TYPE,
    vti_rooms::wire::ROOMS_REVOCATIONS_GET_TYPE,
    // A watch arms a change signal under a `read`-narrowed presentation; it is
    // how a member keeps observing, and hands the host no room material.
    vti_rooms::wire::ROOMS_WATCH_TYPE,
    vti_rooms::wire::ROOMS_WATCH_V2_TYPE,
];

/// Whether `task` is a write for the caught-host rule: anything not a known read.
fn is_room_write(task: &str) -> bool {
    !READ_ROOM_TASKS.contains(&task)
}

/// Refuse to write to a host this agent has caught contradicting itself.
///
/// # The rule, and why it is asymmetric
///
/// **Serve reads, refuse writes.** Reading is how a member gathers the evidence,
/// and the records that would prove what happened are inside the room a refusal
/// would lock them out of — by their own agent, over somebody else's act.
/// Writing to a host you have caught is what compounds the damage: it hands more
/// material to a party you now have reason to believe will misrepresent what it
/// holds.
///
/// # Why here rather than in one task
///
/// This is a property of the agent's outbound path, not of any single verb. Put
/// it in a write task and the next write task has to remember it; put it here
/// and every one of them inherits it. The refusal names the room and says what
/// was observed, because a member who is told only "refused" concludes their own
/// agent is broken — and a detection attributed to the wrong party is worse than
/// no detection.
///
/// A history this agent cannot read is not evidence that the host behaved, so
/// a storage failure **refuses the write** (SEC-4254 VTI-B092) — it used to
/// allow it, which sent writes to a host already caught equivocating whenever
/// the local store faulted. The refusal is worded as this agent's own fault,
/// not as an accusation, and is retryable once the store reads again; reads
/// are untouched.
pub async fn refuse_if_caught(
    groups: &vti_common::store::KeyspaceHandle,
    member: &crate::operations::room_groups::Member,
    task: &str,
) -> Result<(), AppError> {
    if !is_room_write(task) {
        return Ok(());
    }
    let room_id = member.room_id();
    let history = match crate::operations::room_groups::root_history(groups, member).await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!(
                room = %room_id,
                error = %e,
                "could not read this agent's root history; refusing the write until it can \
                 be read"
            );
            return Err(AppError::Internal(format!(
                "this agent could not read its own record of `{room_id}` to check the host \
                 before writing to it, so the write was not sent. This is a fault in this \
                 agent's storage, not a finding about the host; reading the room still \
                 works, and the write can be retried once storage recovers."
            )));
        }
    };
    if let Some(caught) = history.caught_at {
        return Err(AppError::Forbidden(format!(
            "this agent has been given two different record sets for `{room_id}`, both \
             claimed at version {caught}. One of them is wrong, and a write cannot explain \
             the difference — a write moves the version. Reading this room still works, and \
             is how the evidence is gathered; writing to a host that has contradicted itself \
             is refused."
        )));
    }
    Ok(())
}

/// Send one room task to `host` and return the response document's `payload`.
///
/// `signing_key_id` and `issuer` name the identity this VTA signs as. For a
/// member's backfill that is the agent itself — the host binds the presentation
/// to the DID that signed the envelope, so the presentation must have been
/// minted for this same DID or the host will (correctly) refuse it.
///
/// The request is signed for `authentication`: a `rooms/*` request is the signer's
/// operational material (VTI-KEY-081, `purpose_for_document_type`), and a host checks the
/// key against the purpose the proof declares (VTI-KEY-022). `verification_method` must
/// therefore be a method `issuer`'s document lists under `authentication` — as
/// [`crate::operations::persona::persona_key_for`] with
/// [`crate::operations::persona::Relationship::Authentication`] answers it. A caller with
/// a key listed elsewhere uses [`send_room_task_typed`] and names the purpose itself.
#[allow(clippy::too_many_arguments)]
pub async fn send_room_task(
    ctx: SigningContext<'_>,
    groups: &vti_common::store::KeyspaceHandle,
    member: &crate::operations::room_groups::Member,
    out: &Outbound<'_>,
    host: &str,
    signing_key_id: &str,
    issuer: &str,
    verification_method: &str,
    task: &str,
    response_task: &str,
    payload: Value,
) -> Result<Value, AppError> {
    send_room_task_typed(
        ctx,
        groups,
        member,
        out,
        host,
        signing_key_id,
        issuer,
        verification_method,
        crate::operations::persona::Relationship::Authentication,
        task,
        response_task,
        payload,
    )
    .await
    .map_err(RoomTaskError::into_app_error)
}

/// [`send_room_task`], keeping the host's refusal apart from an unknown outcome
/// ([`RoomTaskError`]). Anything that fails before the request leaves is a
/// definite non-event, and reported as `Unknown` only because it carries no
/// host code; a caller that must reconcile treats it like any other.
///
/// The proof is made for `proof_purpose`, the relationship the signer's document
/// lists `verification_method` under: a verifier checks the key against the
/// purpose the proof declares (VTI-KEY-022), so a key-role identity's
/// operational key, listed under `authentication` alone, must sign for
/// `authentication` ([`owner_signing_key`]).
#[allow(clippy::too_many_arguments)]
pub async fn send_room_task_typed(
    ctx: SigningContext<'_>,
    groups: &vti_common::store::KeyspaceHandle,
    member: &crate::operations::room_groups::Member,
    out: &Outbound<'_>,
    host: &str,
    signing_key_id: &str,
    issuer: &str,
    verification_method: &str,
    proof_purpose: crate::operations::persona::Relationship,
    task: &str,
    response_task: &str,
    payload: Value,
) -> Result<Value, RoomTaskError> {
    let mut document = build_room_task(task, host, issuer, payload);
    let signer = VtaKeySigner::new(ctx, signing_key_id, verification_method);
    // Refused before anything is signed, as well as before anything leaves: a signature
    // over a write this agent will not send is a signature nobody needed.
    refuse_if_caught(groups, member, task)
        .await
        .map_err(RoomTaskError::Unknown)?;
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        &document,
        &signer,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose(proof_purpose.as_str()),
    )
    .await
    .map_err(|e| {
        // Every refusal worth acting on (an unknown key, a context the caller
        // may not reach, a policy limit spent) lives in the source chain, which
        // `DataIntegrityError` does not render. The chain goes to the log under
        // a correlation id the caller is given, not onto the wire (VTI-B094).
        RoomTaskError::Unknown(vti_common::error::internal_with_correlation(
            &format!("sign the request to room host `{host}` failed"),
            vti_common::error::error_chain(&e),
        ))
    })?;
    document["proof"] = serde_json::to_value(proof).map_err(|e| {
        RoomTaskError::Unknown(AppError::Internal(format!("serialise the proof: {e}")))
    })?;

    send_signed_room_task_typed(groups, member, out, host, document, response_task).await
}

/// Send a room request that is **already signed** — by the member, through
/// [`crate::operations::room_act`] — to `host`, and return the response's `payload`.
///
/// The same seam as [`send_room_task_typed`] after its signature: the refusal to write to
/// a host caught contradicting itself, the transport chosen from what the host advertises,
/// and a reply that must be the host's own signed answer.
pub async fn send_signed_room_task_typed(
    groups: &vti_common::store::KeyspaceHandle,
    member: &crate::operations::room_groups::Member,
    out: &Outbound<'_>,
    host: &str,
    document: Value,
    response_task: &str,
) -> Result<Value, RoomTaskError> {
    // Before anything leaves. Threaded through the seam rather than left to each
    // caller: a write task added later inherits the refusal instead of having to
    // remember it, which is the difference between a rule and a convention.
    let task = document
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    refuse_if_caught(groups, member, task)
        .await
        .map_err(RoomTaskError::Unknown)?;

    // `SignedByRecipient`, and not because a room host is special: a reply that
    // is acted on has to be evidence, and everything this returns is acted on.
    let reply = out
        .send(host, document, ReplyTrust::SignedByRecipient)
        .await
        .map_err(RoomTaskError::Unknown)?;
    read_reply_typed(&reply, response_task, host)
}

/// The key, the verification method it is published as, and the relationship that
/// method is listed under, that this agent signs with **as** `owner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerKey {
    /// The key record the gated oracle signs with.
    pub key_id: String,
    /// The method the owner's DID document lists the key under, which a proof names.
    pub verification_method: String,
    /// The relationship the document lists the method under, which the proof is made
    /// for ([`send_room_task_typed`]'s `proof_purpose`).
    pub relationship: crate::operations::persona::Relationship,
}

/// The stores [`owner_signing_key`] reads.
pub type OwnerKeyStores<'a> = crate::operations::persona::PersonaStores<'a>;

/// Find the key this agent may sign with as `owner`, for `auth`.
///
/// `rooms/create` is issued by the room's **Owner** (its `parties`), and a host records as
/// owner only the party whose proof is on the request (`vti_rooms::authz::authorize_create`).
/// `rooms/owner/register` has the key holder "speak to the host as its principal", so the
/// document it sends must be signed by the owner — never by this agent under its own DID
/// while naming someone else.
///
/// The owner is a **persona** the caller may act as
/// ([`crate::operations::persona::persona_key_for`]: a `did:webvh` this agent minted, or
/// a `did:key` it holds, in a context the caller acts in) — or, as before personas, **this
/// agent's own DID**. That second case is kept here, and only here: the agent's DID is not a
/// persona and no other room path accepts it.
///
/// Either way the request is the signer's operational material (VTI-KEY-081), signed for
/// `authentication` with the key the signer's document lists there, since a host checks the
/// key against the purpose the proof declares (VTI-KEY-022). For a persona that is the key
/// [`crate::operations::persona::persona_key_for`] finds under `authentication` — a key-role
/// persona's operational key, which its document lists there alone; a persona listing no
/// held key there is refused, never signed for under another purpose (#3314).
///
/// As the agent itself, it is signed with the agent's **operational** key — never its
/// `attestation` key, which signs nothing but its attestation artefacts (VTI-VTA-009).
/// [`crate::operations::key_custody::require_own_operational_key`] holds that before the key
/// is named: a key-role `did:webs` own identity's role keys carry no custodian binding, so
/// the oracle's record-based check alone would admit the attestation key. Whether the caller
/// may sign as the agent is the oracle's question, asked when the proof is made.
///
/// Anything else is refused as `Forbidden` — the same refusal whether the DID is unknown or
/// held in a context the caller cannot reach, so the answer does not say which DIDs this
/// agent holds for others. The oracle re-checks the key when it signs, so this decides only
/// *which* key; it confers nothing.
pub async fn owner_signing_key(
    stores: OwnerKeyStores<'_>,
    audit_sink: &vta_audit::SharedAuditSink,
    auth: &crate::auth::AuthClaims,
    owner: &str,
    vta_did: Option<&str>,
) -> Result<OwnerKey, AppError> {
    if vta_did == Some(owner) {
        // This VTA's own operational key, as its own document lists it (VTI-KEY-150).
        #[cfg(feature = "webvh")]
        let webvh_ks = Some(stores.webvh_ks);
        #[cfg(not(feature = "webvh"))]
        let webvh_ks = None;
        #[cfg(feature = "webs")]
        let webs_ks = Some(stores.webs_ks);
        #[cfg(not(feature = "webs"))]
        let webs_ks = None;
        let keys = crate::self_keys::self_keys(owner, webvh_ks, webs_ks).await;
        let key = keys.authentication;
        // The identity the records are named for: the VTA DID, or a did:scid VTA's
        // did:webvh log (VTI-KEY-161).
        let identity = key.record_id.split_once('#').map_or(owner, |(did, _)| did);
        crate::operations::key_custody::require_own_operational_key(
            stores.keys_ks,
            audit_sink,
            &auth.did,
            &key.record_id,
            identity,
            &keys.attestation,
            "rooms-owner-register",
        )
        .await?;
        return Ok(OwnerKey {
            key_id: key.record_id,
            verification_method: key.vm_id,
            relationship: crate::operations::persona::Relationship::Authentication,
        });
    }
    crate::operations::persona::persona_key_for(
        stores,
        auth,
        owner,
        crate::operations::persona::Relationship::Authentication,
    )
    .await?
    .map(|key| OwnerKey {
        key_id: key.key_id,
        verification_method: key.verification_method,
        relationship: crate::operations::persona::Relationship::Authentication,
    })
    .ok_or_else(|| {
        AppError::Forbidden(format!(
            "this agent holds no key that `{owner}` lists for `authentication` and that you \
             may use, so it cannot register a room in its name. Name as `ownerDid` a DID this \
             agent minted in a context you act in — a host records as owner only the party \
             that signed the request"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A room owner's identity as this agent mints one: a real published `did:webvh` log
    /// whose document numbers its signing method `#key-1` (as the templates do), over a
    /// key minted through the real path into `context`. The key record is named after
    /// nothing in particular — the resolver matches by key, never by name.
    struct Owner {
        did: String,
        key_id: String,
        public_key: [u8; 32],
        /// The owner's DID document, as a host resolves it.
        document: Value,
    }

    struct Fixture {
        ts: crate::test_support::TestStore,
        engine: crate::keys::engine::KeyEngine,
    }

    impl Fixture {
        async fn new() -> Self {
            let ts = crate::test_support::open_test_store().await;
            for (id, name) in [("rooms", "Rooms"), ("other", "Other")] {
                crate::contexts::create_context(&ts.contexts_ks, id, name)
                    .await
                    .expect("create context");
            }
            Self {
                ts,
                engine: crate::keys::engine::KeyEngine::new(std::sync::Arc::new(
                    crate::test_support::TestSeedStore(vec![7u8; 32]),
                )),
            }
        }

        fn stores(&self) -> OwnerKeyStores<'_> {
            OwnerKeyStores {
                approvers: None,
                keys_ks: &self.ts.keys_ks,
                #[cfg(feature = "webvh")]
                webvh_ks: &self.ts.webvh_ks,
                #[cfg(feature = "webs")]
                webs_ks: &self.ts.webs_ks,
            }
        }

        fn signing<'a>(&'a self, auth: &'a crate::auth::AuthClaims) -> SigningContext<'a> {
            SigningContext {
                keys_ks: &self.ts.keys_ks,
                imported_ks: &self.ts.imported_ks,
                internal_ks: &self.ts.internal_ks,
                contexts_ks: &self.ts.contexts_ks,
                acl_ks: &self.ts.acl_ks,
                engine: &self.engine,
                audit: &self.ts.audit,
                auth,
            }
        }

        async fn mint_key(&self, context: &str, key_id: &str) -> (String, [u8; 32]) {
            let raw = crate::operations::persona::test_fixture::mint_key(
                &self.ts.keys_ks,
                &self.ts.internal_ks,
                &self.ts.contexts_ks,
                &self.ts.acl_ks,
                &self.engine,
                &self.ts.audit,
                context,
                key_id,
            )
            .await;
            (vta_sdk::did_key::ed25519_multibase_pubkey(&raw), raw)
        }

        #[cfg(feature = "webvh")]
        async fn owner_in(&self, context: &str) -> Owner {
            let p = crate::operations::persona::test_fixture::webvh_persona(
                &self.ts.keys_ks,
                &self.ts.internal_ks,
                &self.ts.contexts_ks,
                &self.ts.acl_ks,
                &self.ts.webvh_ks,
                &self.engine,
                &self.ts.audit,
                context,
                &format!("owner-signing-{context}"),
            )
            .await;
            Owner {
                did: p.did,
                key_id: p.key_id,
                public_key: p.public_key,
                document: p.document,
            }
        }

        /// A key-role-shaped owner in `context`: its operational key under `authentication`
        /// alone, its attestation key under `assertionMethod` alone.
        #[cfg(feature = "webvh")]
        async fn key_role_owner_in(&self, context: &str) -> Owner {
            let p = crate::operations::persona::test_fixture::key_role_webvh_persona(
                &self.ts.keys_ks,
                &self.ts.internal_ks,
                &self.ts.contexts_ks,
                &self.ts.acl_ks,
                &self.ts.webvh_ks,
                &self.engine,
                &self.ts.audit,
                context,
                &format!("key-role-owner-{context}"),
            )
            .await;
            Owner {
                did: p.did,
                key_id: p.key_id,
                public_key: p.public_key,
                document: p.document,
            }
        }

        /// Sign `rooms/create` as `owner` with `key`, for the purpose the key names, and
        /// verify it as a host does: over the document as received, the key checked against
        /// the purpose the proof declares (VTI-KEY-022), the owner's document resolved.
        /// Returns the signed document and the proven signer.
        async fn register_at_a_host(
            &self,
            caller: &crate::auth::AuthClaims,
            owner: &Owner,
            key: &OwnerKey,
        ) -> (Value, Result<String, String>) {
            let room = "did:webvh:QmRoom:rooms.example:northwind";
            let mut document = build_room_task(
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                "did:webvh:QmHost:community.example",
                &owner.did,
                serde_json::json!({
                    "roomId": room, "visibility": "attributed", "ownerDid": owner.did,
                }),
            );
            let signer =
                VtaKeySigner::new(self.signing(caller), &key.key_id, &key.verification_method);
            let proof = affinidi_data_integrity::DataIntegrityProof::sign(
                &document,
                &signer,
                affinidi_data_integrity::SignOptions::new()
                    .with_proof_purpose(key.relationship.as_str()),
            )
            .await
            .expect("sign as the owner");
            document["proof"] = serde_json::to_value(&proof).unwrap();
            // What travels is bytes: the host verifies what it parses from them.
            let received: Value =
                serde_json::from_str(&serde_json::to_string(&document).unwrap()).unwrap();

            let mut cache = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
                affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
            )
            .await
            .expect("resolver");
            cache
                .add_did_document(
                    &owner.did,
                    serde_json::from_value(owner.document.clone()).unwrap(),
                )
                .await;
            let verified = vti_common::auth::verify_trust_task_proof_value(
                &received,
                &vti_common::auth::TrustTaskVmResolver::new(cache),
            )
            .await
            .map_err(|e| e.to_string());
            if let Ok(signer) = &verified {
                vti_rooms::authz::authorize_create(room, &owner.did, &proof.verification_method)
                    .expect("a host records the signer as the owner it names");
                assert_eq!(signer, &owner.did);
            }
            (received, verified)
        }
    }

    /// The fix, end to end at this agent's edge: `rooms/create` leaves signed by the owner,
    /// under the method the owner's document publishes, with a proof that verifies against
    /// the owner's published key — and the rule every host applies to a registration
    /// (`authorize_create`: the signer is the owner named) holds. Before, the document was
    /// signed by this agent while naming the caller, which that rule refuses.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn register_signs_rooms_create_as_the_owner() {
        let f = Fixture::new().await;
        let owner = f.owner_in("rooms").await;
        let caller = crate::test_support::admin_claims_for_context("rooms");

        let key = owner_signing_key(
            f.stores(),
            &f.ts.audit,
            &caller,
            &owner.did,
            Some("did:webvh:QmAgent:agent.example"),
        )
        .await
        .expect("the owner's key");
        assert_eq!(key.key_id, owner.key_id);
        assert_eq!(key.verification_method, format!("{}#key-1", owner.did));

        let (document, verified) = f.register_at_a_host(&caller, &owner, &key).await;
        assert_eq!(document["issuer"], owner.did);
        assert_eq!(
            document["proof"]["verificationMethod"],
            format!("{}#key-1", owner.did)
        );
        verified.expect("a host accepts the owner's request");
        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(document["proof"].clone()).unwrap();
        let mut unsigned = document.clone();
        unsigned.as_object_mut().unwrap().remove("proof");
        proof
            .verify_with_public_key(
                &unsigned,
                &owner.public_key,
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("the proof verifies against the owner's published key");
    }

    /// VTI-KEY-081, #3314: a persona's `rooms/*` request is its operational material, so it
    /// is signed for `authentication`, with the key the persona's document lists there — for
    /// an existing persona, whose one key is listed under both relationships, the same key
    /// as before, now declared for `authentication`.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn vti_key_081_a_personas_room_request_is_signed_for_authentication() {
        let f = Fixture::new().await;
        let owner = f.owner_in("rooms").await;
        let caller = crate::test_support::admin_claims_for_context("rooms");

        let key = owner_signing_key(f.stores(), &f.ts.audit, &caller, &owner.did, None)
            .await
            .expect("the owner's key");
        assert_eq!(
            key.relationship,
            crate::operations::persona::Relationship::Authentication
        );
        let (document, verified) = f.register_at_a_host(&caller, &owner, &key).await;
        assert_eq!(document["proof"]["proofPurpose"], "authentication");
        assert_eq!(
            verified.expect("a host accepts it"),
            owner.did,
            "the persona is the proven signer"
        );
    }

    /// VTI-KEY-081, VTI-KEY-022, #3314: a key-role-shaped persona lists its operational key
    /// under `authentication` alone. Its room request is signed with that key, for
    /// `authentication`, and a host accepts it — never with its attestation key, which a host
    /// would accept only for `assertionMethod`, the wrong purpose for a request.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn vti_key_081_a_key_role_personas_room_request_is_signed_by_its_operational_key() {
        let f = Fixture::new().await;
        let owner = f.key_role_owner_in("rooms").await;
        let caller = crate::test_support::admin_claims_for_context("rooms");

        let key = owner_signing_key(f.stores(), &f.ts.audit, &caller, &owner.did, None)
            .await
            .expect("the owner's operational key");
        assert_eq!(key.key_id, owner.key_id, "the operational key");
        assert_eq!(key.verification_method, format!("{}#key-1", owner.did));
        assert_eq!(
            key.relationship,
            crate::operations::persona::Relationship::Authentication
        );
        let (document, verified) = f.register_at_a_host(&caller, &owner, &key).await;
        assert_eq!(document["proof"]["proofPurpose"], "authentication");
        assert_eq!(verified.expect("a host accepts it"), owner.did);

        // The host's purpose check is real: the operational key declared for
        // `assertionMethod`, where the document does not list it, is refused.
        let misdeclared = OwnerKey {
            relationship: crate::operations::persona::Relationship::AssertionMethod,
            ..key
        };
        let (_, refused) = f.register_at_a_host(&caller, &owner, &misdeclared).await;
        refused.expect_err("a key outside the declared purpose is refused");
    }

    /// A DID this agent holds for another context is not the caller's to speak as — and the
    /// refusal does not say that the DID is held at all.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn an_owner_in_another_context_is_refused() {
        let f = Fixture::new().await;
        let elsewhere = f.owner_in("other").await;
        let caller = crate::test_support::admin_claims_for_context("rooms");

        let err = owner_signing_key(f.stores(), &f.ts.audit, &caller, &elsewhere.did, None)
            .await
            .expect_err("another context's DID");
        assert!(matches!(err, AppError::Forbidden(_)), "{err}");
        let unknown = owner_signing_key(
            f.stores(),
            &f.ts.audit,
            &caller,
            "did:webvh:QmNobody:nowhere.example",
            None,
        )
        .await
        .expect_err("an unknown DID");
        assert_eq!(
            err.to_string(),
            unknown
                .to_string()
                .replace("did:webvh:QmNobody:nowhere.example", &elsewhere.did,),
            "held-elsewhere and unknown read the same"
        );
    }

    /// With no `ownerDid` the owner is the caller — and a caller whose key lives in their own
    /// client (a `pnm` session's `did:key`) is not one this agent can sign as. Refused, with
    /// what to do instead, rather than signed as this agent.
    #[tokio::test]
    async fn a_caller_whose_key_this_agent_does_not_hold_is_refused() {
        let f = Fixture::new().await;
        let caller = crate::test_support::admin_claims_for_context("rooms");
        let err = owner_signing_key(f.stores(), &f.ts.audit, &caller, &caller.did, None)
            .await
            .expect_err("a client-held key");
        assert!(matches!(err, AppError::Forbidden(_)), "{err}");
        assert!(err.to_string().contains("ownerDid"), "{err}");
    }

    /// A `did:key` this agent holds the key for, in the caller's context, signs as itself.
    #[tokio::test]
    async fn a_held_did_key_owner_signs_as_itself() {
        let f = Fixture::new().await;
        let (_, raw) = f.mint_key("rooms", "a-did-key-owner").await;
        let id = vta_sdk::did_key::ed25519_multibase_pubkey(&raw);
        let did = format!("did:key:{id}");
        let caller = crate::test_support::admin_claims_for_context("rooms");
        let key = owner_signing_key(f.stores(), &f.ts.audit, &caller, &did, None)
            .await
            .expect("a held did:key");
        assert_eq!(key.key_id, "a-did-key-owner");
        assert_eq!(key.verification_method, format!("{did}#{id}"));

        let other = crate::test_support::admin_claims_for_context("other");
        owner_signing_key(f.stores(), &f.ts.audit, &other, &did, None)
            .await
            .expect_err("not from another context");
    }

    /// The agent's own DID keeps signing as the agent: a webvh VTA's `#key-0`, which its
    /// document lists under `authentication` as well as `assertionMethod`, now for
    /// `authentication`.
    ///
    /// No key record is held here, and the gate names the key anyway: a key with no
    /// record has no material, so the oracle's own load refuses it when the proof is
    /// made — the gate refuses what a record says is out of force, never vouches that
    /// a key exists.
    #[tokio::test]
    async fn the_agents_own_did_signs_with_its_own_key() {
        let f = Fixture::new().await;
        let caller = crate::test_support::super_admin_claims();
        let vta = "did:webvh:QmAgent:agent.example";
        let key = owner_signing_key(f.stores(), &f.ts.audit, &caller, vta, Some(vta))
            .await
            .expect("the agent itself");
        assert_eq!(key.key_id, format!("{vta}#key-0"));
        assert_eq!(key.verification_method, format!("{vta}#key-0"));
        assert_eq!(
            key.relationship,
            crate::operations::persona::Relationship::Authentication
        );
    }

    /// VTI-KEY-081, VTI-VTA-009: a key-role did:webs VTA registering a room as itself signs
    /// the `rooms/create` request — its own operational material — with its `operational`
    /// key, for `authentication`, and never with its `attestation` key.
    #[cfg(feature = "webs")]
    #[tokio::test]
    async fn vti_vta_009_the_agents_own_room_request_is_signed_by_its_operational_key() {
        use crate::operations::did_webs::{OwnWebsIdentity, WebsDeps, create_own_identity};
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

        let ts = crate::test_support::open_test_store().await;
        let (_, deps) = crate::test_support::bootstrap_test_vta(&ts).await;
        let mut config = deps.config.read().await.clone();
        config.dids.webs_enabled = true;
        config.vta_did = None;
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        let webs = WebsDeps {
            keys_ks: &deps.keys_ks,
            contexts_ks: &deps.contexts_ks,
            webvh_ks: &deps.webvh_ks,
            webs_ks: &deps.webs_ks,
            did_templates_ks: None,
            acl_ks: None,
            approvers: None,
            audit: &deps.audit,
            key_engine: &deps.key_engine,
            config: &config,
            did_resolver: &resolver,
            identity_secrets: None,
        };
        let did = create_own_identity(
            &webs,
            OwnWebsIdentity::new(
                "did:webvh:QmHost:host.example",
                "did.example.com",
                "cli:setup",
            ),
            "setup",
        )
        .await
        .expect("the VTA's own did:webs")
        .did;
        let keys = crate::self_keys::self_keys(&did, None, Some(&deps.webs_ks)).await;
        assert!(!keys.attestation.is_empty(), "a key-role identity");

        let stores = OwnerKeyStores {
            approvers: None,
            keys_ks: &deps.keys_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &deps.webvh_ks,
            webs_ks: &deps.webs_ks,
        };
        let caller = crate::test_support::super_admin_claims();
        let key = owner_signing_key(stores, &deps.audit, &caller, &did, Some(&did))
            .await
            .expect("the agent itself");

        assert_eq!(key.key_id, keys.authentication.record_id);
        assert_eq!(key.verification_method, keys.authentication.vm_id);
        assert_ne!(
            key.key_id, keys.signing.record_id,
            "not the attestation key"
        );
        assert!(!keys.is_attestation(&key.key_id), "no attestation key");
        assert_eq!(
            key.relationship,
            crate::operations::persona::Relationship::Authentication
        );
    }

    #[test]
    fn the_document_is_addressed_and_attributed() {
        let doc = build_room_task(
            "https://trusttasks.org/spec/rooms/epoch/chain/0.1",
            "did:example:host",
            "did:example:agent",
            serde_json::json!({ "roomId": "did:example:room" }),
        );
        assert_eq!(doc["recipient"], "did:example:host");
        assert_eq!(doc["issuer"], "did:example:agent");
        assert_eq!(doc["payload"]["roomId"], "did:example:room");
        assert!(doc["id"].as_str().unwrap().starts_with("urn:uuid:"));
    }

    #[test]
    fn a_response_yields_its_payload() {
        let reply = serde_json::json!({
            "type": "https://trusttasks.org/spec/rooms/epoch/chain/0.1#response",
            "payload": { "links": [] }
        });
        let got = read_reply(
            &reply,
            "https://trusttasks.org/spec/rooms/epoch/chain/0.1#response",
            "did:example:host",
        )
        .expect("a response");
        assert_eq!(got["links"], serde_json::json!([]));
    }

    /// A refusal is the host's answer, not a broken network. Flattening it to a
    /// gateway error tells an operator to check their connection when their
    /// room policy declined.
    #[test]
    fn a_refusal_carries_the_hosts_own_code_and_reason() {
        let reply = serde_json::json!({
            "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "payload": { "code": "private-tier-not-enabled", "reason": "this community has not enabled private rooms" }
        });
        let err = read_reply(&reply, "irrelevant", "did:example:host").expect_err("a refusal");
        let msg = err.to_string();
        assert!(msg.contains("private-tier-not-enabled"), "{msg}");
        assert!(msg.contains("has not enabled private rooms"), "{msg}");
        assert!(
            matches!(err, AppError::Forbidden(_)),
            "a refusal, not a 502"
        );
    }

    #[test]
    fn a_reply_answering_a_different_task_is_a_contract_break() {
        let reply =
            serde_json::json!({ "type": "https://trusttasks.org/spec/rooms/create/0.2#response" });
        let err = read_reply(
            &reply,
            "https://trusttasks.org/spec/rooms/epoch/chain/0.1#response",
            "did:example:host",
        )
        .expect_err("wrong task");
        assert!(err.to_string().contains("contract break"));
    }
}

#[cfg(test)]
mod write_gate_tests {
    use super::*;
    use crate::operations::room_groups::observe_head;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    const ROOM: &str = "did:webvh:example.com:rooms:northwind";
    const A: &str = "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR";
    const B: &str = "zQmXo1sV5aJ7bT2kQdF9wRnPzYcH4uMgLtEjV6NrBqWsDpK";

    fn member() -> crate::operations::room_groups::Member {
        crate::operations::room_groups::Member::new(ROOM, "did:key:zAlice").unwrap()
    }

    async fn open() -> (tempfile::TempDir, vti_common::store::KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
        (dir, ks)
    }

    /// The asymmetry, which is the whole rule: a caught host still serves reads.
    ///
    /// Refusing the read would punish the member for the host's act and lock
    /// them out of the room holding the records that would show what happened.
    #[tokio::test]
    async fn a_caught_host_is_refused_writes_and_still_serves_reads() {
        let (_d, ks) = open().await;
        observe_head(&ks, &member(), 412, A).await.unwrap();
        observe_head(&ks, &member(), 412, B).await.unwrap();

        let refused = refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE)
            .await
            .expect_err("a write to a caught host must be refused");
        let said = refused.to_string();
        assert!(
            said.contains("412") && said.contains("Reading this room still works"),
            "the refusal must name what was observed and what still works: {said}"
        );

        refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE)
            .await
            .expect("reads are served");
        refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE)
            .await
            .expect("listings are served");
    }

    /// A room that has only ever agreed is written to without ceremony.
    #[tokio::test]
    async fn a_host_that_has_not_been_caught_is_not_refused() {
        let (_d, ks) = open().await;
        observe_head(&ks, &member(), 412, A).await.unwrap();
        observe_head(&ks, &member(), 413, B).await.unwrap();
        refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE)
            .await
            .expect("two moments are not a contradiction");
    }

    /// The refusal outlives the observation that produced it.
    ///
    /// A conflict is a fact about the past, and the pair that revealed it is
    /// prunable — an agent that recomputed "caught" from what it still holds
    /// would exonerate a host by doing enough reading.
    #[tokio::test]
    async fn being_caught_survives_the_history_being_pruned() {
        let (_d, ks) = open().await;
        observe_head(&ks, &member(), 1, A).await.unwrap();
        observe_head(&ks, &member(), 1, B).await.unwrap();
        // Push the conflicting pair off the end of the bounded map.
        for v in 2..=64u64 {
            observe_head(&ks, &member(), v, A).await.unwrap();
        }
        assert!(
            refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE)
                .await
                .is_err(),
            "reading past a conflict must not clear it"
        );
    }

    /// SEC-4254 VTI-B092: a history this agent cannot read refuses the write
    /// — never "allowed because unknown" — and says the fault is local; reads
    /// are still served.
    #[tokio::test]
    async fn an_unreadable_history_refuses_writes_and_still_serves_reads() {
        let (_d, ks) = open().await;
        // `room-roots/<room>/<persona>`: bytes that are not a history.
        ks.insert_raw(
            format!("room-roots/{ROOM}/did:key:zAlice"),
            b"\xffnot json".to_vec(),
        )
        .await
        .unwrap();
        let refused = refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE)
            .await
            .expect_err("an unreadable history must not let the write through");
        let said = refused.to_string();
        assert!(
            said.contains("not a finding about the host"),
            "worded as a local fault: {said}"
        );
        refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE)
            .await
            .expect("reads never consult the history");
    }

    /// SEC-4254 VTI-B093: every write the agent sends is refused on a caught
    /// host, including the ones the old hand-kept write list missed, and a type
    /// nobody classified is treated as a write.
    #[tokio::test]
    async fn every_write_including_unlisted_ones_is_refused_on_a_caught_host() {
        let (_d, ks) = open().await;
        observe_head(&ks, &member(), 7, A).await.unwrap();
        observe_head(&ks, &member(), 7, B).await.unwrap();
        for task in [
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            vti_rooms::wire::ROOMS_CREATE_V3_TYPE,
            vti_rooms::wire::ROOMS_REVOCATIONS_PUT_TYPE,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V4_TYPE,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
            vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE,
            vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
            vti_rooms::wire::ROOMS_OWNER_TRANSFER_TYPE,
            vti_rooms::wire::ROOMS_OWNER_CLAIM_TYPE,
            vti_rooms::wire::ROOMS_SIGNAL_DELAY_SET_TYPE,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_BEGIN_V2_TYPE,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_COMMIT_V2_TYPE,
            "urn:example:a-room-task-nobody-classified",
            "",
        ] {
            assert!(
                refuse_if_caught(&ks, &member(), task).await.is_err(),
                "a write to a caught host must be refused: {task:?}"
            );
        }
        for &task in READ_ROOM_TASKS {
            refuse_if_caught(&ks, &member(), task)
                .await
                .unwrap_or_else(|e| panic!("a read must still be served: {task}: {e}"));
        }
    }

    /// Nothing observed is not something caught.
    #[tokio::test]
    async fn a_room_with_no_history_at_all_is_written_to() {
        let (_d, ks) = open().await;
        refuse_if_caught(&ks, &member(), vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE)
            .await
            .expect("nothing observed is not something caught");
    }
}
