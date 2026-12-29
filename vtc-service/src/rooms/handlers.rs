//! This community as a host of `rooms/*` Trust Tasks.
//!
//! The handlers themselves are [`vti_rooms_host`], shared with `room-host` so the two hosts
//! cannot answer one task two ways (#2575). What is here is this community's [`RoomHost`]:
//! its keyspaces and verifier, and the three decisions that are a community's own —
//!
//! - **registration** is governed by the active `rooms` policy ([`govern_creation`]);
//! - every authorized operation is **charged** to the presenter's budget in that room
//!   ([`crate::routing::trust_task_admission::admit_room`]);
//! - the **audit** trail is this community's hash-chained one.
//!
//! # What this never does
//!
//! Reach for `state.acl_ks`, `state.members_ks`, or the caller's session on the room path.
//! A room operation is authorized by the chain the room issued and nothing else — invariant
//! I5. The one roster read is [`govern_creation`]'s, and it asks "will we lend our disk", not
//! "who belongs to this room".

use std::sync::Arc;

use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vtc_audit::{AuditEvent, RoomOperationData};
use vti_common::store::KeyspaceHandle;
use vti_rooms::audit as rooms_audit;
use vti_rooms::authz::{self, AuthorizedAction};
use vti_rooms::{Room, storage};
use vti_rooms_host::{RegisterRefused, Registration, RoomAudit, RoomHost};

use super::policy as room_policy;
use crate::routing::trust_task_admission::{RoomTraffic, admit_room, room_creation_refused};
use crate::server::AppState;
use crate::trust_tasks::helpers::TrustTaskOutcome;

/// Does this service dispatch `type_uri` as a room task?
///
/// Asked by the spine to decide whether an inbound document belongs to this family. Read
/// off the shared registrations, so adding a task is one registration there.
#[must_use]
pub(crate) fn serves(type_uri: &str) -> bool {
    vti_rooms_host::serves(type_uri)
}

/// Every URI this family serves — the served list, not a copy of one.
#[must_use]
pub(crate) fn served_uris() -> Vec<&'static str> {
    vti_rooms_host::served_uris()
}

/// Dispatch a room task to its handler, as `presenter` — the signer the spine proved.
pub(crate) async fn dispatch(
    state: &AppState,
    doc: TrustTask<Value>,
    presenter: &str,
) -> TrustTaskOutcome {
    let host: Arc<dyn RoomHost> = Arc::new(VtcRoomHost(state.clone()));
    // The document as the spine received it, which travels with every dispatch: a prune
    // keeps it as the authority for the floor it sets (`EpochFloorAuthority`).
    let received = crate::admin_actions::received_document();
    vti_rooms_host::dispatch_received(host, doc, received, presenter).await
}

/// This community, as the host the shared `rooms/*` handlers run against.
///
/// Owned, because each handler's future is `'static`; `AppState` is handles, cheap to clone.
pub(crate) struct VtcRoomHost(pub(crate) AppState);

#[async_trait::async_trait]
impl RoomHost for VtcRoomHost {
    fn rooms(&self) -> &KeyspaceHandle {
        &self.0.rooms_ks
    }

    fn records(&self) -> &KeyspaceHandle {
        &self.0.room_records_ks
    }

    fn epoch_links(&self) -> &KeyspaceHandle {
        &self.0.room_epoch_links_ks
    }

    fn revocations(&self) -> &KeyspaceHandle {
        &self.0.room_revocations_ks
    }

    fn files(&self) -> &vti_rooms::blobs::BlobHost {
        &self.0.room_files
    }

    fn watches(&self) -> &vti_rooms::watch::RoomWatches {
        &self.0.room_watches
    }

    fn resolver(&self) -> vti_common::auth::TrustTaskVmResolver {
        self.0.trust_task_vm_resolver()
    }

    fn host_limits(&self) -> vti_rooms::signal_delay::HostLimits {
        super::files::host_limits()
    }

    async fn refuses_rewrites_by_others(&self) -> bool {
        self.0
            .config
            .read()
            .await
            .rooms
            .refuses_rewrites_by_others()
    }

    /// Charge an operation the room has just authorized to the presenter's budget in that
    /// room ([`admit_room`]), before any of its work is done. A refusal is a `429` with no
    /// body, which the HTTPS door replaces with the refusal it recorded; off that door
    /// nothing is charged.
    fn charge(&self, room_id: &str, presenter: &str, traffic: vti_rooms_host::RoomTraffic) -> bool {
        admit_room(
            room_id,
            presenter,
            match traffic {
                vti_rooms_host::RoomTraffic::Transfer => RoomTraffic::Transfer,
                _ => RoomTraffic::Operation,
            },
        )
    }

    /// Ask the active `rooms` policy whether this community will host the room, then store
    /// it and pin it to today's default storage config.
    async fn register(&self, registration: Registration<'_>) -> Result<(), RegisterRefused> {
        let state = &self.0;
        let room = registration.room;
        govern_creation(
            state,
            registration.authorized,
            room.visibility,
            registration.requested_retention_days,
        )
        .await
        .inspect_err(|_| room_creation_refused())?;
        storage::create_room(&state.rooms_ks, room).await?;
        // Pinned to today's default, so a later change of default does not move its new
        // uploads. A failure here is not the room's: the first upload assigns it instead.
        if let Err(e) = state.room_storage.assign_new_room(&room.room_id).await {
            tracing::warn!(room = %room.room_id, error = %e, "room not yet assigned a storage config");
        }
        Ok(())
    }

    /// Record a room operation, per §8 of the design note.
    ///
    /// **What may be recorded is decided by `vti_rooms::audit`, never here.** On a `private`
    /// room the actor is the actorless marker rather than a DID, because an audit log naming
    /// every actor *is* the membership this service was built never to learn.
    ///
    /// A failed write is logged and swallowed. The alternative is refusing an operation that
    /// already succeeded, which turns an audit outage into a room outage. The cost is that
    /// the operation goes unrecorded **without trace in the chain**: a row that was never
    /// written was never linked, so the next row chains to the last one written and a
    /// verifier sees an intact chain, not a gap (VTI-B136). The hash chain proves that rows
    /// written were not altered or removed afterwards; it says nothing about rows that were
    /// never written. The `error`-level log line below is the only record of the miss, so an
    /// operator who needs a complete trail alerts on it.
    async fn audit(&self, room: &Room, authorized: &AuthorizedAction, event: RoomAudit<'_>) {
        let Some(writer) = self.0.audit_writer.as_ref() else {
            return;
        };
        let operation = event.operation();
        let action = operation.action_name();
        let visibility = format!("{:?}", room.visibility).to_lowercase();
        let (actor, audit_event) = match event {
            RoomAudit::Operation {
                record_key,
                purpose,
                ..
            } => {
                let entry = rooms_audit::for_operation(room.visibility, authorized, record_key);
                (
                    entry.actor,
                    AuditEvent::RoomOperation(RoomOperationData {
                        room_id: entry.room_id,
                        action: action.to_string(),
                        record_key: entry.record_key,
                        visibility,
                        purpose: purpose.map(str::to_string),
                    }),
                )
            }
            // A retention act — a prune or a change to the rule — with what the specification
            // asks a host to keep, never anything a removed record said
            // (`rooms/records/prune/0.1` *The audit trail*).
            RoomAudit::Retention { detail, .. } => {
                let entry = rooms_audit::for_operation(room.visibility, authorized, None);
                (
                    entry.actor,
                    AuditEvent::RoomRetention(vtc_audit::RoomRetentionData {
                        room_id: entry.room_id,
                        action: action.to_string(),
                        visibility,
                        detail: detail.detail(),
                    }),
                )
            }
            // A signal-delay change (`rooms/signal-delay/set/0.1` item 5): the setting
            // replaced, the one recorded, the reason, and the requester where the tier
            // discloses one.
            RoomAudit::SignalDelay(audit) => {
                let entry = rooms_audit::for_operation(room.visibility, authorized, None);
                (
                    entry.actor,
                    AuditEvent::RoomSignalDelay(vtc_audit::RoomSignalDelayData {
                        room_id: entry.room_id,
                        visibility,
                        previous: audit.previous.as_str().to_string(),
                        signal_delay: audit.recorded.as_str().to_string(),
                        reason: audit.reason.clone(),
                    }),
                )
            }
            // A curation keeps the row it always wrote; the record key names what changed.
            RoomAudit::Curation { record_key, .. } => {
                let entry =
                    rooms_audit::for_operation(room.visibility, authorized, Some(record_key));
                (
                    entry.actor,
                    AuditEvent::RoomOperation(RoomOperationData {
                        room_id: entry.room_id,
                        action: action.to_string(),
                        record_key: entry.record_key,
                        visibility,
                        purpose: None,
                    }),
                )
            }
            _ => return,
        };
        if let Err(e) = writer.write(actor.as_str(), None, audit_event).await {
            tracing::error!(error = %e, action, "failed to record a room audit entry");
        }
    }
}

/// Ask the active `rooms` policy whether this community will host this room.
///
/// Reads the creator's member row — the only place on the room path that touches the roster,
/// and legitimate because the question is "will we lend our disk", not "who belongs to this
/// room". A DID with no member row reaches the policy as `member: false` rather than being
/// refused here, so an operator whose policy admits strangers gets what they wrote.
async fn govern_creation(
    state: &AppState,
    authorized: &authz::AuthorizedCreate,
    visibility: vti_rooms::Visibility,
    retention_days: Option<u32>,
) -> Result<(), vti_common::error::AppError> {
    // Membership is the member row; the role is the ACL entry beside it — the same split
    // `ceremony::assemble` uses, so a rooms policy branches on the same two facts every
    // other purpose does.
    //
    // A lookup that *fails* is not "no row" (SEC-4254 VTI-B187). Coercing it to
    // `None` handed the policy a stranger with no role: a misleading refusal
    // for most policies, and an admission for any that admits strangers while
    // refusing by role. The fault is answered as one, before the policy runs.
    let member = crate::members::storage::get_member(&state.members_ks, authorized.owner_did())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, room = %authorized.room_id(), "member lookup failed");
            vti_common::error::AppError::Internal(
                "room creation could not be decided: the creator's membership could not be \
                 read"
                    .into(),
            )
        })?;
    let role = crate::ceremony::assemble::load_actor_role(state, authorized.owner_did())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, room = %authorized.room_id(), "role lookup failed");
            vti_common::error::AppError::Internal(
                "room creation could not be decided: the creator's role could not be read".into(),
            )
        })?;

    let verified = room_policy::VerifiedRoomCreation::assemble(room_policy::RoomCreationFacts {
        now: vti_rooms::clock::now(),
        actor: room_policy::Actor {
            did: authorized.owner_did().to_string(),
            role,
            member: member.is_some(),
        },
        room: room_policy::RoomRequest {
            room_id: authorized.room_id().to_string(),
            visibility,
            owner_did: authorized.owner_did().to_string(),
            retention_days,
            community_owned: false,
        },
    })?;

    // A VTC with no active rooms policy **refuses**, rather than answering 500 and inviting a
    // retry. `install_defaults` fills the row at boot, so the gap means either a first boot
    // that has not reached it or an operator who deleted the row — and in both cases "we are
    // not currently deciding this" is a closed door, not a server fault. The message says
    // which, because a bare 403 on a fresh upgrade would send an operator hunting their
    // credentials instead of their policy list.
    let policy = match crate::policy::load_active_compiled(
        &state.active_policies_ks,
        &state.policies_ks,
        crate::policy::model::PolicyPurpose::Rooms,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(
                error = %e,
                room = %authorized.room_id(),
                "no active rooms policy; refusing the registration"
            );
            return Err(vti_common::error::AppError::Forbidden(
                "room creation denied (no-policy): this community has no active `rooms` \
                 policy, so it is not currently deciding whether to host rooms. The shipped \
                 default installs at boot; check `GET /v1/policies`."
                    .into(),
            ));
        }
    };

    room_policy::decide_room_creation(&verified, &policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::build_test_vtc;
    use vti_rooms::audit::RoomOperation;
    use vti_rooms::authz::Action;
    use vti_rooms::{Record, RecordStatus};

    /// Seconds since the Unix epoch, for a test placing a room in time.
    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    use serde_json::json;
    use vti_rooms::Visibility;
    use vti_rooms_dtg::test_support::RoomFixture;

    /// Verify the document's proof the way the **spine** does, and return the
    /// signer.
    ///
    /// Every `rooms/*` specification declares `proof` REQUIRED, so
    /// `dispatch_trust_task_core` verifies one and hands the signer to these
    /// handlers. A test that called a handler with a presenter of its own
    /// choosing would assert nothing about the signature — it would be checking
    /// that the handler uses the argument it was given. Deriving it here keeps
    /// what these tests have always proved: that the identity a room operation
    /// is authorized against is the one that *signed the request*.
    async fn spine_presenter(state: &AppState, doc: &TrustTask<Value>) -> String {
        crate::trust_tasks::helpers::verify_trust_task_proof(state, doc)
            .await
            .expect("a test document is signed by its fixture owner")
    }

    // Thin shims, deliberately named after the handlers they wrap, so the call
    // sites below read exactly as they did when each handler verified its own
    // proof. They shadow the glob-imported originals; `super::` reaches past
    // them.
    //
    // They now go through `super::dispatch`, which is the production path: the
    // document is routed by its own `type` through the registered dispatcher and
    // downcast to the handler's payload type. So these tests cover the
    // registration too — a handler registered under the wrong type, or not
    // registered at all, fails here rather than in a deployment.
    async fn handle_create(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_put_record(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_get_record(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_list_records(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_mint_epoch(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_curate_record(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_transfer_owner(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    async fn handle_claim_owner(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
        let presenter = spine_presenter(state, &doc).await;
        super::dispatch(state, doc, &presenter).await
    }

    /// A **signed** room document.
    ///
    /// Signing is not ceremony here: the presenter comes from this proof, and every handler
    /// below refuses an unsigned request before it looks at any chain.
    async fn doc(
        state: &AppState,
        uri: &str,
        payload: Value,
        signer_did: &str,
        signer_key: &str,
    ) -> TrustTask<Value> {
        let recipient = state
            .config
            .read()
            .await
            .vtc_did
            .clone()
            .unwrap_or_else(|| "did:key:zVtc".to_string());
        let signed = vta_sdk::trust_task_sign::build_signed(
            uri, payload, signer_did, signer_key, &recipient,
        )
        .await
        .expect("sign the request");
        serde_json::from_str(&signed).expect("a signed document is a document")
    }

    fn payload_of(out: &TrustTaskOutcome) -> Value {
        let d: Value = serde_json::from_slice(&out.body).expect("response is JSON");
        d.get("payload").cloned().unwrap_or(Value::Null)
    }

    /// Make the fixture's room owner a member of this community.
    ///
    /// Needed because registering a room is now governed (`super::policy`): the
    /// shipped default hosts rooms for its own members, and every fixture owner
    /// is a fresh `did:key` this VTC has never met. Seeding the row is what the
    /// tests below were implicitly assuming before creation was governed at all.
    async fn seed_creator(state: &AppState, f: &RoomFixture) {
        // The shipped defaults, which a real VTC installs at boot. Without them
        // there is no active rooms policy and every registration is refused —
        // correctly, and unhelpfully for a test about something else.
        crate::policy::default::install_defaults(&state.policies_ks, &state.active_policies_ks)
            .await
            .expect("install the shipped default policies");

        crate::members::storage::store_member(
            &state.members_ks,
            &crate::members::Member::fresh(f.room.owner_did.clone()),
        )
        .await
        .expect("seed the creator's member row");
    }

    /// Enable `private` rooms, the way an operator would: by activating a rooms
    /// policy that permits the tier.
    ///
    /// The shipped default denies it (§7.4), so a test about *serving* a private
    /// room has to say the community decided to host them — which is also the
    /// working example of how an operator turns the tier on.
    async fn permit_private(state: &AppState) {
        let source = "package vtc.rooms\n\n\
             import rego.v1\n\n\
             default decision := {\"effect\": \"deny\", \"with\": {\"code\": \"not-a-member\"}}\n\n\
             decision := {\"effect\": \"allow\"} if input.actor.member == true\n";
        let id = uuid::Uuid::new_v4();
        let compiled =
            crate::policy::engine::compile(source, id).expect("the permissive policy compiles");
        let mut policy = crate::policy::storage::new_policy(
            crate::policy::model::PolicyPurpose::Rooms,
            source.to_string(),
            *compiled.source_sha256(),
            "did:key:zOperator".to_string(),
            2,
        );
        policy.id = id;
        crate::policy::storage::store_policy(&state.policies_ks, &policy)
            .await
            .expect("store");
        crate::policy::storage::set_active_policy_id(
            &state.active_policies_ks,
            crate::policy::model::PolicyPurpose::Rooms,
            id,
        )
        .await
        .expect("activate");
    }

    /// Register the fixture's room with this VTC.
    async fn create(state: &AppState, f: &RoomFixture) -> TrustTaskOutcome {
        seed_creator(state, f).await;
        if matches!(f.room.visibility, Visibility::Private) {
            permit_private(state).await;
        }
        handle_create(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "visibility": f.room.visibility,
                    "ownerDid": f.room.owner_did,
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await
    }

    /// SPEC §7.2 item 11, through the **spine** rather than the rooms
    /// sub-dispatcher — the layer every transport shares.
    ///
    /// Live delivery is at-least-once: the mediator re-pushes a recipient's whole
    /// undelivered inbox when a socket enables live delivery and when a duplicate
    /// socket displaces an existing session, so the same signed document arrives
    /// twice as routine traffic. The proof does not catch it — the redelivered
    /// copy carries the same valid proof, because it is the same document.
    ///
    /// Registration is the clearest witness: without a record the second copy is
    /// executed and *fails* ("that identifier is taken"), so a redelivery turns a
    /// success the caller may never have seen into an error. With one it is
    /// answered with the original result.
    #[tokio::test]
    async fn the_spine_executes_a_redelivered_document_once() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        seed_creator(state, &f).await;

        let signed = doc(
            state,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({
                "roomId": f.room.room_id,
                "visibility": f.room.visibility,
                "ownerDid": f.room.owner_did,
            }),
            &f.owner.did,
            &f.owner.secret_multibase,
        )
        .await;
        // The bytes as they would arrive twice off the wire.
        let body = serde_json::to_vec(&signed).expect("a document serialises");

        let first = crate::trust_tasks::dispatch_trust_task_core(
            state,
            &crate::trust_tasks::JoinAuthCtx::rest(),
            &body,
        )
        .await;
        assert!(
            first.status.is_success(),
            "the first registration must succeed: {}",
            payload_of(&first)
        );

        let second = crate::trust_tasks::dispatch_trust_task_core(
            state,
            &crate::trust_tasks::JoinAuthCtx::rest(),
            &body,
        )
        .await;
        assert!(
            second.status.is_success(),
            "a duplicate is never a failure — the task did not fail, it already \
             happened: {}",
            payload_of(&second)
        );
        assert_eq!(
            payload_of(&second),
            payload_of(&first),
            "the duplicate must be answered with the original result"
        );
    }

    /// A *different* document under an already-spent `id` is a conflict, not a
    /// retry. The record is digest-keyed precisely so the two are
    /// distinguishable; absorbing the second as a duplicate is the one outcome
    /// §7.2 rules out.
    #[tokio::test]
    async fn the_spine_refuses_a_different_document_reusing_an_id() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        let g = RoomFixture::new(Visibility::Open).await;
        seed_creator(state, &f).await;
        crate::members::storage::store_member(
            &state.members_ks,
            &crate::members::Member::fresh(g.room.owner_did.clone()),
        )
        .await
        .expect("seed the second creator");

        let first = doc(
            state,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({
                "roomId": f.room.room_id,
                "visibility": f.room.visibility,
                "ownerDid": f.room.owner_did,
            }),
            &f.owner.did,
            &f.owner.secret_multibase,
        )
        .await;
        let out = crate::trust_tasks::dispatch_trust_task_core(
            state,
            &crate::trust_tasks::JoinAuthCtx::rest(),
            &serde_json::to_vec(&first).unwrap(),
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));

        // A genuinely different registration, wearing the first document's id.
        let mut second = doc(
            state,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({
                "roomId": g.room.room_id,
                "visibility": g.room.visibility,
                "ownerDid": g.room.owner_did,
            }),
            &g.owner.did,
            &g.owner.secret_multibase,
        )
        .await;
        second.id = first.id.clone();

        let out = crate::trust_tasks::dispatch_trust_task_core(
            state,
            &crate::trust_tasks::JoinAuthCtx::rest(),
            &serde_json::to_vec(&second).unwrap(),
        )
        .await;

        assert!(
            !out.status.is_success(),
            "a different document under a spent id must not be executed: {}",
            payload_of(&out)
        );
        assert!(
            vti_rooms::storage::get_room(&state.rooms_ks, &g.room.room_id)
                .await
                .is_err(),
            "and it must leave no room behind"
        );
    }

    /// The gap this closes: before the policy gate, anyone who could reach the
    /// endpoint could register a room here in their own name. A stranger signs a
    /// perfectly valid registration and is refused by the community, not by the
    /// proof — and no room row is left behind.
    #[tokio::test]
    async fn a_stranger_cannot_register_a_room_on_this_community() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;

        // The defaults, but no member row for the creator.
        crate::policy::default::install_defaults(&state.policies_ks, &state.active_policies_ks)
            .await
            .expect("install defaults");

        let out = handle_create(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "visibility": f.room.visibility,
                    "ownerDid": f.room.owner_did,
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        assert!(
            !out.status.is_success(),
            "a non-member must not register a room here: {}",
            payload_of(&out)
        );
        assert!(
            String::from_utf8_lossy(&out.body).contains("not-a-member"),
            "the refusal carries the policy's own code: {}",
            payload_of(&out)
        );
        assert!(
            vti_rooms::storage::get_room(&state.rooms_ks, &f.room.room_id)
                .await
                .is_err(),
            "a refused registration must not leave the identifier taken"
        );
    }

    /// The community's own posture, over the wire: a member may create the tiers
    /// this community serves, and `private` is refused until an operator says
    /// otherwise (§7.4).
    #[tokio::test]
    async fn a_member_is_refused_a_private_room_until_the_community_enables_it() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Private).await;

        crate::policy::default::install_defaults(&state.policies_ks, &state.active_policies_ks)
            .await
            .expect("install defaults");
        crate::members::storage::store_member(
            &state.members_ks,
            &crate::members::Member::fresh(f.room.owner_did.clone()),
        )
        .await
        .expect("seed the member row");

        let out = handle_create(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "visibility": f.room.visibility,
                    "ownerDid": f.room.owner_did,
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            String::from_utf8_lossy(&out.body).contains("private-tier-not-enabled"),
            "a member is still refused the tier the community has not enabled: {}",
            payload_of(&out)
        );

        // …and enabling it is a policy upload, not a code change.
        permit_private(state).await;
        assert!(
            create(state, &f).await.status.is_success(),
            "once the community permits private rooms, the same request succeeds"
        );
    }

    /// The community half of the same gate. Registration is the one verb no chain can
    /// authorize — the room has issued nothing yet — so the request's own proof is what
    /// makes `ownerDid` a fact rather than a field anyone can fill with anyone.
    #[tokio::test]
    async fn a_room_cannot_be_registered_in_somebody_elses_name() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        let mallory = vti_rooms_dtg::test_support::Party::new();

        let out = handle_create(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "visibility": f.room.visibility,
                    "ownerDid": f.room.owner_did,
                }),
                &mallory.did,
                &mallory.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            !out.status.is_success(),
            "a signer who is not the named owner must be refused: {}",
            payload_of(&out)
        );
        assert!(
            vti_rooms::storage::get_room(&state.rooms_ks, &f.room.room_id)
                .await
                .is_err(),
            "a refused registration must not leave the identifier taken"
        );

        // The owner's own registration still succeeds — a gate, not a wall.
        assert!(create(state, &f).await.status.is_success());
    }

    /// `rooms/revocations/put` over this host's production path: the room-signed list is
    /// accepted with its head, the member it withdraws is refused from then on — including
    /// under `rooms/records/put` 0.1, a version published before revocation existed
    /// (*Enforcement* item 2) — and `get` serves the list back as the room signed it.
    #[tokio::test]
    async fn a_delivered_list_is_enforced_on_every_version_and_served_back() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let list = f
            .revocation_list(1, vec![RoomFixture::withdraw_subject(&f.successor.did)])
            .await;
        let call =
            |uri: &'static str, payload: Value, signer: &vti_rooms_dtg::test_support::Party| {
                let did = signer.did.clone();
                let key = signer.secret_multibase.clone();
                async move {
                    let d = doc(state, uri, payload, &did, &key).await;
                    let presenter = spine_presenter(state, &d).await;
                    super::dispatch(state, d, &presenter).await
                }
            };
        let out = call(
            vti_rooms::revocation_tasks::PUT_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "list": list }),
            &f.owner,
        )
        .await;
        assert!(out.status.is_success(), "put: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["head"]["sequence"], 1);
        assert!(super::serves(vti_rooms::revocation_tasks::PUT_TYPE));

        let out = call(
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "k1", "presentation": f.as_successor() }),
            &f.successor,
        )
        .await;
        assert_eq!(out.status.as_u16(), 403, "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["code"], "permissionDenied");

        let out = call(
            vti_rooms::revocation_tasks::GET_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f.owner,
        )
        .await;
        assert!(out.status.is_success(), "get: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["list"], list, "served back unaltered");
    }

    /// SEC-4254 VTI-B187: a member row that cannot be read is a fault, not a
    /// stranger. The registration fails as a server error and nothing is
    /// stored; the policy never sees `member: false`.
    #[tokio::test]
    async fn an_unreadable_member_row_fails_closed_as_a_fault() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        seed_creator(state, &f).await;
        let mut key = crate::members::storage::MEMBERS_PREFIX.to_vec();
        key.extend_from_slice(f.room.owner_did.as_bytes());
        state
            .members_ks
            .insert_raw(key, b"\xffnot a member row".to_vec())
            .await
            .expect("overwrite the row");
        let out = handle_create(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "visibility": f.room.visibility,
                    "ownerDid": f.room.owner_did,
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            out.status.is_server_error(),
            "a lookup fault is a 5xx, not a policy answer: {} {}",
            out.status,
            payload_of(&out)
        );
        assert!(
            vti_rooms::storage::get_room(&state.rooms_ks, &f.room.room_id)
                .await
                .is_err(),
            "nothing was registered"
        );
    }

    #[tokio::test]
    async fn a_room_is_created_and_a_record_round_trips() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        let out = create(state, &f).await;
        assert!(out.status.is_success(), "create: {}", payload_of(&out));

        let out = handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k1", "presentation": f.as_owner(),
                    "cleartext": { "body": "a decision" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "put: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["version"], 1);

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k1", "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success());
        let got = payload_of(&out);
        assert_eq!(got["cleartext"]["body"], "a decision");
        assert_eq!(
            got["author"], f.owner.did,
            "the author is the subject the chain established, not the room's owner field"
        );
    }

    /// A record sealed under an epoch the room has moved past is the declared
    /// `epochMismatch`, the code a writer's client turns into "apply the commit you
    /// missed" — never a bare validation failure only its message explains.
    #[tokio::test]
    async fn a_record_sealed_under_a_superseded_epoch_is_epoch_mismatch() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Attributed).await;
        let out = create(state, &f).await;
        assert!(out.status.is_success(), "create: {}", payload_of(&out));
        let current = storage::get_room(&state.rooms_ks, &f.room.room_id)
            .await
            .unwrap()
            .epoch;

        let out = handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k1", "presentation": f.as_owner(),
                    "sealed": {
                        "ciphertext": "9jK2_QhV1sVvR0m5xAqZ7A",
                        "nonce": "b0Zt8Qm2Yq1sVvR0",
                        "epoch": current + 1
                    }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(
            payload_of(&out)["code"],
            "rooms/records/put:epochMismatch",
            "{}",
            payload_of(&out)
        );
    }

    /// The invariant the whole family rests on: authorization is the chain, and a request
    /// without one is refused regardless of who is asking.
    #[tokio::test]
    async fn an_operation_with_no_authority_chain_is_refused() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k1",
                    "presentation": { "membership": f.membership, "authority": [] }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success());
    }

    /// The agent case, through the VTC rather than a standalone host — the two must reach
    /// the same conclusion, because both go through the same `vti-rooms-dtg`.
    #[tokio::test]
    async fn an_agent_reads_under_a_narrower_chain_and_cannot_write() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": { "body": "for the agent" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_agent() }),
                &f.agent.did,
                &f.agent.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            out.status.is_success(),
            "the agent reads: {}",
            payload_of(&out)
        );

        let out = handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k2", "presentation": f.as_agent(),
                    "cleartext": { "body": "but must not write" }
                }),
                &f.agent.did,
                &f.agent.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success(), "a read-only chain must not write");
    }

    /// A private room is refused for want of a zero-knowledge profile — and the refusal is
    /// the same one a standalone room host gives, because it comes from the shared crate.
    #[tokio::test]
    async fn a_private_room_is_refused_for_want_of_a_zk_profile() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Private).await;
        create(state, &f).await;

        let mut p = f.as_owner();
        p.subject_binding = Some("a-binding-nobody-can-check".into());

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": p }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success());
        assert!(
            payload_of(&out)["message"]
                .as_str()
                .unwrap_or_default()
                .contains("zero-knowledge profile"),
            "{}",
            payload_of(&out)
        );
    }

    /// A private room refuses a presentation with no binding at all before any credential
    /// is parsed — the shape check, which is `vti-rooms`' half.
    #[tokio::test]
    async fn a_private_room_refuses_a_presentation_without_a_subject_binding() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Private).await;
        create(state, &f).await;

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success());
        assert!(
            payload_of(&out)["message"]
                .as_str()
                .unwrap_or_default()
                .contains("subject binding"),
            "{}",
            payload_of(&out)
        );
    }

    /// Every room operation leaves a trail. §8: on shared material, reads are the
    /// interesting event — a write log says what a room holds, a read log says who has
    /// seen it.
    #[tokio::test]
    async fn room_operations_are_audited() {
        let tv = crate::test_support::TestVtc::builder()
            .with_audit(true)
            .build()
            .await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": { "body": "x" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        let rows = audit_rows(state).await;
        assert!(
            rows.contains("room.records.put") && rows.contains("room.records.get"),
            "both the write and the read must be recorded: {rows}"
        );
        assert!(
            rows.contains(&f.owner.did),
            "an open room discloses the actor: {rows}"
        );
    }

    /// The property this whole slice exists to protect. An audit log naming every actor on
    /// a private room *is* the membership the service was built never to learn — assembled
    /// one entry at a time, with nothing breaking and no test going red.
    #[tokio::test]
    async fn a_private_rooms_audit_trail_never_names_the_actor() {
        let tv = crate::test_support::TestVtc::builder()
            .with_audit(true)
            .build()
            .await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Private).await;
        create(state, &f).await;

        // A private room is refused for want of a ZK profile, so drive the audit path
        // directly with an authorization the verifier produced — the point under test is
        // what gets *recorded*, not what gets served.
        let room = storage::get_room(&state.rooms_ks, &f.room.room_id)
            .await
            .expect("room");
        let mut presentation = f.as_owner();
        presentation.subject_binding = Some("a-binding".into());
        let authorized = authz::authorize(
            &room,
            &presentation,
            Action::Read,
            &f.owner.did,
            now(),
            &AlwaysVouches,
            &state.room_revocations_ks,
        )
        .await
        .expect("authorized");

        VtcRoomHost(state.clone())
            .audit(
                &room,
                &authorized,
                RoomAudit::Operation {
                    operation: RoomOperation::GetRecord,
                    record_key: Some("opaque-key"),
                    purpose: None,
                },
            )
            .await;

        let rows = audit_rows(state).await;
        assert!(
            rows.contains("room.records.get"),
            "the operation is recorded: {rows}"
        );
        assert!(
            rows.contains("opaque-key"),
            "the record is recorded — an opaque key identifies without describing: {rows}"
        );
        assert!(
            !rows.contains(&f.owner.did),
            "but the actor must appear nowhere in the audit trail: {rows}"
        );
    }

    /// Stands in for the chain verifier so the audit path can be reached on a tier the
    /// service otherwise refuses to serve.
    struct AlwaysVouches;

    #[async_trait::async_trait]
    impl vti_rooms::authz::ChainVerifier for AlwaysVouches {
        async fn verify(
            &self,
            _: &vti_rooms::Room,
            _: &vti_rooms::wire::AuthorityPresentation,
            _: Action,
            presenter: &str,
        ) -> Result<vti_rooms::authz::VerifiedChain, vti_common::error::AppError> {
            Ok(vti_rooms::authz::VerifiedChain {
                subject: presenter.to_string(),
                actions: vec!["read".into()],
                member: Some(presenter.to_string()),
                presented: Default::default(),
                valid_until: None,
                purposes: Default::default(),
            })
        }
    }

    /// Every audit row, as one string to assert over.
    async fn audit_rows(state: &AppState) -> String {
        let raw = state
            .audit_ks
            .prefix_iter_raw(Vec::<u8>::new())
            .await
            .expect("read the audit keyspace");
        raw.into_iter()
            .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `rooms/epoch/prune/0.2`: `admin` only, `notAhead` at the current epoch, and a prune
    /// that runs is audited as `room.epoch.prune` — never as the mint it was logged as.
    #[tokio::test]
    async fn a_prune_needs_admin_and_is_audited_as_a_prune() {
        let tv = crate::test_support::TestVtc::builder()
            .with_audit(true)
            .build()
            .await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        let out = handle_mint_epoch(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "epoch": f.room.epoch + 1,
                    "presentation": f.as_owner(),
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        let current = payload_of(&out)["epoch"].as_u64().unwrap();
        let mints_before = audit_rows(state).await.matches("room.epoch.mint").count();

        let prune = |presentation: vti_rooms::wire::AuthorityPresentation,
                     before: u64,
                     who: &'static str| {
            let f = &f;
            async move {
                let (did, key) = if who == "agent" {
                    (&f.agent.did, &f.agent.secret_multibase)
                } else {
                    (&f.owner.did, &f.owner.secret_multibase)
                };
                let d = doc(
                    state,
                    vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE,
                    json!({
                        "roomId": f.room.room_id,
                        "beforeEpoch": before,
                        "presentation": presentation,
                        "reason": "retention window",
                    }),
                    did,
                    key,
                )
                .await;
                let presenter = spine_presenter(state, &d).await;
                super::dispatch(state, d, &presenter).await
            }
        };

        // `read` is not enough.
        let out = prune(f.as_agent(), current - 1, "agent").await;
        assert!(!out.status.is_success(), "an agent may not prune");
        assert!(!audit_rows(state).await.contains("room.epoch.prune"));

        // The current epoch is not a floor.
        let out = prune(f.as_owner(), current, "owner").await;
        assert!(!out.status.is_success());
        let body: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(
            body["payload"]["code"], "rooms/epoch/prune:notAhead",
            "{body}"
        );
        assert_eq!(body["payload"]["details"]["epoch"].as_u64(), Some(current));

        let out = prune(f.as_owner(), current - 1, "owner").await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        let rows = audit_rows(state).await;
        assert!(rows.contains("room.epoch.prune"), "{rows}");
        assert_eq!(
            rows.matches("room.epoch.mint").count(),
            mints_before,
            "a prune is not a mint: {rows}"
        );
    }

    /// The grant separation, end to end. The fixture's agent chain confers `read` alone,
    /// so an agent that can read a room cannot demote what a person wrote in it.
    #[tokio::test]
    async fn curating_needs_its_own_grant_and_is_not_implied_by_write() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": { "body": "a decision" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        let out = handle_curate_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k",
                    "presentation": f.as_agent(), "status": "deprecated"
                }),
                &f.agent.did,
                &f.agent.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            !out.status.is_success(),
            "a read-only agent must not curate: {}",
            payload_of(&out)
        );

        // The owner's chain confers curate.
        let out = handle_curate_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k",
                    "presentation": f.as_owner(), "status": "deprecated", "pinned": true
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        let body = payload_of(&out);
        assert_eq!(body["status"], "deprecated");
        assert_eq!(body["pinned"], true, "pinned and deprecated at once");
        assert_eq!(body["version"], 2, "curation assigns a new version");
    }

    /// A retraction drops the body and keeps the tombstone, and the tombstone is what a
    /// caller synchronising on `sinceVersion` needs in order to converge.
    #[tokio::test]
    async fn a_retraction_leaves_a_tombstone_a_listing_still_reports() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": { "body": "secret-body-text" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        handle_curate_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "k",
                    "presentation": f.as_owner(), "status": "retracted"
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        let out = handle_list_records(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
                json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        let text = payload_of(&out).to_string();
        assert!(
            text.contains("retracted"),
            "the tombstone must still be listed, or sync cannot converge: {text}"
        );

        let out = handle_get_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
                json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            !payload_of(&out).to_string().contains("secret-body-text"),
            "but the body is gone: {}",
            payload_of(&out)
        );
    }

    #[tokio::test]
    async fn listing_returns_metadata_and_never_bodies() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        handle_put_record(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
                json!({
                    "roomId": f.room.room_id, "key": "a", "presentation": f.as_owner(),
                    "cleartext": { "body": "secret-body-text" }
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;

        let out = handle_list_records(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
                json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success());
        let text = payload_of(&out).to_string();
        assert!(text.contains("\"key\""));
        assert!(
            !text.contains("secret-body-text"),
            "a listing must never carry bodies: {text}"
        );
    }

    /// `admin`, not `write`: if any key-holder could mint an epoch, any member could evict
    /// any other, and the service — which cannot see the membership — would never know.
    #[tokio::test]
    async fn minting_an_epoch_requires_admin_and_advances_by_one() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        // The agent's chain confers `read` alone.
        let out = handle_mint_epoch(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({ "roomId": f.room.room_id, "epoch": 2, "presentation": f.as_agent() }),
                &f.agent.did,
                &f.agent.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success(), "read may not mint an epoch");

        // The owner's confers `admin`.
        let out = handle_mint_epoch(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({ "roomId": f.room.room_id, "epoch": 2, "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["epoch"], 2);

        // And it advances by exactly one — skipping would seal records under an epoch no
        // member was ever given a key for.
        let out = handle_mint_epoch(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({ "roomId": f.room.room_id, "epoch": 5, "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(!out.status.is_success(), "an epoch may not skip");
    }

    /// Register the fixture's room with a chosen epoch expiry, bypassing the handler.
    ///
    /// Succession is entirely about the passage of time; writing the room in the state a
    /// year would produce is the only way to test it without waiting one.
    async fn create_expiring(state: &AppState, f: &RoomFixture, epoch_expires_at: Option<u64>) {
        storage::create_room(
            &state.rooms_ks,
            &Room {
                epoch_expires_at,
                ..f.room.clone()
            },
        )
        .await
        .expect("register the room");
    }

    fn days_ago(n: u64) -> Option<u64> {
        Some(now() - n * 24 * 60 * 60)
    }

    async fn claim(state: &AppState, f: &RoomFixture, payload: Value) -> TrustTaskOutcome {
        handle_claim_owner(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_OWNER_CLAIM_TYPE,
                payload,
                &f.successor.did,
                &f.successor.secret_multibase,
            )
            .await,
        )
        .await
    }

    /// `admin`, and the audit entry names the operation rather than the authority.
    #[tokio::test]
    async fn transferring_requires_admin_and_names_the_new_owner() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create(state, &f).await;

        // `read` is not enough; the agent's chain is the narrower one a member delegates.
        let out = handle_transfer_owner(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_OWNER_TRANSFER_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "newOwnerDid": f.agent.did,
                    "presentation": f.as_agent(),
                }),
                &f.agent.did,
                &f.agent.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(
            !out.status.is_success(),
            "an agent may not hand away the room"
        );

        let out = handle_transfer_owner(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_OWNER_TRANSFER_TYPE,
                json!({
                    "roomId": f.room.room_id,
                    "newOwnerDid": f.successor.did,
                    "presentation": f.as_owner(),
                    "reason": "stepping back",
                }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["ownerDid"], f.successor.did);

        let stored = storage::get_room(&state.rooms_ks, &f.room.room_id)
            .await
            .unwrap();
        assert_eq!(stored.owner_did, f.successor.did, "and it persisted");
    }

    /// The whole point of the pair: a room outlives one person's availability.
    #[tokio::test]
    async fn a_nominated_successor_claims_a_dormant_room() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create_expiring(state, &f, days_ago(60)).await;

        let out = claim(
            state,
            &f,
            json!({
                "roomId": f.room.room_id,
                "nomination": f.nominate(&f.successor.did, 24).await,
                "presentation": f.as_successor(),
                "reason": "unreachable since March",
            }),
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["ownerDid"], f.successor.did);

        // A claim hands over a dormant room; it does not revive one. The new owner's first
        // act should be the one that proves they can perform it.
        let stored = storage::get_room(&state.rooms_ks, &f.room.room_id)
            .await
            .unwrap();
        assert!(!stored.lifecycle(now()).accepts_writes());
    }

    /// The defence, and it is the same act as ordinary use: an owner who was merely away
    /// renews, and every pending claim stops working. Nothing has to be revoked.
    #[tokio::test]
    async fn renewing_defeats_a_pending_claim() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create_expiring(state, &f, days_ago(60)).await;

        let nomination = f.nominate(&f.successor.did, 24).await;

        // The owner returns and mints an epoch — ordinary use, nothing succession-specific.
        let out = handle_mint_epoch(
            state,
            doc(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({ "roomId": f.room.room_id, "epoch": 2, "presentation": f.as_owner() }),
                &f.owner.did,
                &f.owner.secret_multibase,
            )
            .await,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));

        let out = claim(
            state,
            &f,
            json!({
                "roomId": f.room.room_id,
                "nomination": nomination,
                "presentation": f.as_successor(),
            }),
        )
        .await;
        assert!(
            !out.status.is_success(),
            "the same nomination that would have worked a moment ago: {}",
            payload_of(&out)
        );

        let stored = storage::get_room(&state.rooms_ks, &f.room.room_id)
            .await
            .unwrap();
        assert_eq!(stored.owner_did, f.owner.did, "and the owner kept the room");
    }

    /// Dormancy alone confers nothing, or any member of any quiet room could take it.
    #[tokio::test]
    async fn a_member_of_a_dormant_room_cannot_claim_without_being_named() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create_expiring(state, &f, days_ago(60)).await;

        // A genuine nomination the room issued — naming somebody else.
        let out = claim(
            state,
            &f,
            json!({
                "roomId": f.room.room_id,
                "nomination": f.nominate(&f.agent.did, 24).await,
                "presentation": f.as_successor(),
            }),
        )
        .await;
        assert!(
            !out.status.is_success(),
            "a nomination is bound to the party it names: {}",
            payload_of(&out)
        );
    }

    /// The order the handler checks in, which is the difference between an answer a
    /// claimant can act on and one that sends them back in a month for the real one.
    #[tokio::test]
    async fn a_bad_nomination_is_reported_before_the_room_is_still_live() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        create_expiring(state, &f, Some(now() + 30 * 24 * 60 * 60)).await;

        let out = claim(
            state,
            &f,
            json!({
                "roomId": f.room.room_id,
                "nomination": f.nominate(&f.agent.did, 24).await,
                "presentation": f.as_successor(),
            }),
        )
        .await;
        assert!(!out.status.is_success());
        let body = payload_of(&out).to_string();
        assert!(
            !body.contains("dormant"),
            "the nomination was never valid; saying `still live` hides that: {body}"
        );
    }

    // ── Room files (data-rooms-files.md §5–§6) ────────────────────────────────

    /// Dispatch any room document the way the spine does: verified signer, then the
    /// registered dispatcher.
    async fn send(
        state: &AppState,
        uri: &str,
        payload: Value,
        f: &RoomFixture,
    ) -> TrustTaskOutcome {
        let d = doc(state, uri, payload, &f.owner.did, &f.owner.secret_multibase).await;
        let presenter = spine_presenter(state, &d).await;
        super::dispatch(state, d, &presenter).await
    }

    /// A blob's ciphertext as an uploader holds it: its chunks and its manifest.
    fn blob(len: usize, seed: u8) -> (Vec<Vec<u8>>, vti_rooms::files::BlobManifest) {
        const CHUNK: usize = 16_384;
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect();
        let mut builder = vti_rooms::files::ManifestBuilder::new(CHUNK as u64);
        let chunks: Vec<Vec<u8>> = bytes.chunks(CHUNK).map(<[u8]>::to_vec).collect();
        for c in &chunks {
            builder.push(c);
        }
        (chunks, builder.finish().expect("a manifest"))
    }

    /// Dispatch a document signed by `signer` — an upload's own key, say — the way the
    /// spine does.
    async fn send_as(
        state: &AppState,
        uri: &str,
        payload: Value,
        signer: &vti_rooms_dtg::test_support::Party,
    ) -> TrustTaskOutcome {
        let d = doc(state, uri, payload, &signer.did, &signer.secret_multibase).await;
        let presenter = spine_presenter(state, &d).await;
        super::dispatch(state, d, &presenter).await
    }

    /// Upload and commit a blob into the fixture's room, proxied: the owner begins, naming
    /// a key generated for this upload alone, which sends the chunks and commits
    /// (`rooms/blobs/upload/begin/0.2` producer item 3). Its BlobRef.
    async fn upload(state: &AppState, f: &RoomFixture, seed: u8) -> String {
        use base64::Engine as _;
        let (chunks, manifest) = blob(40_000, seed);
        let key = vti_rooms_dtg::test_support::Party::new();
        let out = send(
            state,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_BEGIN_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "manifest": manifest,
                    "uploadKey": key.did }),
            f,
        )
        .await;
        assert!(out.status.is_success(), "begin: {}", payload_of(&out));
        let begun = payload_of(&out);
        let upload_id = begun["uploadId"].as_str().unwrap().to_string();
        assert_eq!(begun["missing"].as_array().unwrap().len(), chunks.len());
        for (i, c) in chunks.iter().enumerate() {
            let out = send_as(
                state,
                vti_rooms::wire::ROOMS_BLOBS_UPLOAD_CHUNK_V2_TYPE,
                json!({
                    "uploadId": upload_id, "index": i,
                    "digestMultibase": vti_rooms::files::digest_multibase(c),
                    "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(c),
                }),
                &key,
            )
            .await;
            assert!(out.status.is_success(), "chunk {i}: {}", payload_of(&out));
        }
        let out = send_as(
            state,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_COMMIT_V2_TYPE,
            json!({ "uploadId": upload_id }),
            &key,
        )
        .await;
        assert!(out.status.is_success(), "commit: {}", payload_of(&out));
        let blob_ref = payload_of(&out)["blobRef"].as_str().unwrap().to_string();
        assert_eq!(blob_ref, manifest.blob_ref().unwrap());
        blob_ref
    }

    async fn room_files(state: &AppState, f: &RoomFixture) -> u64 {
        let out = send(
            state,
            vti_rooms::wire::ROOMS_INFO_V3_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            f,
        )
        .await;
        assert!(out.status.is_success(), "info: {}", payload_of(&out));
        payload_of(&out)["usage"]["room"]["files"].as_u64().unwrap()
    }

    async fn put_v2(
        state: &AppState,
        f: &RoomFixture,
        key: &str,
        blobs: &[&str],
    ) -> TrustTaskOutcome {
        send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            json!({
                "roomId": f.room.room_id, "key": key, "presentation": f.as_owner(),
                "cleartext": { "body": "a file" }, "blobs": blobs,
            }),
            f,
        )
        .await
    }

    /// The whole path a member's client takes against the VTC: upload, a record naming the
    /// blob, a 0.2 read naming it back, the download, and the usage it is charged.
    #[tokio::test]
    async fn a_file_is_uploaded_named_read_back_and_counted() {
        use base64::Engine as _;
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let blob_ref = upload(state, &f, 1).await;
        let out = put_v2(state, &f, "doc", &[&blob_ref]).await;
        assert!(out.status.is_success(), "put 0.2: {}", payload_of(&out));

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "doc", "presentation": f.as_owner() }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "get 0.2: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["blobs"], json!([blob_ref]));

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "list 0.5: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["records"][0]["blobs"], json!([blob_ref]));

        let out = send(
            state,
            vti_rooms::wire::ROOMS_BLOBS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "blobRef": blob_ref, "presentation": f.as_owner() }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "blob get: {}", payload_of(&out));
        let download_id = payload_of(&out)["downloadId"].as_str().unwrap().to_string();
        let (chunks, _) = blob(40_000, 1);
        for (i, expected) in chunks.iter().enumerate() {
            let out = send(
                state,
                vti_rooms::wire::ROOMS_BLOBS_CHUNK_TYPE,
                json!({ "downloadId": download_id, "index": i }),
                &f,
            )
            .await;
            assert!(
                out.status.is_success(),
                "download {i}: {}",
                payload_of(&out)
            );
            let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload_of(&out)["data"].as_str().unwrap())
                .unwrap();
            assert_eq!(&data, expected);
        }

        assert_eq!(room_files(state, &f).await, 1);
    }

    /// A record can only name a blob committed in its own room.
    #[tokio::test]
    async fn a_record_naming_an_uncommitted_blob_is_refused_with_the_declared_code() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let (_, never_uploaded) = blob(20_000, 9);
        let out = put_v2(state, &f, "doc", &[&never_uploaded.blob_ref().unwrap()]).await;
        assert!(!out.status.is_success());
        assert_eq!(
            payload_of(&out)["code"],
            "rooms/records/put:blobNotFound",
            "{}",
            payload_of(&out)
        );
    }

    /// A retraction keeps no body, so it keeps no file; a 0.1 rewrite names no blobs, so
    /// it releases them too. Either way the room stops being charged at once.
    #[tokio::test]
    async fn retracting_or_rewriting_a_record_releases_its_file() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let first = upload(state, &f, 1).await;
        assert!(put_v2(state, &f, "a", &[&first]).await.status.is_success());
        let second = upload(state, &f, 2).await;
        assert!(put_v2(state, &f, "b", &[&second]).await.status.is_success());
        assert_eq!(room_files(state, &f).await, 2);

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_CURATE_TYPE,
            json!({
                "roomId": f.room.room_id, "key": "a", "presentation": f.as_owner(),
                "status": "retracted",
            }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "retract: {}", payload_of(&out));
        assert_eq!(
            room_files(state, &f).await,
            1,
            "the retraction released its file"
        );

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            json!({
                "roomId": f.room.room_id, "key": "b", "presentation": f.as_owner(),
                "cleartext": { "body": "no file any more" },
            }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "0.1 rewrite: {}", payload_of(&out));
        assert_eq!(
            room_files(state, &f).await,
            0,
            "a 0.1 rewrite released its file"
        );
    }

    /// A proxied upload's chunks come from the key its begin named. Anyone else sending to
    /// it is told there is no such upload, which says nothing about whether one exists.
    #[tokio::test]
    async fn only_the_uploader_can_send_chunks_to_an_upload() {
        use base64::Engine as _;
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let (chunks, manifest) = blob(20_000, 3);
        let key = vti_rooms_dtg::test_support::Party::new();
        let out = send(
            state,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_BEGIN_V2_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(), "manifest": manifest,
                    "uploadKey": key.did }),
            &f,
        )
        .await;
        let upload_id = payload_of(&out)["uploadId"].as_str().unwrap().to_string();

        let d = doc(
            state,
            vti_rooms::wire::ROOMS_BLOBS_UPLOAD_CHUNK_V2_TYPE,
            json!({
                "uploadId": upload_id, "index": 0,
                "digestMultibase": vti_rooms::files::digest_multibase(&chunks[0]),
                "data": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&chunks[0]),
            }),
            &f.agent.did,
            &f.agent.secret_multibase,
        )
        .await;
        let presenter = spine_presenter(state, &d).await;
        let out = super::dispatch(state, d, &presenter).await;
        assert_eq!(
            payload_of(&out)["code"],
            "rooms/blobs/upload/chunk:notFound",
            "{}",
            payload_of(&out)
        );
    }

    /// `rooms/records/put/0.3` consumer item 11, as room-host holds it: an open room's
    /// provenance and expiry are stored and served back exactly as received, a passed
    /// `validUntil` is not acted on, and 0.2 still refuses those members in its closed
    /// `cleartext`.
    #[tokio::test]
    async fn put_0_3_provenance_is_stored_and_served_as_received() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let cleartext = json!({
            "body": "Pushed back twice on list price.",
            "basis": "inferred",
            "confidence": 0.6,
            "evidence": [{ "kind": "credential", "credentialId": "urn:uuid:1" }],
            "validFor": { "note": "renewal negotiation only" },
            "validUntil": "2020-01-01T00:00:00+00:00"
        });
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner(),
                    "cleartext": cleartext }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "put 0.3: {}", payload_of(&out));

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "note", "presentation": f.as_owner() }),
            &f,
        )
        .await;
        let got = payload_of(&out);
        let served = if got["cleartext"].is_null() {
            got["record"]["cleartext"].clone()
        } else {
            got["cleartext"].clone()
        };
        assert_eq!(served, cleartext, "{got}");
    }

    /// `rooms/records/put/0.5`, `list/0.6` and `get/0.3` on the VTC's host, as room-host
    /// serves them (trust-tasks-tf #1027): an open record's kind and reply stored as
    /// received, and the host's record times served on the new reads only.
    #[tokio::test]
    async fn put_0_5_list_0_6_and_get_0_3_serve_kind_and_record_times() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());

        let cleartext = json!({
            "body": "agreed",
            "kind": "message",
            "inReplyTo": { "key": "m0" },
            "writtenAt": "2026-11-05T10:00:00Z"
        });
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
            json!({ "roomId": f.room.room_id, "key": "m1", "presentation": f.as_owner(),
                    "cleartext": cleartext }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "put 0.5: {}", payload_of(&out));

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_LIST_V6_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
            &f,
        )
        .await;
        let listing = payload_of(&out);
        let row = &listing["records"][0];
        assert_eq!(row["kind"], "message", "{listing}");
        assert_eq!(row["createdBy"], f.owner.did.as_str(), "{listing}");
        assert!(row["createdAt"].is_string() && row["createdAt"] == row["bodyStoredAt"]);

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_GET_V3_TYPE,
            json!({ "roomId": f.room.room_id, "key": "m1", "presentation": f.as_owner() }),
            &f,
        )
        .await;
        let got = payload_of(&out);
        assert_eq!(got["cleartext"], cleartext, "{got}");
        assert_eq!(got["createdAt"], row["createdAt"], "{got}");

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_GET_V2_TYPE,
            json!({ "roomId": f.room.room_id, "key": "m1", "presentation": f.as_owner() }),
            &f,
        )
        .await;
        assert!(payload_of(&out).get("createdAt").is_none());

        // A shape the schema refuses is malformed.
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
            json!({ "roomId": f.room.room_id, "key": "m2", "presentation": f.as_owner(),
                    "cleartext": { "body": "", "kind": "Not-A-Kind" } }),
            &f,
        )
        .await;
        assert!(!out.status.is_success());
        assert_eq!(payload_of(&out)["code"], "malformedRequest");
    }

    /// `rooms/records/list/0.7` on the VTC's host, as room-host serves it (trust-tasks-tf
    /// #1088): newest first from the head, paging down, and a cursor refused with the
    /// declared `invalidCursor` under the other order.
    #[tokio::test]
    async fn list_0_7_serves_newest_first_and_binds_its_cursor_to_the_order() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        for key in ["m0", "m1", "m2"] {
            let out = send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
                json!({ "roomId": f.room.room_id, "key": key, "presentation": f.as_owner(),
                        "cleartext": { "body": key } }),
                &f,
            )
            .await;
            assert!(out.status.is_success(), "put: {}", payload_of(&out));
        }
        let list = |extra: Value| {
            let mut payload = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
            for (k, v) in extra.as_object().unwrap() {
                payload[k] = v.clone();
            }
            send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_LIST_V7_TYPE,
                payload,
                &f,
            )
        };
        let keys = |p: &Value| -> Vec<String> {
            p["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["key"].as_str().unwrap().to_string())
                .collect()
        };

        let head = payload_of(&list(json!({ "order": "newestFirst", "limit": 2 })).await);
        assert_eq!(keys(&head), ["m2", "m1"], "{head}");
        let cursor = head["nextCursor"]
            .as_str()
            .expect("one remains")
            .to_string();
        let rest = payload_of(
            &list(json!({ "order": "newestFirst", "limit": 2, "cursor": cursor })).await,
        );
        assert_eq!(keys(&rest), ["m0"], "{rest}");
        assert!(rest.get("nextCursor").is_none(), "{rest}");

        let out = list(json!({ "order": "oldestFirst", "cursor": cursor })).await;
        assert!(!out.status.is_success());
        assert_eq!(
            payload_of(&out)["code"],
            vti_specs::rooms::records::list::v0_7::error_codes::INVALID_CURSOR.to_string()
        );
    }

    /// `rooms/records/list/0.8` and `rooms/info/0.5` on the community's host
    /// (trust-tasks-tf #1289): load older from a version, a cursor bound to its bounds, and
    /// the community's own per-record limit — the 65,536-byte document default — stated.
    #[tokio::test]
    async fn list_0_8_loads_older_and_info_0_5_states_the_record_limit() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        for key in ["m0", "m1", "m2", "m3"] {
            let out = send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
                json!({ "roomId": f.room.room_id, "key": key, "presentation": f.as_owner(),
                        "cleartext": { "body": key } }),
                &f,
            )
            .await;
            assert!(out.status.is_success(), "put: {}", payload_of(&out));
        }
        let list = |extra: Value| {
            let mut payload = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
            for (k, v) in extra.as_object().unwrap() {
                payload[k] = v.clone();
            }
            send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_LIST_V8_TYPE,
                payload,
                &f,
            )
        };
        let versions = |p: &Value| -> Vec<u64> {
            p["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["version"].as_u64().unwrap())
                .collect()
        };

        let head = payload_of(&list(json!({ "order": "newestFirst", "limit": 2 })).await);
        let lowest = *versions(&head).iter().min().expect("two rows");
        let older = payload_of(
            &list(json!({ "order": "newestFirst", "limit": 1, "beforeVersion": lowest })).await,
        );
        assert_eq!(versions(&older).len(), 1, "{older}");
        assert!(versions(&older)[0] < lowest, "{older}");
        let cursor = older["nextCursor"]
            .as_str()
            .expect("one remains")
            .to_string();
        let out = list(json!({ "order": "newestFirst", "cursor": cursor })).await;
        assert!(!out.status.is_success());
        assert_eq!(
            payload_of(&out)["code"],
            vti_specs::rooms::records::list::v0_8::error_codes::INVALID_CURSOR.to_string()
        );

        let info = payload_of(
            &send(
                state,
                vti_rooms::wire::ROOMS_INFO_V5_TYPE,
                json!({ "roomId": f.room.room_id, "presentation": f.as_owner() }),
                &f,
            )
            .await,
        );
        assert_eq!(info["maxRecordDocumentBytes"], 65_536, "{info}");
        assert_eq!(info["maxChunkSize"], 262_144, "{info}");
        assert_eq!(info["signalDelay"], "randomised", "{info}");
    }

    /// VTI-ACL-110 on the community's host: get/0.4 holds a read to the purposes the
    /// presented chain grants, refuses another with `purposeNotGranted`, and records the
    /// purpose served in the room's audit entry (VTI-ACL-106).
    #[tokio::test]
    async fn vti_acl_110_get_0_4_is_held_to_the_chain_purposes() {
        use dtg_credentials::purposes::PurposeScope;
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PUT_V3_TYPE,
            json!({ "roomId": f.room.room_id, "key": "k", "presentation": f.as_owner(),
                    "cleartext": { "body": "for one purpose" } }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));

        let presentation = f
            .as_agent_for(PurposeScope::listed(["taskExecution"]))
            .await;
        let (f, presentation) = (&f, &presentation);
        let as_agent = |purpose: &str| {
            let payload = json!({ "roomId": f.room.room_id, "key": "k",
                                  "presentation": &presentation, "purpose": purpose });
            async move {
                let d = doc(
                    state,
                    vti_rooms::wire::ROOMS_RECORDS_GET_V4_TYPE,
                    payload,
                    &f.agent.did,
                    &f.agent.secret_multibase,
                )
                .await;
                let presenter = spine_presenter(state, &d).await;
                super::dispatch(state, d, &presenter).await
            }
        };

        let out = as_agent("taskExecution").await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["cleartext"]["body"], "for one purpose");

        let out = as_agent("analytics").await;
        let refused = payload_of(&out);
        assert_eq!(
            refused["code"], "rooms/records/get:purposeNotGranted",
            "{refused}"
        );
        assert_eq!(
            refused["details"],
            json!({ "purposeNamed": true, "purpose": "analytics" })
        );
    }

    /// Records every `rooms/changed` signal; reaches every address.
    #[derive(Default)]
    struct Signals(std::sync::Mutex<Vec<(String, Value)>>);

    #[async_trait::async_trait]
    impl vti_rooms::watch::Signals for Signals {
        async fn reachable(&self, _address: &str) -> bool {
            true
        }
        async fn send_changed(&self, address: &str, payload: Value) -> Result<(), String> {
            self.0.lock().unwrap().push((address.into(), payload));
            Ok(())
        }
    }

    /// `rooms/watch/0.1` on the VTC's host, as room-host serves it: armed as a listing is
    /// authorized, one put fires one content-free signal and disarms the watch.
    #[tokio::test]
    async fn a_watch_is_signalled_once_when_a_put_moves_the_room() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        let signals = std::sync::Arc::new(Signals::default());
        state.room_watches.set_signals(signals.clone());
        state.room_watches.set_signal_delay_ms(10, 20);

        let watch = vti_rooms::watch::WATCH_TYPE;
        let out = send(
            state,
            watch,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                    "address": "did:key:z6MkWatchAddress", "sinceVersion": 0 }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "watch: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["armed"], true);

        for key in ["m1", "m2"] {
            let out = send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE,
                json!({ "roomId": f.room.room_id, "key": key, "presentation": f.as_owner(),
                        "cleartext": { "body": "hi" } }),
                &f,
            )
            .await;
            assert!(out.status.is_success(), "put: {}", payload_of(&out));
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let sent = signals.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "one signal per arming: {sent:?}");
        assert_eq!(sent[0].0, "did:key:z6MkWatchAddress");
        assert_eq!(sent[0].1["roomId"], f.room.room_id.as_str());
    }

    /// Put/0.5 Host item 15, `[rooms] refuse_rewrites_by_others`: on by default, a message's
    /// new version from anyone but its original author is `permissionDenied`; `false`
    /// accepts it.
    #[tokio::test]
    async fn a_message_is_rewritten_only_by_its_original_author_unless_configured_off() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        assert!(state.config.read().await.rooms.refuses_rewrites_by_others());

        let put = |body: &'static str| {
            json!({ "roomId": f.room.room_id, "key": "m1", "presentation": f.as_owner(),
                    "cleartext": { "body": body, "kind": "message" } })
        };
        let uri = vti_rooms::wire::ROOMS_RECORDS_PUT_V5_TYPE;
        assert!(send(state, uri, put("hi"), &f).await.status.is_success());
        assert!(send(state, uri, put("hi!"), &f).await.status.is_success());

        // The fixture has one writer, so the original author is changed where it is kept.
        let mut stored = storage::get_record(&state.room_records_ks, &f.room.room_id, "m1")
            .await
            .unwrap();
        stored.created_by = Some("did:key:z6MkSomeoneElse".into());
        state
            .room_records_ks
            .insert(storage::record_storage_key(&f.room.room_id, "m1"), &stored)
            .await
            .unwrap();

        let out = send(state, uri, put(""), &f).await;
        assert!(!out.status.is_success());
        assert_eq!(
            payload_of(&out)["code"],
            "permissionDenied",
            "{}",
            payload_of(&out)
        );

        state.config.write().await.rooms.refuse_rewrites_by_others = Some(false);
        let out = send(state, uri, put(""), &f).await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
    }

    /// `rooms/records/put/0.4` Host item 12 on the VTC's host, as room-host holds it: on an
    /// open room a `blobs` the cleartext does not describe is `malformedRequest`, checked
    /// before `blobNotFound` — and a record whose keyed file names its blob passes that check
    /// and reaches the blob lookup.
    #[tokio::test]
    async fn put_0_4_checks_an_open_records_blobs_against_its_file() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        let blob_ref = "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR";
        let file = json!({
            "fileId": "q0Kf7m3xV2s9Yh1cT8bN4wL6pR5dE2uJ7aZ0iO3gH1k",
            "name": "brochure-2026.pdf",
            "mediaType": "application/pdf",
            "size": 3000,
            "digest": "zQmeX7fPr6A8m5jF9XKfXgGv3cP4qTn2Cb6XnPLtE9hVjqD",
            "epoch": 1,
            "segmentSize": 65520,
            "blobRef": blob_ref,
            "fileKey": "Xv4Qn8pL2mW7rT1yU9sK3dF6gH0jB5cZ8aE2iO4uY7w",
        });
        let put = |cleartext: Value| {
            send(
                state,
                vti_rooms::wire::ROOMS_RECORDS_PUT_V4_TYPE,
                json!({ "roomId": f.room.room_id, "key": "brochure", "presentation": f.as_owner(),
                        "cleartext": cleartext, "blobs": [blob_ref] }),
                &f,
            )
        };

        let out = put(json!({ "body": "x" })).await;
        let refused = payload_of(&out).to_string();
        assert!(!out.status.is_success(), "{refused}");
        assert!(refused.contains("malformedRequest"), "{refused}");

        let out = put(json!({ "body": "", "file": file })).await;
        let refused = payload_of(&out).to_string();
        assert!(!out.status.is_success(), "{refused}");
        assert!(refused.contains("blobNotFound"), "{refused}");
    }

    /// The record-retention tasks on the VTC's host, as room-host holds them
    /// (trust-tasks-tf #868): create 0.2 records and echoes the rule; a prune removes only
    /// what it makes eligible and leaves its mark, which list 0.3, `headVersion` and info
    /// 0.2 report; a change is conditional on the rule in force.
    #[tokio::test]
    async fn record_retention_and_prune_behave_as_on_room_host() {
        const DAY: u64 = 24 * 60 * 60;
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        let retention = json!({ "tombstoneDays": 30, "recordDays": 365 });
        // The community's own policy and member row, as `create` sets them up.
        seed_creator(state, &f).await;
        let out = send(
            state,
            vti_rooms::wire::ROOMS_CREATE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did,
                    "visibility": "open", "recordRetention": retention }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "create 0.2: {}", payload_of(&out));
        assert_eq!(payload_of(&out)["recordRetention"], retention);

        let aged = |key: &'static str, age: u64, retract: bool| {
            let state = state.clone();
            let room_id = f.room.room_id.clone();
            async move {
                let at = now() - age * DAY;
                let record = Record {
                    key: key.into(),
                    version: 0,
                    epoch: None,
                    status: RecordStatus::Active,
                    pinned: false,
                    sealed: None,
                    nonce: None,
                    sealed_version: None,
                    cleartext: Some(json!({ "body": key })),
                    author: None,
                    updated_at: 0,
                    created_at: None,
                    created_by: None,
                    body_stored_at: None,
                };
                storage::put_record(
                    &state.rooms_ks,
                    &state.room_records_ks,
                    &room_id,
                    record,
                    None,
                    at,
                )
                .await
                .unwrap();
                if retract {
                    storage::curate_record(
                        &state.rooms_ks,
                        &state.room_records_ks,
                        &room_id,
                        key,
                        storage::Curation {
                            status: Some(RecordStatus::Retracted),
                            ..Default::default()
                        },
                        at,
                    )
                    .await
                    .unwrap();
                }
            }
        };
        aged("old-tomb", 40, true).await;
        aged("young-tomb", 10, true).await;
        aged("old-active", 400, false).await;
        aged("fresh", 0, false).await;

        let prune = |dry: bool| {
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                    "kinds": ["retracted", "aged"], "reason": "the agreed retention",
                    "dryRun": dry })
        };
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PRUNE_V2_TYPE,
            prune(true),
            &f,
        )
        .await;
        assert_eq!(payload_of(&out)["removed"], 2, "{}", payload_of(&out));
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_PRUNE_V2_TYPE,
            prune(false),
            &f,
        )
        .await;
        let done = payload_of(&out);
        assert_eq!(done["removed"], 2, "{done}");
        let mark = done["prune"].clone();

        let read = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_LIST_V5_TYPE,
            read.clone(),
            &f,
        )
        .await;
        let listing = payload_of(&out);
        assert_eq!(listing["records"].as_array().unwrap().len(), 2, "{listing}");
        assert_eq!(listing["lastPrune"], mark);
        assert_eq!(listing["headVersion"], mark["version"]);
        let out = send(state, vti_rooms::wire::ROOMS_INFO_V3_TYPE, read.clone(), &f).await;
        let info = payload_of(&out);
        assert_eq!(info["recordRetention"], retention, "{info}");
        assert_eq!(info["lastPrune"], mark);

        let out = send(
            state,
            vti_rooms::wire::ROOMS_RECORDS_RETENTION_SET_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                    "recordRetention": {}, "expectedRetention": { "tombstoneDays": 1 },
                    "reason": "stale" }),
            &f,
        )
        .await;
        assert_eq!(
            payload_of(&out)["code"],
            "rooms/records/retention/set:retentionConflict",
            "{}",
            payload_of(&out)
        );
    }

    /// The room's signal delay on the VTC's host, as on room-host (trust-tasks-tf #1084):
    /// `rooms/create/0.3` records and echoes it, `rooms/info/0.4` serves it,
    /// `rooms/signal-delay/set/0.1` takes `admin`, answers the setting it replaced, repeats
    /// harmlessly and is audited — and the watches then signal with no wait.
    #[tokio::test]
    async fn the_signal_delay_is_set_served_and_audited_as_on_room_host() {
        let tv = crate::test_support::TestVtc::builder()
            .with_audit(true)
            .build()
            .await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        seed_creator(state, &f).await;
        let out = send(
            state,
            vti_rooms::wire::ROOMS_CREATE_V3_TYPE,
            json!({ "roomId": f.room.room_id, "ownerDid": f.room.owner_did,
                    "visibility": "open" }),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "create 0.3: {}", payload_of(&out));
        assert_eq!(
            payload_of(&out)["signalDelay"],
            "randomised",
            "always echoed"
        );
        let read = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
        let info = |state: &AppState| {
            let state = state.clone();
            let read = read.clone();
            let f = &f;
            async move { payload_of(&send(&state, vti_rooms::wire::ROOMS_INFO_V4_TYPE, read, f).await) }
        };
        assert_eq!(info(state).await["signalDelay"], "randomised");

        // `read` is not enough (item 1): the agent's chain is read-only.
        let d = doc(
            state,
            vti_rooms::wire::ROOMS_SIGNAL_DELAY_SET_TYPE,
            json!({ "roomId": f.room.room_id, "presentation": f.as_agent(),
                    "signalDelay": "none", "reason": "a conversation" }),
            &f.agent.did,
            &f.agent.secret_multibase,
        )
        .await;
        let presenter = spine_presenter(state, &d).await;
        let out = super::dispatch(state, d, &presenter).await;
        assert!(!out.status.is_success(), "{}", payload_of(&out));
        assert!(!audit_rows(state).await.contains("RoomSignalDelay"));
        assert_eq!(info(state).await["signalDelay"], "randomised");

        let set = |delay: &str| {
            json!({ "roomId": f.room.room_id, "presentation": f.as_owner(),
                    "signalDelay": delay, "reason": "the team's live conversation" })
        };
        let out = send(
            state,
            vti_rooms::wire::ROOMS_SIGNAL_DELAY_SET_TYPE,
            set("none"),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(
            payload_of(&out),
            json!({ "roomId": f.room.room_id, "signalDelay": "none", "previous": "randomised" })
        );
        let rows = audit_rows(state).await;
        assert!(rows.contains("RoomSignalDelay"), "{rows}");
        assert!(rows.contains("the team's live conversation"), "{rows}");
        // A repeat changes nothing (item 4).
        let out = send(
            state,
            vti_rooms::wire::ROOMS_SIGNAL_DELAY_SET_TYPE,
            set("none"),
            &f,
        )
        .await;
        assert!(out.status.is_success(), "{}", payload_of(&out));
        assert_eq!(payload_of(&out)["previous"], "none");
        assert_eq!(info(state).await["signalDelay"], "none");
        // 0.3 still answers, without it.
        let out = send(state, vti_rooms::wire::ROOMS_INFO_V3_TYPE, read.clone(), &f).await;
        assert!(payload_of(&out).get("signalDelay").is_none());
    }

    /// `rooms/epoch/prune/0.2` and `rooms/epoch/chain/0.2` on the VTC's host, as on
    /// room-host (trust-tasks-tf #869): the floor is kept, returned and served, and no rung
    /// at or below it is served at either version.
    #[tokio::test]
    async fn the_epoch_floor_is_kept_and_served_as_on_room_host() {
        let tv = build_test_vtc().await;
        let state = &tv.state;
        let f = RoomFixture::new(Visibility::Open).await;
        assert!(create(state, &f).await.status.is_success());
        for epoch in 2..=4u32 {
            let out = send(
                state,
                vti_rooms::wire::ROOMS_EPOCH_MINT_TYPE,
                json!({ "roomId": f.room.room_id, "epoch": epoch, "presentation": f.as_owner(),
                        "link": { "epoch": epoch, "wrapped": format!("d3JhcHBlZA{epoch}"),
                                  "nonce": "bm9uY2U" } }),
                &f,
            )
            .await;
            assert!(
                out.status.is_success(),
                "mint {epoch}: {}",
                payload_of(&out)
            );
        }
        let out = send(
            state,
            vti_rooms::wire::ROOMS_EPOCH_PRUNE_V2_TYPE,
            json!({ "roomId": f.room.room_id, "beforeEpoch": 3, "presentation": f.as_owner(),
                    "reason": "the agreed window" }),
            &f,
        )
        .await;
        let pruned = payload_of(&out);
        assert_eq!(pruned["epochFloor"], 2, "{pruned}");
        assert_eq!(pruned["earliestRung"], 3);

        let read = json!({ "roomId": f.room.room_id, "presentation": f.as_owner() });
        let out = send(state, vti_rooms::wire::ROOMS_EPOCH_CHAIN_V2_TYPE, read, &f).await;
        let chain = payload_of(&out);
        assert_eq!(chain["epochFloor"], 2, "{chain}");
        let epochs: Vec<u64> = chain["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["epoch"].as_u64().unwrap())
            .collect();
        assert_eq!(epochs, [4, 3]);
    }
}
