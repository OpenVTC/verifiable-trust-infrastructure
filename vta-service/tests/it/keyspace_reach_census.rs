//! Which production files reach each of `AppState`'s keyspace handles.
//!
//! # What this is guarding
//!
//! Every handler receives the whole `AppState`, so a defect in calendar code
//! can read sessions or keys as easily as calendar entries: the store's
//! boundaries are not the code's. The post-quantum design note (§5.8.3) ends
//! that by giving each subsystem only its own keyspaces. This census is its
//! first step. It freezes today's reach so it cannot spread while the
//! narrowing happens: a file that starts reaching a keyspace it did not reach
//! before fails here and has to be a reviewed decision.
//!
//! "Reaches" means the file names the handle on an `AppState` (`state.x_ks`,
//! or `s.x_ks` in the `From<&AppState>` constructors of narrower deps). Test
//! modules, `*_tests.rs` and `test_support` are not production and are not
//! counted.
//!
//! # When it fails
//!
//! - **NEW:** a file reaches a keyspace it did not. Prefer taking the narrower
//!   deps struct the owning subsystem already offers, or an operation of that
//!   subsystem, over the handle itself. If the reach is right, add the file
//!   to that keyspace's list and say why in the PR.
//! - **GONE:** a file no longer reaches a keyspace. Thank you: remove it from
//!   the list so the reach cannot silently grow back.

use super::source_scan::production_part;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// `(AppState keyspace field, the production files that reach it)`.
const REACH: &[(&str, &[&str])] = &[
    ("accepted_ids_ks", &[]),
    (
        "acl_ks",
        &[
            "vta-service/src/auth/backend.rs",
            // The caller as it stands when its request acts (VTI-ACL-001).
            "vta-service/src/auth/standing.rs",
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/auth.rs",
            // A notice is sent only while its holder still owes the answer (VTI-KEY-228).
            "vta-service/src/messaging/push.rs",
            "vta-service/src/messaging/router.rs",
            // Whether a message's sender is known, for its place among the inbound.
            "vta-service/src/messaging/service.rs",
            "vta-service/src/operations/attestation.rs",
            "vta-service/src/operations/calendar.rs",
            "vta-service/src/operations/calendar_connectors/mod.rs",
            "vta-service/src/operations/collection.rs",
            // A credential lasts no longer than the caller's own entry.
            "vta-service/src/operations/credentials.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/holder_guard.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/key_authority.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/notifications.rs",
            "vta-service/src/operations/passkey_requirement.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/preconditions.rs",
            "vta-service/src/operations/provision_integration/rollover.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/operations/room_issuance.rs",
            "vta-service/src/operations/room_member.rs",
            "vta-service/src/operations/room_oracle.rs",
            "vta-service/src/operations/standing_documents.rs",
            "vta-service/src/operations/subject_authority.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/routes/bootstrap.rs",
            "vta-service/src/trust_tasks/acl.rs",
            "vta-service/src/trust_tasks/auth.rs",
            "vta-service/src/trust_tasks/collection.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/device.rs",
            "vta-service/src/trust_tasks/discovery.rs",
            // The caller's entry's own step-up requirement (VTI-ACL-002).
            "vta-service/src/trust_tasks/entry_step_up.rs",
            "vta-service/src/trust_tasks/external.rs",
            "vta-service/src/trust_tasks/hcp.rs",
            "vta-service/src/trust_tasks/health.rs",
            // Notices of a held-key change and the holder's answers (VTI-KEY-228).
            "vta-service/src/trust_tasks/held_changes.rs",
            "vta-service/src/trust_tasks/helpers.rs",
            "vta-service/src/trust_tasks/keys.rs",
            "vta-service/src/trust_tasks/memory.rs",
            // Whether a caller whose proof set is remembered has an entry.
            "vta-service/src/trust_tasks/mod.rs",
            "vta-service/src/trust_tasks/persona.rs",
            "vta-service/src/trust_tasks/policy_gate.rs",
            "vta-service/src/trust_tasks/provision_integration.rs",
            "vta-service/src/trust_tasks/room_act.rs",
            "vta-service/src/trust_tasks/room_key_watch.rs",
            "vta-service/src/trust_tasks/room_owner.rs",
            "vta-service/src/trust_tasks/room_owner_group.rs",
            "vta-service/src/trust_tasks/room_owner_retire.rs",
            "vta-service/src/trust_tasks/room_owner_revoke.rs",
            // The gate asks whether a request gives an entry more rights.
            "vta-service/src/trust_tasks/same_act.rs",
            "vta-service/src/trust_tasks/step_up.rs",
            "vta-service/src/trust_tasks/task_consent.rs",
            "vta-service/src/trust_tasks/vault.rs",
        ],
    ),
    (
        "app_state_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/app_state.rs",
        ],
    ),
    (
        "audit_checkpoint_ks",
        &["vta-service/src/operations/audit_checkpoint.rs"],
    ),
    (
        "audit_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/audit_checkpoint.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/did_webvh/holder_guard.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/subject_exposure.rs",
            "vta-service/src/trust_tasks/audit.rs",
        ],
    ),
    (
        "backup_bundles_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/routes/backup_blob.rs",
            "vta-service/src/trust_tasks/backup.rs",
        ],
    ),
    (
        "calendar_ks",
        &[
            "vta-service/src/operations/agenda.rs",
            "vta-service/src/operations/calendar.rs",
            "vta-service/src/operations/calendar_connectors/mod.rs",
            "vta-service/src/operations/findtime.rs",
            "vta-service/src/operations/hosted_invitations.rs",
            "vta-service/src/operations/invited_events.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/poll_answering.rs",
            "vta-service/src/trust_tasks/calendar.rs",
            "vta-service/src/trust_tasks/calendar_agenda.rs",
            "vta-service/src/trust_tasks/calendar_connectors.rs",
            "vta-service/src/trust_tasks/findtime.rs",
            "vta-service/src/trust_tasks/hosted_events.rs",
            "vta-service/src/trust_tasks/hosted_invitations.rs",
        ],
    ),
    (
        "collection_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/collector.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/did_webvh/holder_guard.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/acl.rs",
            "vta-service/src/trust_tasks/provision_integration.rs",
        ],
    ),
    (
        "consent_approvers_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/consent.rs",
        ],
    ),
    (
        "consent_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/consent.rs",
        ],
    ),
    (
        "contexts_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/calendar.rs",
            "vta-service/src/operations/calendar_connectors/mod.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/credential_exchange.rs",
            "vta-service/src/operations/credentials.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/dids/mod.rs",
            "vta-service/src/operations/findtime.rs",
            "vta-service/src/operations/hosted_invitations.rs",
            "vta-service/src/operations/key_authority.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/pcs.rs",
            "vta-service/src/operations/pcs_member.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/operations/provision_integration/mint.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/preconditions.rs",
            "vta-service/src/operations/provision_integration/rollover.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/operations/room_issuance.rs",
            // What the retirement of a DID asks for: the contexts that act as it, and its log.
            "vta-service/src/operations/room_retirement_rights.rs",
            "vta-service/src/operations/standing_documents.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/routes/did_webvh.rs",
            "vta-service/src/routes/self_hosted_did.rs",
            "vta-service/src/server.rs",
            "vta-service/src/trust_tasks/acl.rs",
            "vta-service/src/trust_tasks/calendar.rs",
            "vta-service/src/trust_tasks/calendar_agenda.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/credential_exchange.rs",
            "vta-service/src/trust_tasks/did_templates.rs",
            "vta-service/src/trust_tasks/external.rs",
            "vta-service/src/trust_tasks/findtime.rs",
            "vta-service/src/trust_tasks/hcp.rs",
            "vta-service/src/trust_tasks/keys.rs",
            // Lists the node's contexts to decide an operation that reaches
            // every context in each of them (VTI-APV-001, VTI-APV-006).
            "vta-service/src/trust_tasks/policy_gate.rs",
            "vta-service/src/trust_tasks/services.rs",
            "vta-service/src/trust_tasks/vault.rs",
            "vta-service/src/trust_tasks/webs.rs",
        ],
    ),
    (
        "did_templates_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/preconditions.rs",
            "vta-service/src/operations/provision_integration/templates.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/did_templates.rs",
        ],
    ),
    (
        "dids_plans_ks",
        &[
            // `ExportDeps`: a secrets release reads whose plan a pending
            // retirement is, so a revocation's pending key is withdrawn, never
            // withheld as a decryption hold (VTI-KEY-236; #3476 re-review).
            "vta-service/src/bootstrap_cli.rs",
            // The single-key webvh deps (`WebvhDeps::from_app_state`,
            // `ServiceOpDeps`, `VtaState`): the level-1 update path refuses an
            // identity with a key-role change in flight (#3238 review).
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/protocol/mod.rs",
            // `ProvisionIntegrationDeps`: a key-role template's integration is
            // created through the `vta/dids/create` plan (services at level 2,
            // slice 2).
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/rollover.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/dids_create.rs",
            // `vta/dids/keys/list`: a plan's pending keys and change records.
            "vta-service/src/trust_tasks/dids_keys.rs",
            "vta-service/src/trust_tasks/dids_step_up.rs",
        ],
    ),
    (
        "drains_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/protocol/mod.rs",
        ],
    ),
    (
        "external_accounts_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/external.rs",
        ],
    ),
    (
        "external_secrets_ks",
        &[
            "vta-service/src/operations/calendar_connectors/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/external.rs",
        ],
    ),
    ("idempotency_ks", &["vta-service/src/trust_tasks/mod.rs"]),
    (
        "imported_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/credentials.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/room_issuance.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/keys.rs",
            // A retired room's keys take their stored secrets along.
            "vta-service/src/trust_tasks/room_owner_retire.rs",
            "vta-service/src/trust_tasks/vault.rs",
        ],
    ),
    (
        "internal_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            // A deleted DID's keys take their stored secrets along.
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/room_issuance.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/trust_tasks/keys.rs",
            // A retired room's keys take their stored secrets along.
            "vta-service/src/trust_tasks/room_owner_retire.rs",
        ],
    ),
    (
        "issued_credentials_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/credentials.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
        ],
    ),
    (
        "keys_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/collector.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/calendar_connectors/mod.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/credential_exchange.rs",
            "vta-service/src/operations/credentials.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/dids/mod.rs",
            "vta-service/src/operations/key_authority.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/notifications.rs",
            "vta-service/src/operations/pcs.rs",
            "vta-service/src/operations/pcs_member.rs",
            "vta-service/src/operations/persona.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/operations/provision_integration/mint.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/rollover.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/operations/room_issuance.rs",
            "vta-service/src/operations/subject_exposure.rs",
            // Whose key a revocation ends, for its audit row.
            "vta-service/src/operations/subject_authority.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/routes/attestation.rs",
            "vta-service/src/routes/bootstrap.rs",
            "vta-service/src/routes/did_webvh.rs",
            "vta-service/src/routes/self_hosted_did.rs",
            "vta-service/src/server.rs",
            "vta-service/src/trust_tasks/acl.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/cred_vault.rs",
            "vta-service/src/trust_tasks/credential_exchange.rs",
            "vta-service/src/trust_tasks/external.rs",
            "vta-service/src/trust_tasks/health.rs",
            "vta-service/src/trust_tasks/key_names.rs",
            "vta-service/src/trust_tasks/keys.rs",
            "vta-service/src/trust_tasks/room_group.rs",
            "vta-service/src/trust_tasks/room_list_delivery.rs",
            "vta-service/src/trust_tasks/room_owner.rs",
            "vta-service/src/trust_tasks/room_owner_group.rs",
            "vta-service/src/trust_tasks/room_owner_retire.rs",
            "vta-service/src/trust_tasks/room_owner_revoke.rs",
            "vta-service/src/trust_tasks/seeds.rs",
            "vta-service/src/trust_tasks/services.rs",
            "vta-service/src/trust_tasks/vault.rs",
            "vta-service/src/trust_tasks/webvh.rs",
        ],
    ),
    (
        "memory_ks",
        &[
            "vta-service/src/operations/hcp.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/memory.rs",
        ],
    ),
    (
        "notifications_ks",
        &[
            "vta-service/src/operations/calendar.rs",
            "vta-service/src/operations/findtime.rs",
            "vta-service/src/operations/invited_events.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/notifications.rs",
            "vta-service/src/operations/poll_answering.rs",
        ],
    ),
    (
        "outbox_ks",
        &[
            "vta-service/src/messaging/mediator_wake.rs",
            "vta-service/src/messaging/push.rs",
        ],
    ),
    (
        "passkey_vms_ks",
        &[
            "vta-service/src/operations/passkey_requirement.rs",
            "vta-service/src/routes/passkey_vms.rs",
            "vta-service/src/trust_tasks/passkey_vms.rs",
        ],
    ),
    (
        "pcs_engine_ks",
        &[
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/pcs.rs",
            "vta-service/src/operations/pcs_member.rs",
            "vta-service/src/operations/pcs_voter.rs",
        ],
    ),
    (
        "persona_ks",
        &[
            "vta-service/src/operations/hosted_invitations.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/trust_tasks/persona.rs",
        ],
    ),
    (
        "policy_ks",
        &[
            "vta-service/src/trust_tasks/policy.rs",
            "vta-service/src/trust_tasks/policy_gate.rs",
        ],
    ),
    (
        "room_groups_ks",
        &[
            // Whether a room is sealed: no cleartext write to one is signed.
            "vta-service/src/operations/room_act.rs",
            "vta-service/src/operations/room_member.rs",
            "vta-service/src/trust_tasks/room_act.rs",
            "vta-service/src/trust_tasks/room_catch_up.rs",
            "vta-service/src/trust_tasks/room_group.rs",
            "vta-service/src/trust_tasks/room_key_watch.rs",
            "vta-service/src/trust_tasks/room_label.rs",
            "vta-service/src/trust_tasks/room_list_delivery.rs",
            "vta-service/src/trust_tasks/room_owner.rs",
            "vta-service/src/trust_tasks/room_owner_group.rs",
            "vta-service/src/trust_tasks/room_owner_retire.rs",
            "vta-service/src/trust_tasks/room_owner_revoke.rs",
            "vta-service/src/trust_tasks/room_profile.rs",
            "vta-service/src/trust_tasks/room_read.rs",
            "vta-service/src/trust_tasks/room_read_marker.rs",
        ],
    ),
    (
        "room_invitations_ks",
        &["vta-service/src/trust_tasks/room_group.rs"],
    ),
    (
        "sealed_nonces_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/attestation.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/seal.rs",
            // `vta/contexts/secrets/2.0`: the single use of `sealingKey`, and
            // the v3 seal's bundle id.
            "vta-service/src/trust_tasks/context_secrets_v2.rs",
            "vta-service/src/trust_tasks/external.rs",
        ],
    ),
    (
        "service_state_ks",
        &[
            "vta-service/src/hosting_account.rs",
            "vta-service/src/messaging/router.rs",
            // Which identities accept a proof set
            // (`operations::proof_set_peers`): read to sign a request, learned
            // from a reply or a caller's request.
            "vta-service/src/operations/outbound.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/server.rs",
            "vta-service/src/trust_tasks/device.rs",
            "vta-service/src/trust_tasks/hosting_account.rs",
            "vta-service/src/trust_tasks/mod.rs",
            "vta-service/src/trust_tasks/step_up.rs",
        ],
    ),
    (
        "sessions_ks",
        &[
            "vta-service/src/auth/backend.rs",
            // The caller as it stands when its request acts (VTI-ACL-001).
            "vta-service/src/auth/standing.rs",
            "vta-service/src/messaging/auth.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/routes/auth.rs",
            "vta-service/src/routes/passkey_vms.rs",
            "vta-service/src/trust_tasks/auth.rs",
            "vta-service/src/trust_tasks/dids_step_up.rs",
            // Whether the session's step-up elevation is live (VTI-ACL-002).
            "vta-service/src/trust_tasks/entry_step_up.rs",
            "vta-service/src/trust_tasks/keys.rs",
            "vta-service/src/trust_tasks/passkey_vms.rs",
            "vta-service/src/trust_tasks/step_up.rs",
        ],
    ),
    (
        "snapshot_ks",
        &[
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/protocol/mod.rs",
        ],
    ),
    (
        "task_consent_ks",
        &[
            "vta-service/src/trust_tasks/device.rs",
            "vta-service/src/trust_tasks/hcp.rs",
            "vta-service/src/trust_tasks/hcp_fetch.rs",
            "vta-service/src/trust_tasks/policy_gate.rs",
            "vta-service/src/trust_tasks/task_consent.rs",
            "vta-service/src/trust_tasks/vault.rs",
        ],
    ),
    (
        "trust_task_pushes_ks",
        &[
            "vta-service/src/messaging/mediator_wake.rs",
            "vta-service/src/messaging/push.rs",
            "vta-service/src/operations/hcp.rs",
            "vta-service/src/trust_tasks/hcp.rs",
            "vta-service/src/trust_tasks/hcp_fetch.rs",
            // Notices of a held-key change and the holder's answers (VTI-KEY-228).
            "vta-service/src/trust_tasks/held_changes.rs",
        ],
    ),
    (
        "vault_ks",
        &[
            "vta-service/src/operations/calendar.rs",
            "vta-service/src/operations/credential_exchange.rs",
            // Handed to `operations::vault`, which says whether an entry signs
            // as an identity being moved to `pq`.
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/notifications.rs",
            "vta-service/src/operations/room_oracle.rs",
            "vta-service/src/operations/witness.rs",
            "vta-service/src/trust_tasks/cred_vault.rs",
            "vta-service/src/trust_tasks/credential_exchange.rs",
            // A signed join request is remembered beside the credentials it asks for.
            "vta-service/src/trust_tasks/keys.rs",
            "vta-service/src/trust_tasks/persona.rs",
            "vta-service/src/trust_tasks/vault.rs",
        ],
    ),
    (
        "webs_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/dids/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/persona.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/operations/subject_authority.rs",
            "vta-service/src/self_keys.rs",
            "vta-service/src/server.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            "vta-service/src/trust_tasks/services.rs",
            "vta-service/src/trust_tasks/webs.rs",
        ],
    ),
    (
        "webvh_ks",
        &[
            "vta-service/src/bootstrap_cli.rs",
            "vta-service/src/hosting_account.rs",
            "vta-service/src/operations/key_authority.rs",
            // A notice is sent only while its holder still owes the answer (VTI-KEY-228).
            "vta-service/src/messaging/push.rs",
            "vta-service/src/messaging/router.rs",
            "vta-service/src/operations/collection.rs",
            "vta-service/src/operations/did_attest.rs",
            "vta-service/src/operations/did_webs/mod.rs",
            "vta-service/src/operations/did_webvh/holder_guard.rs",
            "vta-service/src/operations/did_webvh/key_role_append.rs",
            // Who is a party to a held-key change, asked before an approval counts.
            "vta-service/src/operations/did_webvh/key_roles_held.rs",
            "vta-service/src/operations/did_webvh/mod.rs",
            "vta-service/src/operations/did_webvh/own_raise.rs",
            "vta-service/src/operations/dids/mod.rs",
            "vta-service/src/operations/mod.rs",
            "vta-service/src/operations/notifications.rs",
            "vta-service/src/operations/passkey_requirement.rs",
            "vta-service/src/operations/persona.rs",
            "vta-service/src/operations/protocol/mod.rs",
            "vta-service/src/operations/provision_integration/mod.rs",
            "vta-service/src/operations/provision_integration/vta_keys.rs",
            "vta-service/src/operations/provision_integration/webs.rs",
            "vta-service/src/operations/room_anchor.rs",
            // What the retirement of a DID asks for: the contexts that act as it, and its log.
            "vta-service/src/operations/room_retirement_rights.rs",
            "vta-service/src/operations/subject_authority.rs",
            "vta-service/src/operations/subject_exposure.rs",
            "vta-service/src/routes/did_webvh.rs",
            "vta-service/src/routes/passkey_vms.rs",
            "vta-service/src/routes/self_hosted_did.rs",
            "vta-service/src/self_keys.rs",
            "vta-service/src/server.rs",
            "vta-service/src/trust_tasks/contexts.rs",
            // Notices of a held-key change and the holder's answers (VTI-KEY-228).
            "vta-service/src/trust_tasks/held_changes.rs",
            "vta-service/src/trust_tasks/passkey_vms.rs",
            "vta-service/src/trust_tasks/provision_integration.rs",
            "vta-service/src/trust_tasks/services.rs",
            "vta-service/src/trust_tasks/step_up.rs",
            "vta-service/src/trust_tasks/vault.rs",
            "vta-service/src/trust_tasks/webs.rs",
            "vta-service/src/trust_tasks/webvh.rs",
        ],
    ),
    (
        "witness_sessions_ks",
        &["vta-service/src/operations/witness.rs"],
    ),
];

#[test]
fn every_appstate_keyspace_reach_is_listed() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let server = std::fs::read_to_string(workspace.join("vta-service/src/server.rs")).unwrap();
    let fields = appstate_keyspace_fields(&server);
    assert!(
        fields.len() > 30,
        "only {} AppState keyspace fields found: the struct scan is broken",
        fields.len()
    );

    let mut actual: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in rust_files(&workspace.join("vta-service/src")) {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let name = file.file_name().unwrap().to_string_lossy();
        if name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs" {
            continue;
        }
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        for field in reached(&text) {
            if fields.contains(&field) {
                actual.entry(field).or_default().insert(rel.clone());
            }
        }
    }

    let listed: BTreeMap<&str, BTreeSet<&str>> = REACH
        .iter()
        .map(|(f, files)| (*f, files.iter().copied().collect()))
        .collect();
    let mut problems = Vec::new();
    for field in &fields {
        if !listed.contains_key(field.as_str()) {
            problems.push(format!("  UNLISTED keyspace {field}: add it to REACH"));
        }
    }
    for (field, files) in &listed {
        if !fields.contains(*field) {
            problems.push(format!(
                "  STALE keyspace {field}: AppState has no such field"
            ));
        }
        let now = actual.get(*field).cloned().unwrap_or_default();
        for file in &now {
            if !files.contains(file.as_str()) {
                problems.push(format!("  NEW   {file} reaches {field}"));
            }
        }
        for file in files {
            if !now.contains(*file) {
                problems.push(format!(
                    "  GONE  {file} no longer reaches {field} (remove it)"
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "AppState keyspace reach changed. Read the module documentation of \
         tests/it/keyspace_reach_census.rs before updating REACH:\n{}",
        problems.join("\n"),
    );
}

/// The `pub <name>_ks:` fields of `struct AppState`.
fn appstate_keyspace_fields(server: &str) -> BTreeSet<String> {
    let start = server.find("pub struct AppState").expect("AppState");
    let end = start + server[start..].find("\n}\n").expect("AppState end");
    server[start..end]
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("pub ")?;
            let (name, _) = rest.split_once(':')?;
            (name.ends_with("_ks") && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .then(|| name.to_string())
        })
        .collect()
}

/// The `_ks` fields named on a receiver called `state` or `s`, including a field access
/// rustfmt breaks across lines (`state` then `.x_ks` on the next), which a plain search for
/// `state.` would miss.
fn reached(text: &str) -> BTreeSet<String> {
    let text = &joined_field_access(text);
    let bytes = text.as_bytes();
    let mut out = BTreeSet::new();
    for receiver in ["state.", "s."] {
        let mut from = 0;
        while let Some(i) = text[from..].find(receiver) {
            let at = from + i;
            from = at + receiver.len();
            if at > 0 {
                let prev = bytes[at - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' && receiver == "s."
                {
                    continue;
                }
            }
            let ident: String = text[from..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if ident.ends_with("_ks") {
                out.insert(ident);
            }
        }
    }
    out
}

/// `text` with the whitespace before every `.` removed, so `state\n    .x_ks` reads as
/// `state.x_ks`.
fn joined_field_access(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending = String::new();
    for c in text.chars() {
        if c.is_whitespace() {
            pending.push(c);
            continue;
        }
        if c != '.' {
            out.push_str(&pending);
        }
        pending.clear();
        out.push(c);
    }
    out
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push(p);
            }
        }
    }
    out
}

/// A field access rustfmt breaks across lines is still a reach: the census once missed eight.
#[test]
fn a_field_access_broken_across_lines_is_a_reach() {
    let text = "let r = state\n        .keys_ks\n        .get(k);\nlet n = s .vault_ks;";
    let found = reached(text);
    assert!(found.contains("keys_ks"), "{found:?}");
    assert!(found.contains("vault_ks"), "{found:?}");
    assert!(reached("let x = other_state.keys_ks;").is_empty());
}
