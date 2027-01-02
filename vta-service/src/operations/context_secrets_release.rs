//! Releasing a context's secrets without administrative authority:
//! `vta/contexts/secrets` 2.0 under the additive capability
//! `context-secrets-release` (VTI-CTX-030 – VTI-CTX-038).
//!
//! A service that operates as a context's DID needs that DID's private keys at
//! every start. The provisioner fetching them on its behalf should be neither an
//! administrator (VTI-CTX-026) nor a holder of `key-export`, which reaches every
//! key its act scope covers (VTI-VTA-003). This is the one narrow grant that
//! lets it fetch the keys of one context's DID, and nothing else.
//!
//! # Served by 2.0 only
//!
//! A release under the capability is answered only by `vta/contexts/secrets`
//! 2.0, which seals the keys with sealed transfer v3 to the request's
//! `sealingKey` (VTI-CTX-030 item 2, VTI-CTX-035). 1.x carries keys in the
//! clear, and is refused to an entry holding the capability without
//! `key-export` ([`refuse_v1`]). [`decide_v2`], [`deliver`] and [`commit`] are
//! the authorization, delivery and completion layers the 2.0 handler
//! (`trust_tasks::context_secrets_v2`) calls; the seal, the size check and the
//! single use of `sealingKey` are its own.
//!
//! # 2.0 under `key-export`
//!
//! An entry `key-export` entitles is answered under `key-export`, as an
//! export (VTI-CTX-030 item 3, VTI-VTA-003), whether or not it also holds the
//! capability ([`authorize_key_export`]): its scope must cover the context,
//! the task's own refusals apply in their order, each key passes the export
//! door (which checks `key-export` again and audits it under that authority),
//! and the DID is recorded as exported, as 1.0 records it. None of the
//! capability's conditions apply and no holder of record is recorded by an
//! entry, so it takes the DID's `active` keys alone. Sealed the same way and
//! size-checked the same way; not refused over HTTPS, since the seal protects
//! the keys (2.0 *Security*), where the capability is refused there by
//! VTI-CTX-035.
//!
//! # What is checked, in the order VTI-CTX-034 gives
//!
//! 1. (2.0's handler) a `sealingKey` the task rejects: `sealingKeyInvalid`.
//! 2. **Entitlement, before the context is looked up**, each refusal the
//!    framework's `permissionDenied`: the caller's *stored* entry (never the
//!    token) is live and identified, holds `context-secrets-release`, acts in
//!    exactly the context asked for (VTI-CTX-031 item 1), asks by 2.0, and is
//!    carried end to end, TSP or DIDComm (VTI-CTX-035). Then the entry's
//!    `stepUp` (VTI-CTX-036).
//! 3. **The task's own refusals**, to an entitled entry: `notFound`;
//!    `failedPrecondition` (no DID recorded, the DID deactivated, or key
//!    material held for it and every such key withdrawn; a DID with none held
//!    is an empty answer, not a refusal); `notReleasable` (a key that ought to
//!    be in the answer fails VTI-CTX-033 item 5: never-exportable, internal,
//!    marked non-exportable, out of force, or — under the capability — the
//!    DID's update authority).
//! 4. **This section's conditions** (VTI-CTX-033 items 1, 2, 3, 6, 7), each the
//!    same `permissionDenied`: the DID is a durable identity whose log this
//!    node holds and not one the node presents as itself; every key backs a
//!    verification method by the node's own records with the published key,
//!    is derived strictly under a base whose owning context (the deepest base
//!    strictly above, VTI-CTX-037, a deleted child's base included) is this
//!    one, is within the entry's key narrowing, and no identifier of the DID
//!    or the key is an ACL subject. At delivery, the material derived from
//!    each record must be the public key the record holds (item 2).
//!
//! The keys that ought to be in the answer are the DID's keys less those the
//! task leaves out (revoked and retired keys; staged and retiring keys for a
//! requester that is not a holder of record; a retiring key that has no hold)
//! and its `attestation` and `update` keys (VTI-CTX-034). Any of them failing
//! a condition refuses the whole request before a key is loaded.
//!
//! # The decryption hold (VTI-KEY-236, VTI-CTX-033 item 4)
//!
//! A retired or revoked key is refused for every use, at every door, with one
//! exception, served here and nowhere else: a `messaging` key a holder of
//! record holds stays `retiring` until the cache horizon of the entry that
//! removes it, plus the time a message sent then can wait at a mediator, its
//! delivery wait (CONVENTIONS §8), and during that hold its private half goes to
//! the holder of record alone, as `state: retiring` with its `holdUntil`, for
//! decryption only.
//!
//! - **Before the removal is published**, a planned rotation's `messaging`
//!   predecessor past its switch carries its planned hold: `overlapUntil`
//!   plus the cache horizon of the document's current validity period and the
//!   delivery wait. It is
//!   not past its hold while no removal is published, whatever the planned
//!   hold says (§8 "`holdUntil`" item 3).
//! - **When the entry removing it is published**, the activation that retires
//!   its record records its `holdUntil` — that entry's `versionTime` plus its
//!   cache horizon and the delivery wait — and the `entryId`s of the identity's holders of record
//!   as snapshot before the entry was published (`role_keys::HolderSnapshot`,
//!   `role_keys::DecryptionHold`, VTI-KEY-236 item 1), however late the
//!   activation (the reconciler) comes. Until that instant it
//!   is released to a holder of record the hold names, read from the live
//!   record on every request; never after it, and never to an entry that
//!   became a holder later.
//! - A key revoked for compromise has no hold: none is recorded for a change
//!   that revokes anything, so it is released to no one. A signing key has
//!   nothing to decrypt and no hold: a retiring one is withheld. A key a change
//!   being published removes (`retire_pending:`) is withheld until the change
//!   is committed and its hold recorded.
//!
//! Custody admits the key under `InForce::DecryptionHoldToHolder` alone, which
//! only this release reaches (`tests/it/decryption_hold_census.rs`); every
//! other door — `keys/export-secret`, signing, the VTA's own decryption —
//! treats it as retired (VTI-KEY-236 item 4).
//!
//! # One answer
//!
//! Every `permissionDenied` here is the answer a caller without the capability
//! receives: the `key-export` refusal the caller's own entry gets
//! ([`super::keys::ensure_may_export`]). Its text depends on the caller's entry
//! alone, so it never says which condition failed or which entry, DID or key it
//! concerned (VTI-CTX-034, VTI-ACL-009). The reason goes to the audit trail and
//! the log, where an administrator reads it.
//!
//! # Holder of record
//!
//! Before the keys leave, the entry is recorded as a holder of record of the
//! DID by its `entryId` (`vti_common::acl::mark_secrets_holder`, VTI-CTX-035),
//! beside any other holder, in the ACL keyspace and only while the entry is
//! exactly as authorized. Every write of an entry that removes the entry or
//! its capability removes its rows in the same store batch (VTI-CTX-032), so
//! no crash leaves a row behind a removal. The write also requires the entry's
//! holder generation as it read it, which every mark changes: a delivery
//! marking a holder between that write's scan and its commit refuses the
//! write, which reads again and takes the new row too. [`prune_holders`] is
//! the backstop. A row never authorizes a release on its own: each release
//! re-reads the entry and requires the capability live.
//!
//! # Removal audit
//!
//! The same batch records the removal of the capability
//! (`vti_common::acl::CapabilityRemoval`: entry, subject, context, granter),
//! whatever path made it and whether or not the entry released anything;
//! [`audit_capability_removals`] moves each record into the audit log
//! (VTI-CTX-032).
//!
//! # Step-up
//!
//! VTI-CTX-036's "applies the entry's `stepUp`" is decided in [`authorize`]
//! alone: an entry whose `stepUp` names a mode is answered only on a session
//! the step-up ceremony raised. An approval rule on the task's URI is the
//! policy gate's, and adds to it. **The 2.0 handler must be dispatched through
//! the policy gate** (`trust_tasks::policy_gate`), as every consequential task
//! is, so an approval rule an operator sets on `vta/contexts/secrets/2.0`, or
//! an entry's `step_up_approver`, applies on top of this check.
//!
//! # `bundleVersion`
//!
//! Kept over the DID's whole key set, not over what any one caller is given:
//! raised whenever a key of the DID is added, changes state or is withdrawn,
//! `staged` and `retiring` keys included, so every entitled caller asking at
//! the same moment is told the same version (2.0 `bundleVersion`). The key
//! state `scan_keys` reads is the same whoever asks.
//!
//! Proposed by the decision, read only ([`propose_bundle_version`]), and
//! raised by [`commit`] only after the response is known to fit and the bundle
//! is sealed, so a refused or failed release leaves no gap. [`commit`] reads the
//! DID's key state again and requires it to be the one the decision read, then
//! raises the version by compare-and-set against the row the proposal read, so
//! a state read earlier can never take a version a later state was given; a
//! release that loses either is discarded, as an internal error, and the
//! producer retries.
//!
//! # A restore rolls back what this records
//!
//! The `contexts`, `acl` and `sealed_nonces` keyspaces are in the VTA's
//! backup, so a restore brings back each as it was when the backup was taken:
//! `bundleVersion` (`ctx-bundle:`) can then give again a number a release after
//! the backup already gave for another key set; an entry that took delivery
//! after the backup is no longer recorded as a holder of record, so the
//! held-key guard does not count it (and the removal records written since are
//! gone); and a `sealingKey` first presented after the backup can be presented
//! with another document. After a restore, rotate the keys of every DID
//! released since the backup was taken: `bundleVersion` alone does not tell a
//! holder that a restore happened. (A decryption hold, `role_hold:`, is in the
//! `keys` keyspace beside the record it governs, so it comes back with it; a
//! hold whose `holdUntil` passed before the restore stays passed.)
//!
//! # Node-wide refusals
//!
//! Three conditions refuse **every** release on the node, not one request's,
//! because each leaves a key that cannot be ruled out: a key record that
//! cannot be read (or holds another key's record), an ACL subject that is not
//! a DID, and an ACL subject of a key-carrying method that cannot be decoded
//! (a short-form `did:peer:4`). Each is logged with `security_alert` and the
//! fix, naming the row (`alert_node_wide`); the operator note is in
//! `docs/02-vta/integration-guide.md`.

use crate::auth::AuthClaims;
use crate::error::AppError;
#[cfg(feature = "webvh")]
use vta_sdk::did_secrets::SecretEntry;
use vti_common::acl::{AclEntry, ActScope, Capability};
use vti_common::store::KeyspaceHandle;

use super::export::ExportDeps;
use super::keys::ExportChannel;

/// The authority a release under this module is recorded under (VTI-CTX-036).
pub const AUTHORITY: &str = "context-secrets-release";

/// The ACR a satisfied step-up reaches: the one the step-up ceremony grants
/// and the policy gate asks for.
use crate::trust_tasks::step_up::STEP_UP_TARGET_ACR;

/// The context whose DID is the VTA's own (`did_webvh::key_roles` and
/// `did_webs::own_identity` name it alike).
#[cfg(feature = "webvh")]
const OWN_IDENTITY_CONTEXT: &str = "vta";

/// Which version of `vta/contexts/secrets` the request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestVersion {
    /// 1.0 or 1.1: keys in the clear. Never answered under the capability.
    V1,
    /// 2.0: keys sealed to the request's `sealingKey`.
    V2,
}

/// A refusal, by the code `vta/contexts/secrets` 2.0 answers it with.
///
/// Only the code is answered. The condition behind it — which of the
/// entitlement checks, which `failedPrecondition`, which key was not
/// releasable — is in the audit row and the log alone (VTI-CTX-034,
/// VTI-ACL-009), so no variant carries text naming it: `PermissionDenied`
/// carries the one answer the caller's entry gets whatever failed, and the
/// task codes carry nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refused {
    /// The framework's `permissionDenied`: every entitlement refusal and every
    /// condition VTI-CTX-033 adds, one answer.
    PermissionDenied(String),
    /// The entry's `stepUp` is not met.
    StepUpRequired,
    /// `vta/contexts/secrets:notFound`.
    NotFound,
    /// `vta/contexts/secrets:failedPrecondition`.
    FailedPrecondition,
    /// `vta/contexts/secrets:notReleasable`.
    NotReleasable,
    /// The framework's `unavailable`: a change to the DID is not finished, and
    /// the keys its document lists cannot all be given until it is. Nothing is
    /// released, no `bundleVersion` is used, and the producer asks again.
    Unavailable,
    /// The node failed after the decision (a store, the key engine, the audit
    /// log): an internal error, never a refusal. Says nothing more.
    Internal,
}

// The operation-layer reading of a [`Refused`], for callers that speak
// `AppError` (the 1.x refusal, tests). The 2.0 handler answers each as its
// declared code instead (`context_secrets_v2::reject_refused`). Each answer is
// a fixed text per code, so it says nothing about the condition behind it.
impl From<Refused> for AppError {
    fn from(r: Refused) -> Self {
        const PREFIX: &str = "vta/contexts/secrets";
        match r {
            Refused::PermissionDenied(answer) => AppError::Forbidden(answer),
            Refused::StepUpRequired => AppError::StepUpRequired(format!(
                "{PREFIX}: this entry requires a step-up for the release"
            )),
            Refused::NotFound => AppError::NotFound(format!("{PREFIX}: context not found")),
            Refused::FailedPrecondition => AppError::Validation(format!(
                "{PREFIX}: the context's DID cannot be released now"
            )),
            Refused::NotReleasable => {
                AppError::Conflict(format!("{PREFIX}: the DID holds a key no caller may take"))
            }
            Refused::Unavailable => vti_common::error::service_unavailable_error(format!(
                "{PREFIX}: a change to the DID is not finished; ask again later"
            )),
            Refused::Internal => AppError::Internal(format!("{PREFIX}: the release failed")),
        }
    }
}

/// The `state` a released key is given in the 2.0 bundle (2.0 *`state`*,
/// CONVENTIONS §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReleaseState {
    /// Published and current: to every entitled producer.
    Active,
    /// A role key not yet in the DID's document: to the holder of record
    /// alone.
    Staged,
    /// A `messaging` key in its decryption hold (VTI-KEY-236, CONVENTIONS §8):
    /// to a holder of record alone, for decryption only, with its `holdUntil`
    /// (Unix seconds) — the end recorded when the entry removing it was
    /// published, or its planned hold while that entry is not.
    Retiring {
        /// `holdUntil`, Unix seconds.
        hold_until: i64,
    },
}

impl ReleaseState {
    /// The 2.0 `state` name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Staged => "staged",
            Self::Retiring { .. } => "retiring",
        }
    }
}

/// One key a release hands over.
#[derive(Debug)]
pub struct PlannedKey {
    kid: String,
    record: vta_sdk::keys::KeyRecord,
    state: ReleaseState,
}

impl PlannedKey {
    /// The id the bundle names it by (a method of the context's DID).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Its record.
    pub fn record(&self) -> &vta_sdk::keys::KeyRecord {
        &self.record
    }

    /// Whether it is `staged` (a role key not yet in the DID's document,
    /// released to the holder of record only); otherwise `active`.
    pub fn is_staged(&self) -> bool {
        self.state == ReleaseState::Staged
    }

    /// The `state` the bundle gives it.
    pub fn state(&self) -> ReleaseState {
        self.state
    }
}

/// What [`authorize`] decided: the DID and its keys, checked, none loaded.
///
/// Its fields are private and it is not `Clone`: only [`authorize`] makes one
/// and only [`deliver`] consumes one, so a delivery cannot be handed keys the
/// decision did not check.
#[derive(Debug)]
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub struct ReleasePlan {
    context_id: String,
    did: String,
    entry_id: String,
    binding: String,
    keys: Vec<PlannedKey>,
    /// The entry's stored bytes as authorized: the holder of record is written
    /// only while the entry is still exactly these (VTI-CTX-032, VTI-CTX-035).
    entry_bytes: Vec<u8>,
    /// The one answer a refusal after the decision gets.
    answer: String,
    /// The context set the decision's owner check read, which every key's
    /// release checks again (read once per request).
    contexts: crate::operations::key_custody::CustodyContexts,
    /// The DID's key state as the decision read it, which `bundleVersion`
    /// follows (see [`propose_bundle_version`]).
    fingerprint: String,
    /// The DID's `bundleVersion` for this state, proposed and not yet
    /// committed: [`commit`] raises it, after the size check and the seal.
    version: BundleVersion,
    /// Under which authority the request is answered (VTI-CTX-030 item 3).
    authority: Authority,
}

/// Under which authority a `vta/contexts/secrets/2.0` request is answered
/// (VTI-CTX-030 item 3): an entry holding `key-export` for the context is
/// answered under it, as an export (VTI-VTA-003), whether or not it also holds
/// `context-secrets-release`; an entry holding only the capability, under the
/// capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Authority {
    /// `context-secrets-release` (VTI-CTX-030 – VTI-CTX-038).
    ContextSecretsRelease,
    /// `key-export` (VTI-VTA-003).
    KeyExport,
    /// `context-messaging-release` (VTI-CTX-044): the DID's `messaging` keys
    /// alone, every other key left out without refusing.
    ContextMessagingRelease,
}

impl Authority {
    /// The name its audit rows carry (`authority=`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContextSecretsRelease => AUTHORITY,
            Self::KeyExport => KEY_EXPORT_AUTHORITY,
            Self::ContextMessagingRelease => MESSAGING_AUTHORITY,
        }
    }

    /// Whether it is a release capability (VTI-CTX-030, VTI-CTX-044) rather
    /// than `key-export`: the capability's conditions apply, and the entry is
    /// recorded as a holder of record (VTI-CTX-035).
    pub fn is_capability(self) -> bool {
        matches!(
            self,
            Self::ContextSecretsRelease | Self::ContextMessagingRelease
        )
    }
}

/// The authority a 2.0 release under `context-messaging-release` is recorded
/// under (VTI-CTX-044 item 4).
pub const MESSAGING_AUTHORITY: &str = "context-messaging-release";

/// The authority a 2.0 release under `key-export` is recorded under.
pub const KEY_EXPORT_AUTHORITY: &str = "key-export";

impl ReleasePlan {
    /// The context asked for.
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// The context's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The entry the release is made under, by its `entryId`.
    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    /// The binding, as audited.
    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// The keys, in the order of the DID's key records.
    pub fn keys(&self) -> &[PlannedKey] {
        &self.keys
    }

    /// The DID's `bundleVersion` (`vta/contexts/secrets/2.0`), as proposed:
    /// raised only by [`commit`].
    pub fn bundle_version(&self) -> u64 {
        self.version.version
    }

    /// Under which authority it is answered.
    pub fn authority(&self) -> Authority {
        self.authority
    }

    /// What a refusal after the decision is audited with: the plan is
    /// consumed by [`deliver`], so the handler keeps this note.
    pub fn refusal_note(&self) -> RefusalNote {
        RefusalNote {
            context_id: self.context_id.clone(),
            did: self.did.clone(),
            entry_id: self.entry_id.clone(),
            binding: self.binding.clone(),
            authority: self.authority,
        }
    }
}

/// A refusal after the release was decided — the response too large, the seal
/// failing, an internal fault — still audited as every refusal is
/// (VTI-CTX-036), with the authority, entry, context, DID and binding the
/// decision fixed.
#[derive(Debug, Clone)]
pub struct RefusalNote {
    context_id: String,
    did: String,
    entry_id: String,
    binding: String,
    authority: Authority,
}

impl RefusalNote {
    /// Audit (and log) `condition`. Best effort, as every refusal row here is.
    pub async fn record(&self, deps: &ExportDeps<'_>, auth: &AuthClaims, condition: &str) {
        let detail = format!(
            "authority={}; entry={}; did={}; binding={}; condition={condition}",
            self.authority.as_str(),
            self.entry_id,
            self.did,
            self.binding,
        );
        tracing::warn!(
            caller = %auth.did,
            context = %self.context_id,
            did = %self.did,
            authority = self.authority.as_str(),
            condition,
            "vta/contexts/secrets/2.0 refused after the release was decided"
        );
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            "key.secret_export",
            &auth.did,
            Some(&self.did),
            "denied",
            Some(&self.binding),
            Some(&self.context_id),
            Some(&detail),
        )
        .await;
    }
}

/// The condition behind [`Refused::Unavailable`].
const CHANGE_UNFINISHED: &str = "change-unfinished";

/// What a refusal is audited and logged with.
struct Refusal<'a> {
    deps: &'a ExportDeps<'a>,
    auth: &'a AuthClaims,
    context_id: &'a str,
    binding: &'a str,
    entry: String,
    /// Whether the entry holds the capability: only then is a refusal a
    /// security alert.
    holds: bool,
    /// The authority the request is decided under.
    authority: Authority,
    did: Option<String>,
    /// The one answer (see the module documentation).
    answer: String,
}

impl Refusal<'_> {
    /// Audit and log `condition` (and the `key` it concerned).
    async fn record(&self, condition: &str, key: Option<&str>) {
        let detail = format!(
            "authority={}; entry={}; did={}; binding={}; condition={condition}{}",
            self.authority.as_str(),
            self.entry,
            self.did.as_deref().unwrap_or("-"),
            self.binding,
            key.map(|k| format!("; key={k}")).unwrap_or_default(),
        );
        if self.authority == Authority::KeyExport {
            tracing::info!(
                caller = %self.auth.did,
                context = %self.context_id,
                did = self.did.as_deref().unwrap_or("-"),
                condition,
                key = key.unwrap_or("-"),
                "vta/contexts/secrets/2.0 refused under key-export"
            );
        } else if condition == CHANGE_UNFINISHED {
            // Expected while a change is being published: no alert.
            tracing::info!(
                caller = %self.auth.did,
                context = %self.context_id,
                did = self.did.as_deref().unwrap_or("-"),
                condition,
                key = key.unwrap_or("-"),
                "vta/contexts/secrets answered unavailable until the DID's change is finished"
            );
        } else if self.holds {
            tracing::warn!(
                security_alert = true,
                caller = %self.auth.did,
                context = %self.context_id,
                entry = %self.entry,
                did = self.did.as_deref().unwrap_or("-"),
                condition,
                key = key.unwrap_or("-"),
                "vta/contexts/secrets refused under context-secrets-release (VTI-CTX-034)"
            );
        } else {
            tracing::info!(
                caller = %self.auth.did,
                context = %self.context_id,
                condition,
                "vta/contexts/secrets refused: neither key-export nor context-secrets-release"
            );
        }
        vta_audit::record_with_detail_best_effort(
            self.deps.audit,
            "key.secret_export",
            &self.auth.did,
            Some(self.did.as_deref().unwrap_or(self.context_id)),
            "denied",
            Some(self.binding),
            Some(self.context_id),
            Some(&detail),
        )
        .await;
    }

    /// `permissionDenied`, the one answer.
    async fn deny(&self, condition: &str, key: Option<&str>) -> Refused {
        self.record(condition, key).await;
        Refused::PermissionDenied(self.answer.clone())
    }

    /// One of the task's own declared refusals, told only to an entitled entry.
    #[cfg(feature = "webvh")]
    async fn task(&self, condition: &str, key: Option<&str>, refused: Refused) -> Refused {
        self.record(condition, key).await;
        refused
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Refuse a 1.x `vta/contexts/secrets` to a caller `key-export` does not
/// entitle (VTI-CTX-030 item 2), audited as an export refusal. `answer` is the
/// `key-export` refusal the caller got, and is what it hears.
pub async fn refuse_v1(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
    answer: String,
) -> AppError {
    match authorize(
        deps,
        auth,
        context_id,
        channel,
        RequestVersion::V1,
        answer.clone(),
        // 1.x is refused at entitlement, before the node's DID is compared;
        // were it reached, an empty DID refuses.
        "",
    )
    .await
    {
        Err(refused) => refused.into(),
        // Unreachable: 1.x is refused at entitlement. Refuse all the same.
        Ok(_) => AppError::Forbidden(answer),
    }
}

/// The decision for a `vta/contexts/secrets/2.0` request.
///
/// An entry `key-export` entitles is answered under `key-export`, as an export
/// (VTI-CTX-030 item 3, VTI-VTA-003): [`authorize_key_export`], whether or not
/// it also holds the capability. Any other is decided under the capability by
/// [`authorize`], whose every `permissionDenied` is the caller's own
/// `key-export` refusal, so it depends on the caller's entry alone
/// (VTI-CTX-034).
pub async fn decide_v2(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
    node_did: &str,
) -> Result<ReleasePlan, Refused> {
    // `key-export` takes the request only where the entry holds it *for the
    // context* (VTI-CTX-030 item 3): `key-export` held for other contexts
    // leaves this one to the capability, whose refusal then carries the
    // `key-export` holder's own refusal for this context.
    let answer =
        match super::keys::ensure_may_export(deps.acl_ks, auth, "vta/contexts/secrets").await {
            Err(AppError::Forbidden(answer)) => answer,
            Ok(()) => match auth.require_context(context_id) {
                Ok(()) => return authorize_key_export(deps, auth, context_id, channel).await,
                Err(AppError::Forbidden(answer)) => answer,
                Err(_) => return Err(Refused::Internal),
            },
            Err(_) => return Err(Refused::Internal),
        };
    authorize(
        deps,
        auth,
        context_id,
        channel,
        RequestVersion::V2,
        answer,
        node_did,
    )
    .await
}

/// Decide whether `auth` may take `context_id`'s DID's keys under
/// `context-secrets-release`, and which: every check of the module
/// documentation, in its order, before any key is loaded.
///
/// `answer` is the `key-export` refusal the caller got: every
/// `permissionDenied` here is that answer (VTI-CTX-034).
///
/// `node_did` is the VTA's own configured DID, required: the node's own keys
/// are never released (VTI-CTX-033 item 1), and a node with no DID configured
/// (an empty `node_did`) releases nothing, rather than skipping the check.
#[allow(clippy::too_many_arguments)]
pub async fn authorize(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
    version: RequestVersion,
    answer: String,
    node_did: &str,
) -> Result<ReleasePlan, Refused> {
    let binding = channel.audit_channel();
    let mut refusal = Refusal {
        deps,
        auth,
        context_id,
        binding,
        entry: format!("subject:{}", auth.did),
        holds: false,
        authority: Authority::ContextSecretsRelease,
        did: None,
        answer,
    };

    // 2. Entitlement, from the stored entry, before the context is looked up
    //    (VTI-CTX-031, VTI-CTX-034). Bound to the entry: a removed entry holds
    //    nothing, and an entry written later for the same subject holds it
    //    only by a grant of its own.
    let (entry, entry_bytes) =
        match vti_common::acl::get_acl_entry_with_bytes(deps.acl_ks, &auth.did).await {
            Ok(Some(read)) => read,
            Ok(None) => return Err(refusal.deny("no-entry", None).await),
            Err(_) => return Err(refusal.deny("acl-unreadable", None).await),
        };
    // VTI-CTX-044 item 4: `context-secrets-release` before
    // `context-messaging-release` (`key-export` was decided by `decide_v2`).
    let holds_secrets = entry
        .capabilities
        .contains(&Capability::ContextSecretsRelease);
    let holds_messaging = entry
        .capabilities
        .contains(&Capability::ContextMessagingRelease);
    refusal.holds = holds_secrets || holds_messaging;
    if !holds_secrets && holds_messaging {
        refusal.authority = Authority::ContextMessagingRelease;
    }
    let Some(entry_id) = entry.entry_id.clone() else {
        return Err(refusal.deny("entry-unidentified", None).await);
    };
    refusal.entry = entry_id.clone();
    if entry.expires_at.is_some_and(|at| at <= now_secs()) {
        return Err(refusal.deny("entry-expired", None).await);
    }
    // A suspended entry confers nothing until an administrator re-establishes
    // it (VTI-ACL-075 item 2), this capability included: its holder-of-record
    // rows stay, since the grant is not removed, but nothing is released.
    if entry.is_suspended() {
        return Err(refusal.deny("entry-suspended", None).await);
    }
    // Nor while the entry that wrote it has departed and the departure is not
    // yet swept (VTI-ACL-075). A writer that cannot be read refuses too.
    if !matches!(
        vti_common::acl::writer_departed(deps.acl_ks, &entry, now_secs()).await,
        Ok(false)
    ) {
        return Err(refusal.deny("writer-departed", None).await);
    }
    // A capability a sub-service delegation carries lasts only while the
    // service owner that wrote it stands (VTI-CTX-042, VTI-ACL-071).
    if !matches!(
        vti_common::acl::service::delegation_stands(deps.acl_ks, &entry, now_secs()).await,
        Ok(true)
    ) {
        return Err(refusal.deny("writer-departed", None).await);
    }
    if !refusal.holds {
        return Err(refusal.deny("capability-not-held", None).await);
    }
    // Within a service the capability reaches the context the act scope names
    // and every descendant (VTI-CTX-040, VTI-CTX-044); elsewhere, exactly that
    // one context (VTI-CTX-030).
    let in_service = vti_common::acl::holds_service_owner(&entry) || entry.sub_service;
    match entry.act_scope() {
        ActScope::Contexts(cs) if cs.len() == 1 && cs[0] == context_id => {}
        ActScope::Contexts(cs)
            if cs.len() == 1
                && in_service
                && vti_common::context_path::is_ancestor_or_self(&cs[0], context_id) => {}
        _ => {
            return Err(refusal.deny("capability-for-another-context", None).await);
        }
    }
    if version != RequestVersion::V2 {
        return Err(refusal.deny("version-1x", None).await);
    }
    if !matches!(channel, ExportChannel::EndToEnd(_)) {
        return Err(refusal.deny("binding-not-end-to-end", None).await);
    }
    // The entry's `stepUp` applies to the release (VTI-CTX-036).
    // VTI-CTX-036 "applies the entry's stepUp", in this one place: an entry
    // whose `stepUp` names any mode is answered only on a session the step-up
    // ceremony raised (`STEP_UP_TARGET_ACR`, the ACR the policy gate asks for).
    // An approval rule on the task URI is the policy gate's and adds to it;
    // the retired `require` overrides decide nothing.
    if entry
        .step_up_require
        .is_some_and(|m| m != vti_common::auth::step_up::StepUpMode::None)
        && auth.acr != STEP_UP_TARGET_ACR
    {
        refusal.record("step-up-required", None).await;
        return Err(Refused::StepUpRequired);
    }

    #[cfg(feature = "webvh")]
    {
        let answer = refusal.answer.clone();
        let mut plan = plan_held_log(
            deps, auth, &entry, &entry_id, context_id, binding, node_did, refusal,
        )
        .await?;
        plan.entry_bytes = entry_bytes;
        plan.answer = answer;
        // Proposed here, raised only by `commit`, once the response fits and
        // the bundle is sealed (L3 of #3476's review).
        plan.version = propose(deps, &plan.did, &plan.fingerprint).await?;
        Ok(plan)
    }
    #[cfg(not(feature = "webvh"))]
    {
        let _ = (entry, entry_id, entry_bytes, node_did);
        Err(refusal.deny("method-not-served", None).await)
    }
}

/// Every key record, failing closed: a row that cannot be read, or whose record
/// names a key id other than its row's, is an error, never skipped (as
/// `keys/list` skips it).
#[cfg(feature = "webvh")]
async fn strict_key_records(
    ks: &KeyspaceHandle,
) -> Result<Vec<vta_sdk::keys::KeyRecord>, AppError> {
    let mut out = Vec::new();
    for (key, raw) in ks.prefix_iter_raw("key:").await? {
        let record: vta_sdk::keys::KeyRecord = serde_json::from_slice(&raw).map_err(|e| {
            AppError::Internal(format!(
                "key row {} cannot be read: {e}",
                String::from_utf8_lossy(&key)
            ))
        })?;
        if key.as_slice() != vta_keys::store_key(&record.key_id).as_bytes() {
            return Err(AppError::Internal(format!(
                "key row {} holds the record of {}",
                String::from_utf8_lossy(&key),
                record.key_id
            )));
        }
        out.push(record);
    }
    Ok(out)
}

/// The key's public key without its multicodec header (an unsigned varint, of
/// up to four bytes for a private-use code such as `mlkem768x25519`'s), as the
/// other forms carry it.
fn strip_multicodec(bytes: &[u8]) -> Option<&[u8]> {
    let header = bytes.iter().position(|b| b & 0x80 == 0)? + 1;
    if header > 4 || header >= bytes.len() {
        return None;
    }
    Some(&bytes[header..])
}

/// The key material item 6 compares subjects with: the key's public key, and
/// for an Ed25519 key the X25519 key derived from it, which is the same key
/// in its key-agreement form.
#[derive(Debug)]
pub struct KeyMaterial {
    forms: Vec<Vec<u8>>,
}

impl KeyMaterial {
    /// `None` when the record's public key cannot be read: the condition is
    /// then unestablished, which refuses.
    pub fn of(record: &vta_sdk::keys::KeyRecord) -> Option<Self> {
        Self::of_key(&record.public_key, Some(&record.key_type))
    }

    pub(super) fn of_tie(tie: &vta_support::ties::KeyTie) -> Option<Self> {
        Self::of_key(&tie.public_key, tie.key_type.as_ref())
    }

    fn of_key(public_key: &str, key_type: Option<&vta_sdk::keys::KeyType>) -> Option<Self> {
        use vta_sdk::keys::KeyType;
        let (_, bytes) = vta_sdk::bounded_multibase::decode(public_key).ok()?;
        // An earlier version stored these two types without their header, as
        // the key's 32 bytes alone.
        let bare = bytes.len() == 32
            && matches!(key_type, None | Some(KeyType::Ed25519 | KeyType::X25519));
        let raw = match bare {
            true => bytes.clone(),
            false => strip_multicodec(&bytes)?.to_vec(),
        };
        let mut forms = vec![raw.clone()];
        let ed25519 = match key_type {
            Some(key_type) => *key_type == KeyType::Ed25519,
            None => bare || bytes.starts_with(&[0xed, 0x01]),
        };
        if ed25519 {
            let pk: [u8; 32] = raw.as_slice().try_into().ok()?;
            match affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&pk) {
                Ok(x) => forms.push(x.to_vec()),
                Err(_) if key_type.is_none() => {}
                Err(_) => return None,
            }
        }
        Some(Self { forms })
    }

    /// The public forms of the key, without a header.
    #[cfg(feature = "webvh")]
    pub(super) fn into_forms(self) -> Vec<Vec<u8>> {
        self.forms
    }

    /// Whether the two are one key, in one form or the other.
    pub(super) fn shares(&self, other: &Self) -> bool {
        self.forms.iter().any(|form| other.is(form))
    }

    /// Take in the forms of `other`, a record of the same key.
    pub(super) fn add(&mut self, other: Self) {
        for form in other.forms {
            if !self.is(&form) {
                self.forms.push(form);
            }
        }
    }

    fn is(&self, raw: &[u8]) -> bool {
        self.forms.iter().any(|f| f.as_slice() == raw)
    }
}

/// The `did:key` identifiers of `record`'s key, looked up as ACL subjects
/// (VTI-CTX-033 item 6): its public key as stored and in each multibase a
/// `did:key` may write it in, and for an Ed25519 key the X25519 `did:key`
/// (`z6LS…`) of the same key. `None` when the public key cannot be read.
pub fn key_identifiers(record: &vta_sdk::keys::KeyRecord) -> Option<Vec<String>> {
    key_identifiers_of(&record.into())
}

/// [`key_identifiers`] of what is kept of a record.
pub(super) fn key_identifiers_of(tie: &vta_support::ties::KeyTie) -> Option<Vec<String>> {
    use vta_sdk::keys::KeyType;
    let mb = tie.public_key.as_str();
    let (_, bytes) = vta_sdk::bounded_multibase::decode(mb).ok()?;
    let mut encodings: Vec<Vec<u8>> = vec![match (bytes.len(), &tie.key_type) {
        (32, Some(KeyType::Ed25519)) => [&[0xed, 0x01], bytes.as_slice()].concat(),
        (32, Some(KeyType::X25519)) => [&[0xec, 0x01], bytes.as_slice()].concat(),
        _ => bytes,
    }];
    let material = KeyMaterial::of_tie(tie)?;
    if let Some(x) = material.forms.get(1) {
        let mut b = vec![0xec, 0x01];
        b.extend_from_slice(x);
        encodings.push(b);
    }
    let mut forms = vec![format!("did:key:{mb}")];
    for b in &encodings {
        for base in [multibase::Base::Base58Btc, multibase::Base::Base64Url] {
            let f = format!("did:key:{}", multibase::encode(base, b));
            if !forms.contains(&f) {
                forms.push(f);
            }
        }
    }
    Some(forms)
}

/// Whether the ACL subject `subject` may name the key `material` is
/// (VTI-CTX-033 item 6), read by decoding: a `did:jwk`, `did:peer:0`,
/// `did:peer:2` or `did:peer:4` is compared by key material, whatever its
/// encoding; any other method is not decoded (it is found by lookup, or names
/// no key). A subject that cannot be decoded counts as naming the key, which
/// refuses: it cannot be ruled out.
pub fn subject_names_key(subject: &str, material: &KeyMaterial) -> bool {
    subject_decodes_to(subject, material).unwrap_or(true)
}

/// Whether `subject` can be compared with a key at all: every DID, unless it is
/// of a method that carries its keys in the identifier and they cannot be read
/// from it. The short form of a `did:peer:4`, a hash alone, is one that cannot,
/// and nobody signs in as it: a resolver needs the long form.
pub(crate) fn subject_decodes(subject: &str) -> bool {
    subject_decodes_to(subject, &KeyMaterial { forms: Vec::new() }).is_some()
}

/// Whether the DID document `document` holds the key `material` is, wherever
/// in it the key is written. Key material of a form this does not read names no
/// key.
pub(crate) fn document_names_key(document: &serde_json::Value, material: &KeyMaterial) -> bool {
    let mut stated = vta_support::ties::Stated::default();
    stated.add_document(document);
    stated_key(&stated.keys, material)
}

/// The bytes of a key as [`stated_key`] is given it, without a header: a
/// multikey, or a JWK of one coordinate.
#[cfg(feature = "webvh")]
pub(super) fn key_bytes(key: &serde_json::Value) -> Option<Vec<u8>> {
    use base64::Engine as _;
    match key.as_str() {
        Some(multikey) => {
            let (_, bytes) = vta_sdk::bounded_multibase::decode(multikey).ok()?;
            strip_multicodec(&bytes).map(<[u8]>::to_vec)
        }
        None if key.get("y").is_some() => None,
        None => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key.get("x")?.as_str()?.trim_end_matches('='))
            .ok(),
    }
}

/// Whether the key `material` is, is one of `keys`, as
/// [`Stated::keys`](vta_support::ties::Stated::keys) has them.
pub(super) fn stated_key(keys: &[serde_json::Value], material: &KeyMaterial) -> bool {
    keys.iter().any(|key| {
        match key.as_str() {
            Some(multikey) => multikey_is(multikey, material),
            None => jwk_value_names(key, material),
        }
        .unwrap_or(false)
    })
}

/// [`subject_names_key`] before its fail-closed default: `None` when the
/// subject is of a decoded method and cannot be decoded.
pub(crate) fn subject_decodes_to(subject: &str, material: &KeyMaterial) -> Option<bool> {
    if let Some(rest) = subject.strip_prefix("did:jwk:") {
        jwk_names(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:0") {
        multikey_is(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:2") {
        peer2_names(rest, material)
    } else if let Some(rest) = subject.strip_prefix("did:peer:4") {
        peer4_names(rest, material)
    } else {
        Some(false)
    }
}

/// Log a condition that refuses **every** release on this node, not one
/// request's (VTI-CTX-033, VTI-CTX-034), with what fixes it. The audit row of
/// the refusal names the condition; this names the row at fault, for the
/// operator alone.
#[cfg(feature = "webvh")]
fn alert_node_wide(condition: &str, culprit: &str, hint: &str) {
    tracing::error!(
        audit = true,
        security_alert = true,
        condition,
        culprit,
        hint,
        "context-secrets-release refuses every release on this node until this is fixed"
    );
}

fn bare(s: &str) -> &str {
    s.split(['#', '?', '/']).next().unwrap_or(s)
}

/// A multibase multicodec key (`z6Mk…`): `Some(true)` when it is the key.
pub(super) fn multikey_is(encoded: &str, material: &KeyMaterial) -> Option<bool> {
    let (_, bytes) = vta_sdk::bounded_multibase::decode(bare(encoded)).ok()?;
    Some(material.is(strip_multicodec(&bytes)?))
}

/// A `did:peer:2` body: `.`-separated elements, each a purpose letter and a
/// multikey, or `S` and a service.
fn peer2_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    let mut any = false;
    for element in bare(body).split('.').filter(|e| !e.is_empty()) {
        let mut chars = element.chars();
        let purpose = chars.next()?;
        if purpose == 'S' {
            continue;
        }
        if !matches!(purpose, 'A' | 'E' | 'V' | 'I' | 'D') {
            return None;
        }
        any |= multikey_is(chars.as_str(), material)?;
    }
    Some(any)
}

/// A `did:peer:4`: only the long form (`<hash>:<encoded document>`) carries
/// keys; the short form is a hash, which cannot be decoded.
fn peer4_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    let (_, document) = bare(body).split_once(':')?;
    let (_, bytes) = vta_sdk::bounded_multibase::decode(document).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(strip_multicodec(&bytes)?).ok()?;
    let mut keys = Vec::new();
    collect_key_material(&doc, &mut keys);
    let mut any = false;
    for k in keys {
        any |= match k {
            KeyText::Multibase(mb) => multikey_is(&mb, material)?,
            KeyText::Jwk(jwk) => jwk_value_names(&jwk, material)?,
        };
    }
    Some(any)
}

enum KeyText {
    Multibase(String),
    Jwk(serde_json::Value),
}

fn collect_key_material(v: &serde_json::Value, out: &mut Vec<KeyText>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                match (k.as_str(), v) {
                    ("publicKeyMultibase", serde_json::Value::String(s)) => {
                        out.push(KeyText::Multibase(s.clone()))
                    }
                    ("publicKeyJwk", jwk @ serde_json::Value::Object(_)) => {
                        out.push(KeyText::Jwk(jwk.clone()))
                    }
                    _ => collect_key_material(v, out),
                }
            }
        }
        serde_json::Value::Array(items) => {
            for i in items {
                collect_key_material(i, out);
            }
        }
        _ => {}
    }
}

/// A `did:jwk` body: base64url of the JWK.
fn jwk_names(body: &str, material: &KeyMaterial) -> Option<bool> {
    use base64::Engine as _;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(bare(body).trim_end_matches('='))
        .ok()?;
    let jwk: serde_json::Value = serde_json::from_slice(&json).ok()?;
    jwk_value_names(&jwk, material)
}

/// A JWK by its key material, whatever its member order or `kty`: an OKP's
/// `x`, an EC key's `x` and `y` (either point encoding), an AKP's `pub` (an
/// ML-DSA key, or any other algorithm written in that key type).
fn jwk_value_names(jwk: &serde_json::Value, material: &KeyMaterial) -> Option<bool> {
    use base64::Engine as _;
    let member = |name: &str| -> Option<Option<Vec<u8>>> {
        match jwk.get(name) {
            None => Some(None),
            Some(serde_json::Value::String(v)) => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(v.trim_end_matches('='))
                .ok()
                .map(Some),
            Some(_) => None,
        }
    };
    let (x, y, public) = (member("x")?, member("y")?, member("pub")?);
    if x.is_none() && public.is_none() {
        return None;
    }
    if public.as_deref().is_some_and(|p| material.is(p))
        || (y.is_none() && x.as_deref().is_some_and(|x| material.is(x)))
    {
        return Some(true);
    }
    if let (Some(x), Some(y)) = (&x, &y) {
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(x);
        uncompressed.extend_from_slice(y);
        let mut compressed = vec![if y.last()? & 1 == 0 { 0x02 } else { 0x03 }];
        compressed.extend_from_slice(x);
        if material.is(&uncompressed) || material.is(&compressed) {
            return Some(true);
        }
    }
    Some(false)
}

/// Every ACL subject, read from the keys alone so an unreadable entry still
/// counts. Subjects are stored plain (`acl:<DID>`); one that is not a DID —
/// stored hashed, say — cannot be decoded, so the caller refuses.
#[cfg(feature = "webvh")]
async fn acl_subjects(acl_ks: &KeyspaceHandle) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    for k in acl_ks.prefix_keys("acl:").await? {
        let k = String::from_utf8(k)
            .map_err(|_| AppError::Internal("an ACL subject is not text".into()))?;
        if let Some(subject) = k.strip_prefix("acl:") {
            out.push(subject.to_string());
        }
    }
    Ok(out)
}

/// The identifiers a DID is known by (VTI-CTX-033 item 6): the DID, its log
/// DID, the bare and `did:scid` forms, a `did:webvh`'s `did:web` form, and each
/// `alsoKnownAs` its document lists.
#[cfg(feature = "webvh")]
fn did_identifiers(did: &str, log_did: &str, document: &serde_json::Value) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut names: BTreeSet<String> = BTreeSet::new();
    names.insert(did.to_string());
    names.insert(log_did.to_string());
    for n in [did, log_did] {
        if let Some((bare, scid)) = vta_sdk::did_scid::scid_forms(n) {
            names.insert(bare);
            names.insert(scid);
        }
        if vta_sdk::did_scid::is_scid(n) {
            names.insert(vta_sdk::did_scid::identity(n));
        }
        if let Some(rest) = n.strip_prefix("did:webvh:")
            && let Some((_, host)) = rest.split_once(':')
        {
            names.insert(format!("did:web:{host}"));
        }
    }
    if let Some(aka) = document.get("alsoKnownAs").and_then(|v| v.as_array()) {
        for a in aka.iter().filter_map(|v| v.as_str()) {
            names.insert(a.to_string());
        }
    }
    names.into_iter().collect()
}

/// Every verification method of `doc` that is one of `did`'s: its bundle id
/// and published `publicKeyMultibase`. Methods embedded in a relationship
/// count; references do not add a method.
#[cfg(feature = "webvh")]
fn methods_of(did: &str, log_did: &str, doc: &serde_json::Value) -> Vec<(String, Option<String>)> {
    use vta_sdk::did_secrets::select_secret_kid;
    let mut objects: Vec<&serde_json::Value> = Vec::new();
    if let Some(vms) = doc.get("verificationMethod").and_then(|v| v.as_array()) {
        objects.extend(vms.iter().filter(|v| v.is_object()));
    }
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        if let Some(list) = doc.get(relationship).and_then(|v| v.as_array()) {
            objects.extend(list.iter().filter(|v| v.is_object()));
        }
    }
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for vm in objects {
        let Some(id) = vm.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = if id.starts_with('#') {
            format!("{log_did}{id}")
        } else {
            id.to_string()
        };
        let Some(kid) = select_secret_kid(did, &id, None) else {
            continue;
        };
        if out.iter().any(|(k, _)| *k == kid) {
            continue;
        }
        out.push((
            kid,
            vm.get("publicKeyMultibase")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        ));
    }
    out
}

/// The verification relationships of `doc` that list the method `kid` (a
/// bundle id, as [`methods_of`] gives it), by reference or embedded, in a
/// fixed order and each once (VTI-CTX-044 item 1).
#[cfg(feature = "webvh")]
fn relationships_of(
    did: &str,
    log_did: &str,
    doc: &serde_json::Value,
    kid: &str,
) -> Vec<&'static str> {
    use vta_sdk::did_secrets::select_secret_kid;
    let mut out = Vec::new();
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        let Some(list) = doc.get(relationship).and_then(|v| v.as_array()) else {
            continue;
        };
        let lists = list.iter().any(|v| {
            let id = match v {
                serde_json::Value::String(id) => Some(id.as_str()),
                serde_json::Value::Object(_) => v.get("id").and_then(|i| i.as_str()),
                _ => None,
            };
            id.is_some_and(|id| {
                let id = if id.starts_with('#') {
                    format!("{log_did}{id}")
                } else {
                    id.to_string()
                };
                select_secret_kid(did, &id, None).as_deref() == Some(kid)
            })
        });
        if lists {
            out.push(relationship);
        }
    }
    out
}

/// Whether the head entry of `log` deactivates the DID.
#[cfg(feature = "webvh")]
fn deactivated(log: &str) -> bool {
    log.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .and_then(|e| {
            e.pointer("/parameters/deactivated")
                .and_then(|v| v.as_bool())
        })
        == Some(true)
}

/// A candidate key, with what the checks after the candidate set need.
#[cfg(feature = "webvh")]
struct Candidate {
    kid: String,
    record: vta_sdk::keys::KeyRecord,
    /// The published key of the method it backs (empty when the document
    /// gives none), or `None` for a staged role key not yet in the document,
    /// or a `messaging` key in its hold that a published entry removed.
    published: Option<String>,
    state: ReleaseState,
    /// A key a published entry removed, in its recorded decryption hold: its
    /// record is out of force, and no method of the document lists it.
    removed: bool,
}

/// What the task's own refusals (step 3) read about a context's DID, for
/// either authority: the DID, the records of its keys, the document this node
/// holds for it, and the keys the answer would carry.
#[cfg(feature = "webvh")]
struct DidKeys {
    did: String,
    contexts: crate::operations::key_custody::CustodyContexts,
    all_records: Vec<vta_sdk::keys::KeyRecord>,
    records: Vec<vta_sdk::keys::KeyRecord>,
    log_did: Option<String>,
    head: Option<crate::operations::did_webvh::key_role_append::IdentityHead>,
    document: Option<serde_json::Value>,
    methods: Vec<(String, Option<String>)>,
    candidates: Vec<Candidate>,
    fingerprint: String,
}

/// The log, head, document and published methods this node holds for `did`.
#[cfg(feature = "webvh")]
struct DidDocument {
    log_did: Option<String>,
    head: Option<crate::operations::did_webvh::key_role_append::IdentityHead>,
    document: Option<serde_json::Value>,
    methods: Vec<(String, Option<String>)>,
}

/// Read [`DidDocument`] for `did`: the log this node holds for it, when it
/// holds one. A DID of any other kind has none (and is refused under the
/// capability, item 1). `Err` names the condition: the log cannot be read.
#[cfg(feature = "webvh")]
async fn read_did_document(deps: &ExportDeps<'_>, did: &str) -> Result<DidDocument, &'static str> {
    let log_did: Option<String> = if did.starts_with("did:webvh:") {
        Some(did.to_string())
    } else if vta_sdk::did_scid::is_scid(did) {
        match crate::webvh_store::log_did_for(deps.webvh_ks, did).await {
            Ok(Some(log)) if log.starts_with("did:webvh:") => Some(log),
            Ok(_) => None,
            Err(_) => return Err("log-unreadable"),
        }
    } else {
        None
    };
    let head = match &log_did {
        Some(log) => {
            match crate::operations::did_webvh::key_role_append::read_head(deps.webvh_ks, log).await
            {
                Ok(head) => head,
                Err(_) => return Err("log-unreadable"),
            }
        }
        None => None,
    };
    let document = match (&log_did, &head) {
        (Some(log), Some(_)) => {
            crate::self_keys::own_document(log, Some(deps.webvh_ks), Some(deps.webs_ks)).await
        }
        _ => None,
    };
    let methods = match (&log_did, &document) {
        (Some(log), Some(doc)) => methods_of(did, log, doc),
        _ => Vec::new(),
    };
    Ok(DidDocument {
        log_did,
        head,
        document,
        methods,
    })
}

/// The keys of `did` among `records` that the answer carries, and the DID's
/// key state (what `bundleVersion` follows), for a requester that is
/// (`holder`, its `entryId`) or is not (`None`) its holder of record.
///
/// Left out without refusing (VTI-CTX-033 item 4, VTI-CTX-034): revoked and
/// retired records, a key a change being published removes (its hold not yet
/// recorded), a retiring key that is not a `messaging` key (a signing key has
/// nothing to decrypt, so it has no hold, CONVENTIONS §8), staged role keys
/// and retiring keys for a requester that is not a holder of record, and
/// `attestation` and `update` keys.
///
/// A `messaging` key in its **decryption hold** (VTI-KEY-236, VTI-CTX-033
/// item 4, CONVENTIONS §8) is `retiring`, released to a holder of record
/// alone, with its `holdUntil`:
///
/// - a planned rotation's predecessor past its switch, whose removal is not
///   yet published: its planned hold, `overlapUntil` plus the cache horizon of
///   the document's current validity period plus its delivery wait, the time a
///   message can still wait at a mediator (§8 "`holdUntil`" item 2) — past
///   which it is still held while no removal is published (item 3);
/// - a key a published entry removed: the hold recorded when that entry was
///   published (`role_keys::DecryptionHold`), only to a holder of record that
///   hold names, and only until its `holdUntil`. After it the key is
///   withdrawn. A revoked key never has one.
///
/// The state is the same whoever asks: every record of the DID's keys, its
/// status, key, and whether it is retiring (with its `holdUntil`) or staged —
/// the set a holder of record would be released, and the state of each (2.0
/// `bundleVersion`).
///
/// `Err` names the condition and the key a record of which could not be read.
#[cfg(feature = "webvh")]
async fn scan_keys(
    deps: &ExportDeps<'_>,
    did: &str,
    records: &[vta_sdk::keys::KeyRecord],
    doc: &DidDocument,
    holder: Option<&str>,
) -> Result<KeyScan, (&'static str, String)> {
    use vta_key_roles::rotate::{ScheduleSide, ScheduledState};
    use vta_sdk::did_secrets::select_secret_kid;
    use vta_sdk::keys::{KeyPurpose, KeyStatus};
    // `failedPrecondition` needs key material held for the DID with every such
    // key withdrawn (2.0 Conformance item 4); a DID with none is answered with
    // an empty `secrets` array (2.0 Response), never refused.
    let mut held_any = false;
    let mut withdrawn_only = true;
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut fingerprint: Vec<String> = Vec::new();
    let mut leaving: Vec<Leaving> = Vec::new();
    let mut orphaned: Vec<String> = Vec::new();
    if doc.head.as_ref().is_some_and(|h| deactivated(&h.log)) {
        fingerprint.push("deactivated".into());
    }
    let now = crate::clock::now_secs();
    // The planned hold's cache horizon: the document's current validity
    // period, or the verifier cache cap, and the delivery wait after it
    // (CONVENTIONS §8 "`holdUntil`" item 2).
    let after_overlap =
        vta_key_roles::rotate::horizon_secs(doc.head.as_ref().and_then(|h| h.ttl)).saturating_add(
            vta_key_roles::rotate::delivery_wait_secs([doc.head.as_ref().map(|h| &h.document)]),
        );
    for record in records {
        let Some(kid) = select_secret_kid(did, &record.key_id, None) else {
            continue;
        };
        held_any = true;
        let role_binding =
            match crate::operations::dids::role_keys::binding(deps.keys_ks, &record.key_id).await {
                Ok(b) => b,
                Err(_) => return Err(("binding-unreadable", record.key_id.clone())),
            };
        let messaging_of_this_identity = role_binding.as_ref().is_some_and(|b| {
            b.role == "messaging" && doc.log_did.as_deref() == Some(b.did.as_str())
        });
        if record.status != KeyStatus::Active {
            // Withdrawn, unless it is a removed `messaging` key whose recorded
            // hold still stands (VTI-KEY-236): the one exception.
            let hold = match crate::operations::dids::role_keys::decryption_hold(
                deps.keys_ks,
                &record.key_id,
            )
            .await
            {
                Ok(h) => h,
                Err(_) => return Err(("hold-unreadable", record.key_id.clone())),
            };
            let standing = hold.filter(|h| {
                messaging_of_this_identity
                    && h.stands_at(now)
                    && h.key_id == record.key_id
                    && h.public_key == record.public_key
                    && doc.log_did.as_deref() == Some(h.did.as_str())
            });
            let Some(hold) = standing else {
                fingerprint.push(format!("{kid}|{:?}", record.status));
                continue;
            };
            // In its hold the key is not withdrawn (2.0 Conformance item 4).
            withdrawn_only = false;
            fingerprint.push(format!(
                "{kid}|retiring|{}|{}",
                record.public_key, hold.hold_until
            ));
            if holder.is_some_and(|entry| hold.names_holder(entry)) {
                candidates.push(Candidate {
                    kid,
                    record: record.clone(),
                    published: None,
                    state: ReleaseState::Retiring {
                        hold_until: hold.hold_until,
                    },
                    removed: true,
                });
            }
            continue;
        }
        // A key's place in a planned rotation (CONVENTIONS §8, §10.2): a
        // successor before its switch is `staged`; a predecessor from its
        // switch is `retiring`.
        let schedule = match crate::operations::dids::role_keys::schedule(
            deps.keys_ks,
            &record.key_id,
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return Err(("schedule-unreadable", record.key_id.clone())),
        };
        let scheduled = schedule.as_ref().map(|s| s.state_at(now));
        let pending = match crate::operations::dids::role_keys::retirement_pending(
            deps.keys_ks,
            &record.key_id,
        )
        .await
        {
            Ok(p) => p,
            Err(_) => return Err(("marks-unreadable", record.key_id.clone())),
        };
        // A `messaging` predecessor past its switch whose removal is not yet
        // published is in its hold, past its planned hold too (§8
        // "`holdUntil`" item 3: the removal can come later than planned).
        let planned_hold = match &schedule {
            Some(s)
                if messaging_of_this_identity
                    && !pending
                    && s.side == ScheduleSide::Predecessor
                    && matches!(
                        scheduled,
                        Some(ScheduledState::Retiring | ScheduledState::Retired)
                    ) =>
            {
                Some(s.overlap_until.saturating_add(after_overlap))
            }
            _ => None,
        };
        if let Some(hold_until) = planned_hold {
            withdrawn_only = false;
            fingerprint.push(format!("{kid}|retiring|{}|{hold_until}", record.public_key));
            if holder.is_some() {
                let published = doc
                    .methods
                    .iter()
                    .find(|(k, _)| *k == kid)
                    .map(|(_, pk)| pk.clone().unwrap_or_default());
                candidates.push(Candidate {
                    kid,
                    record: record.clone(),
                    published,
                    state: ReleaseState::Retiring { hold_until },
                    removed: false,
                });
            }
            continue;
        }
        // Any other predecessor past its `overlapUntil` is `retired`,
        // withdrawn like a revoked one — unless it is a `messaging` key a
        // routine change being published removes: withheld, never counted
        // withdrawn, so no holder is told by `failedPrecondition` to destroy a
        // key whose hold the change is about to record (2.0 Conformance item
        // 4). A revocation's removal records no hold (a revoked key never has
        // one), so its key is withdrawn.
        let held_removal = scheduled == Some(ScheduledState::Retired)
            && pending
            && messaging_of_this_identity
            && match pending_removal(deps, &record.key_id).await {
                Ok(removal) => removal != Some(Removal::Revocation),
                Err(_) => return Err(("marks-unreadable", record.key_id.clone())),
            };
        if scheduled == Some(ScheduledState::Retired) && !held_removal {
            fingerprint.push(format!("{kid}|retired"));
            continue;
        }
        // Any other retiring key — a signing key past its switch, or a key a
        // change being published removes, whose hold is recorded only once
        // the change is — is withheld, never released, and not counted
        // withdrawn: no holder is told by `failedPrecondition` to destroy its
        // keys on it (VTI-CTX-033: what cannot be established is not acted
        // on).
        withdrawn_only = false;
        if scheduled == Some(ScheduledState::Retiring) || pending {
            fingerprint.push(format!("{kid}|retiring|{}", record.public_key));
            if pending {
                match pending_removal(deps, &record.key_id).await {
                    // A revoked key is withheld whatever else is held.
                    Ok(Some(Removal::Revocation)) => {}
                    Ok(Some(Removal::Orphaned)) => orphaned.push(record.key_id.clone()),
                    // Gone since it was read: the change has just ended, and the
                    // next request reads what it left.
                    Ok(Some(Removal::Change) | None) => leaving.push(Leaving {
                        due: due_but_for_change(
                            role_binding.as_ref(),
                            record,
                            scheduled,
                            messaging_of_this_identity,
                            holder.is_some(),
                        ),
                        messaging: messaging_of_this_identity,
                        kid,
                    }),
                    Err(_) => return Err(("marks-unreadable", record.key_id.clone())),
                }
            }
            continue;
        }
        // An `attestation` or `update` key is left out without refusing
        // (VTI-CTX-034), and so is a level-1 identity's committed
        // (pre-rotation) update key: it backs no verification method of the
        // DID, so it is not one of the DID's keys this task releases.
        if role_binding
            .as_ref()
            .is_some_and(|b| b.role == "attestation" || b.role == "update")
            || record.effective_purpose() == Some(KeyPurpose::DidUpdate)
        {
            continue;
        }
        let published = doc
            .methods
            .iter()
            .find(|(k, _)| *k == kid)
            .map(|(_, pk)| pk.clone().unwrap_or_default());
        // A role key of the identity not yet in its document is staged: only
        // a holder of record takes it.
        let staged = scheduled == Some(ScheduledState::Staged)
            || (published.is_none()
                && role_binding
                    .as_ref()
                    .is_some_and(|b| doc.log_did.as_deref() == Some(b.did.as_str())));
        // A successor no version published is a holder's only while a change
        // delivers it: one whose change was never opened, or has ended, is
        // waiting to be destroyed (CONVENTIONS §22.8).
        if staged && published.is_none() {
            let unreadable = |e: AppError| ("schedule-unreadable", e.to_string());
            let unpublished =
                crate::operations::dids::role_keys::schedule(deps.keys_ks, &record.key_id)
                    .await
                    .map_err(unreadable)?
                    .is_some_and(|s| s.is_unpublished());
            if unpublished {
                let log_did = doc.log_did.as_deref().unwrap_or(did);
                let delivering = crate::operations::dids::held_change::is_delivering(
                    deps.webvh_ks,
                    log_did,
                    &record.key_id,
                )
                .await
                .map_err(unreadable)?;
                if !delivering {
                    continue;
                }
            }
        }
        fingerprint.push(format!(
            "{kid}|{}|{}",
            if staged { "staged" } else { "active" },
            record.public_key
        ));
        if staged && holder.is_none() {
            continue;
        }
        candidates.push(Candidate {
            kid,
            record: record.clone(),
            published,
            state: if staged {
                ReleaseState::Staged
            } else {
                ReleaseState::Active
            },
            removed: false,
        });
    }
    Ok(KeyScan {
        candidates,
        fingerprint: fingerprint.join("\n"),
        withdrawn_only: held_any && withdrawn_only,
        leaving,
        orphaned,
    })
}

/// Whether `record`, which only an unfinished change withholds, would be
/// released to this caller without that change, in the state the key has: an
/// `active` key to everyone, a `staged` one, and a `messaging` predecessor in
/// its hold, to the holder of record alone. Never an `attestation` or `update`
/// key, nor a signing predecessor past its switch, which no release carries.
#[cfg(feature = "webvh")]
fn due_but_for_change(
    binding: Option<&vta_key_roles::role_keys::RoleBinding>,
    record: &vta_sdk::keys::KeyRecord,
    scheduled: Option<vta_key_roles::rotate::ScheduledState>,
    messaging: bool,
    to_holder: bool,
) -> bool {
    use vta_key_roles::rotate::ScheduledState;
    if binding.is_some_and(|b| b.role == "attestation" || b.role == "update")
        || record.effective_purpose() == Some(vta_sdk::keys::KeyPurpose::DidUpdate)
    {
        return false;
    }
    match scheduled {
        Some(ScheduledState::Retiring | ScheduledState::Retired) => messaging && to_holder,
        Some(ScheduledState::Staged) => to_holder,
        _ => true,
    }
}

/// The first key of `leaving` the DID's current document still lists, where
/// the bundle would be incomplete without it (2.0 Conformance item 8): the
/// caller would be released the key but for the unfinished change that removes
/// it, whatever other keys serve the same use; or no released `active` key
/// serves a use of it (key agreement, or signing). Under `messaging_only` only
/// a `messaging` key whose one relationship is `keyAgreement` is due, and key
/// agreement alone counts as a use, since no other key is released.
#[cfg(feature = "webvh")]
fn left_out_by_change(
    did: &str,
    doc: &DidDocument,
    candidates: &[Candidate],
    leaving: &[Leaving],
    messaging_only: bool,
) -> Option<String> {
    let (document, log_did) = (doc.document.as_ref()?, doc.log_did.as_deref()?);
    let uses = |kid: &str| -> Vec<bool> {
        relationships_of(did, log_did, document, kid)
            .into_iter()
            .map(|r| r == "keyAgreement")
            .filter(|agreement| *agreement || !messaging_only)
            .collect()
    };
    let due = |k: &Leaving| {
        let listed = relationships_of(did, log_did, document, &k.kid);
        k.due
            && if messaging_only {
                k.messaging && listed == ["keyAgreement"]
            } else {
                !listed.is_empty()
            }
    };
    let served: Vec<bool> = candidates
        .iter()
        .filter(|c| c.state == ReleaseState::Active && c.published.is_some())
        .flat_map(|c| uses(&c.kid))
        .collect();
    leaving
        .iter()
        .find(|k| due(k) || uses(&k.kid).iter().any(|u| !served.contains(u)))
        .map(|k| k.kid.clone())
}

/// A key withheld only because an unfinished change, not a revocation, removes
/// it.
#[cfg(feature = "webvh")]
struct Leaving {
    kid: String,
    /// See [`due_but_for_change`].
    due: bool,
    /// Whether the key-role record gives it `messaging` for this identity.
    messaging: bool,
}

/// What [`scan_keys`] reads of a DID's keys.
#[cfg(feature = "webvh")]
struct KeyScan {
    /// The keys the answer carries.
    candidates: Vec<Candidate>,
    /// The DID's key state (what `bundleVersion` follows).
    fingerprint: String,
    /// Whether key material is held for the DID and every such key is
    /// withdrawn.
    withdrawn_only: bool,
    leaving: Vec<Leaving>,
    /// The records of keys withheld because of a mark no plan owns any more.
    orphaned: Vec<String>,
}

/// What a key's pending retirement stands for.
#[cfg(feature = "webvh")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// A plan that revokes a key (`vta/dids/keys/revoke`, or any plan with a
    /// `revokeKey` change) holds it: its removal records no decryption hold
    /// (VTI-KEY-236), so the key is withdrawn, not withheld.
    Revocation,
    /// Another change holds it, and ends it one way or the other.
    Change,
    /// No plan holds it: its plan lapsed, or a restore brought the mark back
    /// without it. Nothing ends it but an operator, or the reconciler once the
    /// document no longer lists the key
    /// (`did_webvh::key_role_reconcile::resolve_orphaned_marks`).
    Orphaned,
}

/// What holds `key_id`'s pending retirement, `None` when there is none. A
/// mark this build cannot read names no plan, so nothing here ends it. A
/// store that cannot be read is an error.
#[cfg(feature = "webvh")]
async fn pending_removal(deps: &ExportDeps<'_>, key_id: &str) -> Result<Option<Removal>, AppError> {
    use crate::operations::dids::role_keys::{
        RETIRE_PENDING_PREFIX, RetirementMark, WEBS_ROLE_ROTATION_PREFIX, is_compromise_plan,
    };
    let row = format!("{RETIRE_PENDING_PREFIX}{key_id}");
    let Some(raw) = deps.keys_ks.get_raw(row.clone()).await? else {
        return Ok(None);
    };
    let Ok(mark) = serde_json::from_slice::<RetirementMark>(&raw) else {
        return Ok(Some(Removal::Orphaned));
    };
    let plans = crate::operations::dids::plans::PlanStore::new(deps.plans_ks);
    let mut held = false;
    for owner in mark.owners() {
        // Held by the rotation staged in the identity's record, not by a plan.
        if owner.preview_id.starts_with(WEBS_ROLE_ROTATION_PREFIX) {
            held = true;
            continue;
        }
        let plan = match plans.get(&owner.preview_id).await? {
            Some(p) => Some(p),
            None => plans.get_quarantined(&owner.preview_id).await?,
        };
        if let Some(plan) = plan {
            if is_compromise_plan(&plan) {
                return Ok(Some(Removal::Revocation));
            }
            held = true;
        }
    }
    if held {
        return Ok(Some(Removal::Change));
    }
    // A plan ends its mark and goes; read in between, it leaves no orphan.
    Ok(match deps.keys_ks.get_raw(row).await? {
        Some(now) if now == raw => Some(Removal::Orphaned),
        Some(_) => Some(Removal::Change),
        None => None,
    })
}

/// Tell the operator that `key_id` of `did` is withheld from this release for
/// good, and what ends it.
#[cfg(feature = "webvh")]
async fn alert_orphaned_mark(
    deps: &ExportDeps<'_>,
    refusal: &Refusal<'_>,
    did: &str,
    key_id: &str,
) {
    let detail = format!(
        "withheld: a pending retirement whose change is gone holds the key; read the DID's \
         published document: if it still lists the key and the key is not compromised, stop the \
         VTA and run `vta key-roles marks lift {key_id} --reason <text>`, otherwise revoke \
         or rotate the key"
    );
    tracing::error!(
        security_alert = true,
        did = %did,
        context = %refusal.context_id,
        key = %key_id,
        "{detail}"
    );
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        crate::operations::did_webvh::key_role_reconcile::MARK_KEPT_ACTION,
        &refusal.auth.did,
        Some(key_id),
        "withheld",
        Some(refusal.binding),
        Some(refusal.context_id),
        Some(&detail),
    )
    .await;
}

/// The DID's key state as [`scan_keys`] reads it, read again from the live
/// records: what a release's `bundleVersion` is committed against (L4 of
/// #3476's review), so a state read earlier can never take a version a later
/// state was given. `None` when anything cannot be read.
#[cfg(feature = "webvh")]
async fn fingerprint_now(deps: &ExportDeps<'_>, context_id: &str, did: &str) -> Option<String> {
    let all = strict_key_records(deps.keys_ks).await.ok()?;
    let records: Vec<_> = all
        .into_iter()
        .filter(|r| r.context_id.as_deref() == Some(context_id))
        .collect();
    let doc = read_did_document(deps, did).await.ok()?;
    scan_keys(deps, did, &records, &doc, None)
        .await
        .ok()
        .map(|scan| scan.fingerprint)
}

/// Raise `did`'s `bundleVersion` for its key state as it is now, and answer it:
/// what a revocation's notice needs before it is sent (`changed/0.2`).
///
/// A bundle at or after the version answered was built from this state or a
/// later one: a release still being built from an earlier state cannot commit
/// its version once this one is recorded ([`commit_bundle_version`]), and one
/// already released has a lower number. Asked again for the same state it
/// answers the same version.
#[cfg(feature = "webvh")]
pub async fn raise_bundle_version(
    deps: &ExportDeps<'_>,
    context_id: &str,
    did: &str,
) -> Result<u64, AppError> {
    const ATTEMPTS: usize = 5;
    for _ in 0..ATTEMPTS {
        let Some(state) = fingerprint_now(deps, context_id, did).await else {
            // Any key record may be one of this DID's, so one that cannot be
            // read is named.
            let why = match strict_key_records(deps.keys_ks).await {
                Err(e) => format!(": {e}"),
                Ok(_) => String::new(),
            };
            return Err(AppError::Internal(format!(
                "the key state of {did} cannot be read{why}"
            )));
        };
        let next = propose_bundle_version(deps.contexts_ks, did, &state).await?;
        if commit_bundle_version(deps.contexts_ks, did, &next).await? {
            return Ok(next.version);
        }
    }
    Err(AppError::Conflict(format!(
        "the bundleVersion of {did} kept changing"
    )))
}

/// Step 3 of the module documentation, the task's own refusals in its order,
/// for either authority: `notFound`, `failedPrecondition`, then the
/// `notReleasable` refusals about a key that hold for every caller. `entry_id`
/// is the entry a holder of record is recorded by, under the capability;
/// `None` under `key-export`, which takes no staged key.
#[cfg(feature = "webvh")]
async fn read_did_keys(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    binding: &str,
    entry_id: Option<&str>,
    refusal: &mut Refusal<'_>,
) -> Result<DidKeys, Refused> {
    use vta_sdk::keys::KeyOrigin;
    let ctx = match crate::contexts::get_context(deps.contexts_ks, context_id).await {
        Ok(Some(ctx)) => ctx,
        Ok(None) => {
            return Err(refusal
                .task("context-not-found", None, Refused::NotFound)
                .await);
        }
        Err(_) => return Err(refusal.deny("context-unreadable", None).await),
    };
    let Some(did) = ctx.did.clone() else {
        return Err(refusal
            .task("context-has-no-did", None, Refused::FailedPrecondition)
            .await);
    };
    refusal.did = Some(did.clone());

    // Every context's base, failing closed on a row that cannot be read.
    // Read once for the request: the owner check and every key's release use
    // this one set.
    let contexts = match crate::operations::key_custody::list_custody_contexts(
        deps.contexts_ks,
        deps.audit,
        &auth.did,
        binding,
    )
    .await
    {
        Ok(cs) => cs,
        Err(_) => return Err(refusal.deny("contexts-unreadable", None).await),
    };

    // Every key record, read strictly: one row that cannot be read, or whose
    // record names another key id, refuses (VTI-CTX-033, VTI-CTX-034), since a
    // listing short of a row could leave out the record that decides.
    let all_records = match strict_key_records(deps.keys_ks).await {
        Ok(r) => r,
        Err(e) => {
            alert_node_wide(
                "keys-unreadable",
                &e.to_string(),
                "a record under the `key:` prefix of the keys keyspace failed to deserialize \
                 or holds another key's record; restore it from a backup or delete the key, \
                 then retry",
            );
            return Err(refusal.deny("keys-unreadable", None).await);
        }
    };
    let records: Vec<vta_sdk::keys::KeyRecord> = all_records
        .iter()
        .filter(|r| r.context_id.as_deref() == Some(context_id))
        .cloned()
        .collect();

    let doc = match read_did_document(deps, &did).await {
        Ok(d) => d,
        Err(condition) => return Err(refusal.deny(condition, None).await),
    };
    if doc.head.as_ref().is_some_and(|h| deactivated(&h.log)) {
        return Err(refusal
            .task("did-deactivated", None, Refused::FailedPrecondition)
            .await);
    }
    let holder = match entry_id {
        Some(entry_id) => {
            match vti_common::acl::is_secrets_holder(deps.acl_ks, &did, entry_id).await {
                Ok(true) => Some(entry_id),
                Ok(false) => None,
                Err(_) => return Err(refusal.deny("holders-unreadable", None).await),
            }
        }
        None => None,
    };
    let KeyScan {
        candidates,
        fingerprint,
        withdrawn_only,
        leaving,
        orphaned,
    } = match scan_keys(deps, &did, &records, &doc, holder).await {
        Ok(scan) => scan,
        Err((condition, key)) => return Err(refusal.deny(condition, Some(&key)).await),
    };
    if withdrawn_only {
        return Err(refusal
            .task("every-key-withdrawn", None, Refused::FailedPrecondition)
            .await);
    }
    // VTI-CTX-044 items 1 and 2: under `context-messaging-release` only a key
    // the key-role record gives `messaging` for this identity, and whose only
    // relationship in the document is `keyAgreement`, is a candidate; every
    // other key is left out before any refusal reads it, so a DID with none
    // is answered empty, never `failedPrecondition` or `notReleasable`.
    let candidates = if refusal.authority == Authority::ContextMessagingRelease {
        let mut kept = Vec::with_capacity(candidates.len());
        for c in candidates {
            let binding_row =
                match crate::operations::dids::role_keys::binding(deps.keys_ks, &c.record.key_id)
                    .await
                {
                    Ok(b) => b,
                    Err(_) => {
                        return Err(refusal
                            .deny("binding-unreadable", Some(&c.record.key_id))
                            .await);
                    }
                };
            let messaging = binding_row.is_some_and(|b| {
                b.role == "messaging" && doc.log_did.as_deref() == Some(b.did.as_str())
            });
            let key_agreement_only = match (&doc.document, &doc.log_did) {
                (Some(document), Some(log_did)) if c.published.is_some() => {
                    relationships_of(&did, log_did, document, &c.kid) == ["keyAgreement"]
                }
                // Not in the document (staged, or removed in its hold): its
                // role decides, and `messaging` renders as `keyAgreement`.
                _ => c.published.is_none(),
            };
            if messaging && key_agreement_only {
                kept.push(c);
            }
        }
        kept
    } else {
        candidates
    };

    // While a change to the DID is unfinished its document still lists the keys
    // the change removes. An answer without them would read as "destroy them"
    // to a holder that serves the DID now, so it is refused until the change
    // ends (2.0 Conformance item 8).
    if let Some(kid) = left_out_by_change(
        &did,
        &doc,
        &candidates,
        &leaving,
        refusal.authority == Authority::ContextMessagingRelease,
    ) {
        return Err(refusal
            .task(CHANGE_UNFINISHED, Some(&kid), Refused::Unavailable)
            .await);
    }
    for key_id in &orphaned {
        alert_orphaned_mark(deps, refusal, &did, key_id).await;
    }

    // `notReleasable`: a key no caller may take (VTI-CTX-033 item 5).
    for c in &candidates {
        let key_id = c.record.key_id.as_str();
        match crate::operations::dids::role_keys::binding(deps.keys_ks, key_id).await {
            Ok(Some(b)) if b.export.never_exportable => {
                return Err(refusal
                    .task("never-exportable", Some(key_id), Refused::NotReleasable)
                    .await);
            }
            Ok(_) => {}
            Err(_) => return Err(refusal.deny("binding-unreadable", Some(key_id)).await),
        }
        if c.record.origin == KeyOrigin::Internal {
            return Err(refusal
                .task("internal-key", Some(key_id), Refused::NotReleasable)
                .await);
        }
        if c.record.exportable == Some(false) {
            return Err(refusal
                .task("non-exportable", Some(key_id), Refused::NotReleasable)
                .await);
        }
        // In force: not held by a rotation, a retirement or a room's end, nor
        // with a schedule that cannot be read. `keys/export-secret` refuses
        // such a key to every caller, so it is VTI-CTX-033 item 5's, answered
        // `notReleasable` here in the task's order (VTI-CTX-034 item 3), not
        // the capability's `permissionDenied`. A planned rotation's `staged`
        // successor is in force for its holder of record alone (CONVENTIONS
        // §10.2, §22.3), which is the only requester a staged candidate
        // reaches.
        if crate::operations::key_custody::require_key_in_force_as(
            deps.keys_ks,
            deps.audit,
            &auth.did,
            key_id,
            binding,
            match c.state {
                ReleaseState::Active => crate::operations::key_custody::InForce::Strict,
                ReleaseState::Staged => {
                    crate::operations::key_custody::InForce::StagedSuccessorToHolder
                }
                // A `messaging` key in its decryption hold, to a holder of
                // record the hold names: the one exception to "a retired or
                // revoked key is refused for every use" (VTI-KEY-236).
                ReleaseState::Retiring { .. } => {
                    crate::operations::key_custody::InForce::DecryptionHoldToHolder
                }
            },
        )
        .await
        .is_err()
        {
            return Err(refusal
                .task("key-not-in-force", Some(key_id), Refused::NotReleasable)
                .await);
        }
    }

    let DidDocument {
        log_did,
        head,
        document,
        methods,
    } = doc;
    Ok(DidKeys {
        did,
        contexts,
        all_records,
        records,
        log_did,
        head,
        document,
        methods,
        candidates,
        fingerprint,
    })
}

/// Steps 3 and 4 of the module documentation, under the capability.
#[cfg(feature = "webvh")]
#[allow(clippy::too_many_arguments)]
async fn plan_held_log(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    entry: &AclEntry,
    entry_id: &str,
    context_id: &str,
    binding: &str,
    node_did: &str,
    mut refusal: Refusal<'_>,
) -> Result<ReleasePlan, Refused> {
    use vta_sdk::did_secrets::select_secret_kid;
    use vta_sdk::keys::{KeyOrigin, KeyStatus};
    use vti_common::acl::KeyScope;

    // 3. The task's own refusals, to an entitled entry, in its order.
    let authority = refusal.authority;
    let DidKeys {
        did,
        contexts,
        all_records,
        records,
        log_did,
        head,
        document,
        methods,
        candidates,
        fingerprint,
    } = read_did_keys(
        deps,
        auth,
        context_id,
        binding,
        Some(entry_id),
        &mut refusal,
    )
    .await?;

    // `notReleasable`, under this capability: the log's update authority.
    for c in &candidates {
        let key_id = c.record.key_id.as_str();
        // The log's update authority: the update keys in force, or once
        // pre-rotation commits the next, the key whose hash it commits (a
        // level-1 did:webvh without pre-rotation signs its log with `#key-0`).
        if let Some(head) = &head {
            // The key that can sign the log's next entry. Under pre-rotation
            // that is only a key `nextKeyHashes` commits: the active
            // `updateKeys` signed the head and can sign nothing after it, so
            // they hold no update authority (and a level-1 DID's method key,
            // which is one of them, is releasable). Without pre-rotation, the
            // active `updateKeys` are the authority.
            //
            // Residual risk, accepted (recorded in vti-spec's rationale, which
            // recommends witnesses for a released DID): a released level-1 key
            // is one of the head's `updateKeys`, so while it cannot extend the
            // log it could sign a replacement for the head entry. Serving that
            // fork needs control of the host or a resolver that has not cached
            // the head, and witnesses and watchers detect it. Refusing these
            // keys instead would make every level-1 DID unreleasable.
            let authority = if head.next_key_hashes.is_empty() {
                head.active_update_keys.contains(&c.record.public_key)
            } else {
                match affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(
                    &c.record.public_key,
                ) {
                    Ok(hash) => head.next_key_hashes.contains(&hash),
                    Err(_) => return Err(refusal.deny("key-unhashable", Some(key_id)).await),
                }
            };
            if authority {
                return Err(refusal
                    .task("update-authority", Some(key_id), Refused::NotReleasable)
                    .await);
            }
        }
    }

    // 4. This section's conditions, each the one `permissionDenied`.
    // Item 1: a durable identity whose log this node holds, never a `did:key`
    // or any other kind, and never a DID the node presents as itself.
    if did.starts_with("did:key:") {
        return Err(refusal.deny("did-key", None).await);
    }
    let (Some(log_did), Some(_), Some(document)) = (log_did, head.as_ref(), document) else {
        return Err(refusal.deny("method-not-node-owned-durable", None).await);
    };
    let own_did = match crate::contexts::get_context(deps.contexts_ks, OWN_IDENTITY_CONTEXT).await {
        Ok(c) => c.and_then(|c| c.did),
        Err(_) => return Err(refusal.deny("contexts-unreadable", None).await),
    };
    let is_own = |o: &str| {
        crate::operations::did_webvh::holder_guard::same_identity(o, &did)
            || crate::operations::did_webvh::holder_guard::same_identity(o, &log_did)
    };
    // The `vta` context's DID, the configured VTA DID, and the raise marker.
    // With no configured DID the node cannot tell its own: nothing is released.
    if node_did.is_empty() {
        return Err(refusal.deny("node-did-unset", None).await);
    }
    let own = context_id == OWN_IDENTITY_CONTEXT
        || own_did.as_deref().is_some_and(is_own)
        || is_own(node_did);
    match crate::webvh_store::own_raised(deps.webvh_ks, &log_did).await {
        Ok(false) if !own => {}
        Ok(_) => return Err(refusal.deny("node-own-did", None).await),
        Err(_) => return Err(refusal.deny("log-unreadable", None).await),
    }

    // Item 6: no identifier of the DID is an ACL subject.
    for name in did_identifiers(&did, &log_did, &document) {
        match vti_common::acl::get_acl_entry(deps.acl_ks, &name).await {
            Ok(None) => {}
            Ok(Some(_)) => return Err(refusal.deny("did-is-acl-subject", None).await),
            Err(_) => return Err(refusal.deny("acl-unreadable", None).await),
        }
    }

    // Item 2: every published method of the DID is backed by this context's
    // records alone; a method whose active record sits in another context
    // refuses, rather than being left out.
    for (kid, _) in &methods {
        if all_records.iter().any(|r| {
            r.status == KeyStatus::Active
                && r.context_id.as_deref() != Some(context_id)
                && select_secret_kid(&did, &r.key_id, None).as_deref() == Some(kid.as_str())
        }) {
            return Err(refusal.deny("record-of-another-context", None).await);
        }
    }

    // Item 7: the entry's key narrowing; `none` releases nothing.
    let scope = entry.key_scope();
    if matches!(&scope, KeyScope::Keys(k) if k.is_empty()) {
        return Err(refusal.deny("key-narrowing-none", None).await);
    }

    // Item 6's subjects read by decoding, once for every key. A subject that
    // is not a DID cannot be decoded, and refuses.
    let subjects = match acl_subjects(deps.acl_ks).await {
        Ok(s) => s,
        Err(_) => return Err(refusal.deny("acl-unreadable", None).await),
    };
    if let Some(bad) = subjects.iter().find(|s| !s.starts_with("did:")) {
        alert_node_wide(
            "acl-subject-undecodable",
            bad,
            "an ACL subject is not a DID (stored hashed, or written by another tool), so no \
             key can be ruled out as that subject; rewrite the entry under its DID or delete \
             it with acl/delete, then retry",
        );
        return Err(refusal.deny("acl-subject-undecodable", None).await);
    }
    let mut keys: Vec<PlannedKey> = Vec::with_capacity(candidates.len());
    for c in candidates {
        let key_id = c.record.key_id.as_str();
        // Item 2: backs a method by the node's own records, its public half
        // the published one; one active record per method.
        let backing = records
            .iter()
            .filter(|r| {
                r.status == KeyStatus::Active
                    && select_secret_kid(&did, &r.key_id, None).as_deref() == Some(c.kid.as_str())
            })
            .count();
        let backs = if c.removed {
            // A removed `messaging` key in its recorded hold (VTI-KEY-236):
            // no method lists it any more, and no active record names its
            // method; its custodian record names this identity, and the hold
            // was recorded for this record's material (checked when the
            // candidate was taken, and again by custody at delivery).
            backing == 0
                && crate::operations::dids::role_keys::binding(deps.keys_ks, key_id)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|b| b.did == log_did && b.role == "messaging")
        } else {
            backing == 1
                && match &c.published {
                    Some(pk) => !pk.is_empty() && *pk == c.record.public_key,
                    // A staged role key, whose custodian record names this
                    // identity (checked when the candidate was taken).
                    None => crate::operations::dids::role_keys::binding(deps.keys_ks, key_id)
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|b| b.did == log_did),
                }
        };
        if !backs {
            return Err(refusal.deny("method-not-backed", Some(key_id)).await);
        }
        // Item 3: derived, strictly under a base whose owning context is this
        // one (VTI-CTX-037).
        if c.record.origin != KeyOrigin::Derived {
            return Err(refusal.deny("not-derived", Some(key_id)).await);
        }
        let Ok(path) = vta_keys::custody::parse_path(&c.record.derivation_path) else {
            return Err(refusal.deny("path-unreadable", Some(key_id)).await);
        };
        // `owning_context` skips a base it cannot parse; attribution that
        // rests on a skipped base is not established, so refuse (VTI-CTX-033:
        // "MUST refuse when it cannot establish one").
        if !contexts.every_base_parses() {
            return Err(refusal.deny("context-base-unreadable", Some(key_id)).await);
        }
        let owner = vta_keys::custody::owning_context(&path, contexts.pairs());
        if owner != Some(context_id) {
            return Err(refusal
                .deny("path-outside-context-base", Some(key_id))
                .await);
        }
        // A deleted child's base stays reserved to it and paths under it stay
        // attributed to it (VTI-CTX-037), but a deleted child has no record in
        // the live set `owning_context` reads. Child bases are
        // `{base}/<n>'` from this context's per-parent counter, which never
        // reuses a value, so every `n` below the counter's next value is, or
        // was, a child's base. A path strictly under such a base — two or more
        // indexes below this context's base — is that child's, live or
        // deleted, never this context's. This context's own keys sit one index
        // below its base (`allocate_path`), so they never reach this test.
        let Some(own_base) = contexts
            .base_of(context_id)
            .and_then(|b| vta_keys::custody::parse_path(b).ok())
        else {
            return Err(refusal.deny("context-base-unreadable", Some(key_id)).await);
        };
        //
        // Below a branch a restore drew (`vti_common::store::branch`) this
        // context's own keys sit exactly one index deeper, so anything deeper
        // still is a child's: refused without asking a counter.
        let below = &path.path()[own_base.path().len()..];
        if below.len() >= 2 && below[0].is_hardened() {
            let first = below[0].to_u32();
            let childs = if vti_common::store::branch::is_branch(first) {
                below.len() > 2
            } else {
                match vti_common::store::counter::peek_u32(
                    deps.contexts_ks,
                    &format!("ctx_counter:{context_id}"),
                )
                .await
                {
                    Ok(next_child) => first < next_child,
                    Err(_) => {
                        return Err(refusal.deny("contexts-unreadable", Some(key_id)).await);
                    }
                }
            };
            if childs {
                return Err(refusal.deny("path-under-child-base", Some(key_id)).await);
            }
        }
        // Item 7: within the entry's key narrowing.
        if !scope.allows(key_id) {
            return Err(refusal.deny("key-outside-narrowing", Some(key_id)).await);
        }
        // Item 6: no identifier of the key is an ACL subject — by lookup,
        // each `did:key` of it (its X25519 form included), and by decoding,
        // every `did:jwk`, `did:peer:0`, `did:peer:2` and `did:peer:4`.
        let (Some(forms), Some(material)) =
            (key_identifiers(&c.record), KeyMaterial::of(&c.record))
        else {
            return Err(refusal.deny("key-identifiers-unknown", Some(key_id)).await);
        };
        for form in forms {
            match vti_common::acl::get_acl_entry(deps.acl_ks, &form).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    return Err(refusal.deny("key-is-acl-subject", Some(key_id)).await);
                }
                Err(_) => return Err(refusal.deny("acl-unreadable", Some(key_id)).await),
            }
        }
        for subject in &subjects {
            match subject_decodes_to(subject, &material) {
                Some(false) => {}
                Some(true) => {
                    return Err(refusal.deny("key-is-acl-subject", Some(key_id)).await);
                }
                None => {
                    alert_node_wide(
                        "acl-subject-undecodable",
                        subject,
                        "an ACL subject of a key-carrying DID method (did:jwk, did:peer:0, \
                         did:peer:2, did:peer:4) cannot be decoded — a short-form did:peer:4 \
                         carries only a hash — so it may name any key; re-enrol it under its \
                         long form or another DID, or delete it with acl/delete, then retry",
                    );
                    return Err(refusal.deny("key-is-acl-subject", Some(key_id)).await);
                }
            }
        }
        keys.push(PlannedKey {
            kid: c.kid,
            record: c.record,
            state: c.state,
        });
    }

    Ok(ReleasePlan {
        context_id: context_id.to_string(),
        did,
        entry_id: entry_id.to_string(),
        entry_bytes: Vec::new(),
        answer: String::new(),
        binding: binding.to_string(),
        keys,
        contexts,
        fingerprint,
        version: BundleVersion::default(),
        authority,
    })
}

/// Decide a `vta/contexts/secrets/2.0` request from an entry `key-export`
/// entitles: an export under VTI-VTA-003, answered under `key-export` whether
/// or not the entry also holds `context-secrets-release` (VTI-CTX-030 item 3).
///
/// The capability's conditions (VTI-CTX-033) do not apply, and no holder of
/// record is recorded by an entry; what applies is what 1.0 applies to the
/// same caller — its scope covers the context, each key passes the export
/// door, which audits it — plus the task's own refusals (`notFound`,
/// `failedPrecondition`, `notReleasable`, in its order) and its key set:
/// the DID's `active` keys alone, never a staged or retiring one, since the
/// caller is not the DID's holder of record by an entry. Sealed, so not
/// refused over a binding confidential hop by hop: `vta/contexts/secrets/2.0`
/// *Security* says the channel "is no longer what protects the keys, so a
/// recipient **MAY** serve this version over a binding that is confidential
/// only hop by hop" (a recipient SHOULD prefer one confidential end to end).
/// VTI-CTX-035's end-to-end requirement is the capability's alone, and 1.x's
/// refusal of HTTPS (`keys::export_key_secret_in`) exists because 1.x carries
/// keys in the clear. Each key is audited under the binding it arrived on.
pub async fn authorize_key_export(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    channel: ExportChannel<'_>,
) -> Result<ReleasePlan, Refused> {
    let binding = channel.audit_channel();
    let entry_id = match vti_common::acl::get_acl_entry(deps.acl_ks, &auth.did).await {
        Ok(Some(entry)) => entry.entry_id,
        Ok(None) => None,
        Err(_) => return Err(Refused::Internal),
    };
    #[allow(unused_mut)]
    let mut refusal = Refusal {
        deps,
        auth,
        context_id,
        binding,
        entry: entry_id
            .clone()
            .unwrap_or_else(|| format!("subject:{}", auth.did)),
        holds: false,
        authority: Authority::KeyExport,
        did: None,
        answer: String::new(),
    };
    // Scope, before the context is looked up: the refusal 1.0 gives the same
    // caller, naming only the context it asked for.
    if let Err(e) = auth.require_context(context_id) {
        refusal.answer = match e {
            AppError::Forbidden(m) => m,
            other => other.to_string(),
        };
        return Err(refusal.deny("context-outside-scope", None).await);
    }
    refusal.answer = format!("vta/contexts/secrets: access denied to context {context_id}");

    #[cfg(feature = "webvh")]
    {
        let DidKeys {
            did,
            contexts,
            candidates,
            fingerprint,
            ..
        } = read_did_keys(deps, auth, context_id, binding, None, &mut refusal).await?;
        // A `did:webs` gets exactly the keys its current document lists, as
        // 1.0 gives it (`export::restrict_to_webs_document`).
        let listed = super::export::webs_listed_methods(deps, &did).await;
        let keys = candidates
            .into_iter()
            .filter(|c| listed.as_ref().is_none_or(|l| l.contains(&c.kid)))
            .map(|c| PlannedKey {
                kid: c.kid,
                record: c.record,
                state: ReleaseState::Active,
            })
            .collect();
        let version = propose(deps, &did, &fingerprint).await?;
        Ok(ReleasePlan {
            context_id: context_id.to_string(),
            did,
            entry_id: refusal.entry.clone(),
            entry_bytes: Vec::new(),
            answer: refusal.answer.clone(),
            binding: binding.to_string(),
            keys,
            contexts,
            fingerprint,
            version,
            authority: Authority::KeyExport,
        })
    }
    #[cfg(not(feature = "webvh"))]
    {
        Err(refusal.deny("method-not-served", None).await)
    }
}

/// Hand over `plan`'s keys to `auth` and build the cleartext 2.0 seals.
///
/// Under `context-secrets-release`: record the entry as a holder of record of
/// the DID, then load each key through the export door, each with its own row
/// naming the capability (VTI-CTX-035, VTI-CTX-036). Under `key-export`: no
/// holder of record by an entry; each key goes through the export door as
/// `keys/export-secret` and 1.0 take it, re-checking `key-export`, its row
/// naming that authority, and the DID is recorded as exported, as 1.0 records
/// it (VTI-KEY-227).
///
/// What this returns is the bundle **before** it is sealed and before its
/// summary row: the 2.0 handler seals it, v3 to the request's `sealingKey`
/// under `PinnedOnly`, and never sends it any other way (VTI-CTX-035), then
/// calls [`commit`].
#[cfg(feature = "webvh")]
pub async fn deliver(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    plan: ReleasePlan,
) -> Result<Released, Refused> {
    let refusal = Refusal {
        deps,
        auth,
        context_id: &plan.context_id,
        binding: &plan.binding,
        entry: plan.entry_id.clone(),
        holds: plan.authority.is_capability(),
        authority: plan.authority,
        did: Some(plan.did.clone()),
        answer: plan.answer.clone(),
    };

    if plan.authority.is_capability() {
        // The holder of record, by the entry, before any key is loaded
        // (VTI-CTX-035), beside any other.
        // Written only while the entry is exactly as authorized: an entry removed
        // or changed since leaves no row and takes nothing.
        let holder = vti_common::acl::SecretsHolder::new(
            plan.entry_id.clone(),
            auth.did.clone(),
            plan.did.clone(),
        );
        match vti_common::acl::mark_secrets_holder(deps.acl_ks, &holder, plan.entry_bytes.clone())
            .await
        {
            Ok(true) => {}
            // Changed since the decision: the one answer, as any refusal.
            Ok(false) => return Err(refusal.deny("entry-changed", None).await),
            Err(_) => {
                refusal.record("holder-of-record-unwritten", None).await;
                return Err(Refused::Internal);
            }
        }
    }

    let detail = format!(
        "authority={}; entry={}",
        plan.authority.as_str(),
        plan.entry_id
    );
    let mut secrets: Vec<SecretEntry> = Vec::with_capacity(plan.keys.len());
    let mut states: Vec<ReleaseState> = Vec::with_capacity(plan.keys.len());
    for key in &plan.keys {
        let released = match plan.authority {
            Authority::ContextSecretsRelease | Authority::ContextMessagingRelease => {
                super::keys::release_under_context_secrets_release(
                    deps.keys_ks,
                    deps.imported_ks,
                    deps.contexts_ks,
                    deps.engine,
                    deps.audit,
                    auth,
                    &key.record.key_id,
                    &plan.binding,
                    &detail,
                    &plan.contexts,
                    key.state,
                )
                .await
            }
            _ => {
                super::keys::release_under_key_export(
                    deps.keys_ks,
                    deps.imported_ks,
                    deps.contexts_ks,
                    deps.acl_ks,
                    deps.persona_stores(),
                    deps.engine,
                    deps.audit,
                    auth,
                    &key.record.key_id,
                    &plan.binding,
                    &detail,
                    &plan.contexts,
                )
                .await
            }
        };
        match released {
            // VTI-CTX-033 item 2: the material's own public half is the public
            // key the node's record holds for the method. The record was
            // matched to the published method when the release was decided;
            // this matches the material derived from the record's path to it,
            // so a record whose path names other material releases nothing.
            Ok(mut secret) if secret.public_key_multibase != key.record.public_key => {
                use zeroize::Zeroize;
                secret.private_key_multibase.zeroize();
                zeroize_all(&mut secrets);
                return Err(refusal
                    .deny("material-does-not-match-record", Some(&key.record.key_id))
                    .await);
            }
            Ok(secret) => {
                states.push(key.state);
                secrets.push(SecretEntry {
                    key_id: key.kid.clone(),
                    key_type: secret.key_type,
                    private_key_multibase: secret.private_key_multibase,
                })
            }
            Err(_) => {
                zeroize_all(&mut secrets);
                refusal
                    .record("release-failed", Some(&key.record.key_id))
                    .await;
                return Err(Refused::Internal);
            }
        }
    }

    // The DID's keys now have a holder outside this VTA under `key-export`:
    // recorded before they leave, as 1.0 records it (VTI-KEY-227, VTI-KEY-233).
    if plan.authority == Authority::KeyExport
        && !secrets.is_empty()
        && record_exported(deps, auth, &plan).await.is_err()
    {
        zeroize_all(&mut secrets);
        refusal.record("export-unrecorded", None).await;
        return Err(Refused::Internal);
    }

    // The cleartext 2.0 seals, and its `bundleDigest`.
    let built = sealed_payload(&plan.did, plan.version.version, &secrets, &states);
    let ids: Vec<String> = secrets.iter().map(|s| s.key_id.clone()).collect();
    zeroize_all(&mut secrets);
    let (payload, digest) = match built {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(did = %plan.did, "the released keys do not form a 2.0 bundle: {e}");
            refusal.record("bundle-unbuildable", None).await;
            return Err(Refused::Internal);
        }
    };
    Ok(Released {
        did: plan.did,
        bundle_version: plan.version.version,
        digest,
        payload,
        commit: Commit {
            context_id: plan.context_id,
            entry_id: plan.entry_id,
            binding: plan.binding,
            answer: plan.answer,
            authority: plan.authority,
            fingerprint: plan.fingerprint,
            version: plan.version,
            ids,
            states,
        },
    })
}

/// What [`commit`] needs of a delivery: everything but the keys.
#[derive(Debug)]
pub struct Commit {
    context_id: String,
    entry_id: String,
    binding: String,
    answer: String,
    authority: Authority,
    fingerprint: String,
    version: BundleVersion,
    ids: Vec<String>,
    /// The state of each key, as [`Self::ids`].
    #[cfg_attr(not(feature = "webvh"), allow(dead_code))]
    states: Vec<ReleaseState>,
}

/// Finish a release once its bundle is sealed: raise `bundleVersion` to the
/// version it was built with, if the DID's key state is still the one the
/// decision read (L3, L4 of #3476's review), then write the summary row — the
/// key ids released, the authority and the bundle's digest, never the
/// material (VTI-CTX-036). Durable, as an export's row is: a failure of either
/// is an internal error, and the sealed bundle is discarded unreturned.
pub async fn commit(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    digest: &str,
    commit: Commit,
) -> Result<(), Refused> {
    let refusal = Refusal {
        deps,
        auth,
        context_id: &commit.context_id,
        binding: &commit.binding,
        entry: commit.entry_id.clone(),
        holds: commit.authority.is_capability(),
        authority: commit.authority,
        did: Some(did.to_string()),
        answer: commit.answer.clone(),
    };
    #[cfg(feature = "webvh")]
    let current = fingerprint_now(deps, &commit.context_id, did).await;
    #[cfg(not(feature = "webvh"))]
    let current: Option<String> = None;
    if current.as_deref() != Some(commit.fingerprint.as_str()) {
        tracing::info!(%did, "the DID's keys changed while a release was built; it is discarded");
        refusal.record("key-state-changed", None).await;
        return Err(Refused::Internal);
    }
    match commit_bundle_version(deps.contexts_ks, did, &commit.version).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(%did, "bundleVersion moved while a release was built; it is discarded");
            refusal.record("bundle-version-moved", None).await;
            return Err(Refused::Internal);
        }
        Err(_) => {
            tracing::warn!(%did, "bundleVersion could not be raised");
            refusal.record("bundle-version-unwritten", None).await;
            return Err(Refused::Internal);
        }
    }
    // What the holder's answer to a key change is checked against
    // (`vta/contexts/secrets/adopted`, `bundleDigest`), recorded before the
    // bundle leaves.
    #[cfg(feature = "webvh")]
    {
        let keys: Vec<(String, &'static str)> = commit
            .ids
            .iter()
            .cloned()
            .zip(commit.states.iter().map(|s| s.as_str()))
            .collect();
        if super::dids::held_change::record_released(
            deps.webvh_ks,
            did,
            &commit.entry_id,
            digest,
            commit.version.version,
            &keys,
        )
        .await
        .is_err()
        {
            tracing::warn!(%did, "a released bundle could not be recorded; it is discarded");
            refusal.record("bundle-unrecorded", None).await;
            return Err(Refused::Internal);
        }
    }
    let authority = commit.authority.as_str();
    let summary = format!(
        "authority={authority}; entry={}; did={did}; binding={}; bundleVersion={}; keys={}; \
         digest=sha256:{digest}",
        commit.entry_id,
        commit.binding,
        commit.version.version,
        commit.ids.join(",")
    );
    if vta_audit::record_with_detail(
        deps.audit,
        "key.secret_export",
        &auth.did,
        Some(did),
        "success",
        Some(&commit.binding),
        Some(&commit.context_id),
        Some(&summary),
    )
    .await
    .is_err()
    {
        refusal.record("audit-unwritten", None).await;
        return Err(Refused::Internal);
    }
    tracing::info!(
        channel = %commit.binding,
        context = %commit.context_id,
        %did,
        keys = commit.ids.len(),
        authority,
        "context secrets released by vta/contexts/secrets/2.0"
    );
    Ok(())
}

/// What [`deliver`] hands the 2.0 handler: the cleartext to seal, never sent
/// any other way, with the members the response states in the clear. The
/// cleartext zeroizes its private keys when dropped
/// ([`vta_sdk::sealed_transfer::ContextSecretsSealed`]), so a `Released`
/// dropped anywhere — sealed, refused or failed — leaves none behind.
pub struct Released {
    /// The context's DID.
    pub did: String,
    /// Its `bundleVersion`.
    pub bundle_version: u64,
    /// `bundleDigest`: lowercase hex SHA-256 of the RFC 8785 form of the
    /// sealed `secrets` array.
    pub digest: String,
    /// The cleartext, sealed v3 to the request's `sealingKey` and nowhere else.
    pub payload: vta_sdk::sealed_transfer::ContextSecretsSealed,
    /// What [`commit`] finishes the release with.
    pub commit: Commit,
}

/// Written by hand so a private key never reaches a log.
impl std::fmt::Debug for Released {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Released")
            .field("did", &self.did)
            .field("bundle_version", &self.bundle_version)
            .field("digest", &self.digest)
            .field("payload", &self.payload)
            .finish()
    }
}

impl Released {
    /// The key ids released, in order.
    pub fn key_ids(&self) -> Vec<String> {
        self.payload
            .entries()
            .map(|s| s.key_id().to_string())
            .collect()
    }
}

/// Record a release under `key-export`: the DID's marker, and the credential
/// that took the keys (`dids::holder_record`).
#[cfg(feature = "webvh")]
async fn record_exported(
    deps: &ExportDeps<'_>,
    auth: &AuthClaims,
    plan: &ReleasePlan,
) -> Result<(), AppError> {
    super::dids::holder_record::record_exported(
        deps.webvh_ks,
        deps.acl_ks,
        &plan.did,
        Some(&auth.did),
        &plan.binding,
    )
    .await
}

/// The 2.0 cleartext (`ContextSecretsPayload`) of `secrets`, with each key's
/// state, and its `bundleDigest`: lowercase hex SHA-256 over the RFC 8785 form
/// of the `secrets` array as sealed. Built through the specification's own
/// type, so a key type or state it does not declare is an error here, never a
/// bundle the producer cannot read.
///
/// Each private key is copied once, straight into the cleartext (its
/// `FromStr`, which makes no intermediate copy), never through a JSON value;
/// the canonical form the digest is taken over is zeroized when dropped.
#[cfg(feature = "webvh")]
fn sealed_payload(
    did: &str,
    bundle_version: u64,
    secrets: &[SecretEntry],
    states: &[ReleaseState],
) -> Result<(vta_sdk::sealed_transfer::ContextSecretsSealed, String), String> {
    use vta_sdk::specs::vta::contexts::secrets::v2_0 as t;
    let did: t::ContextSecretsPayloadDid = did.parse().map_err(|e| format!("did: {e}"))?;
    let bundle_version = std::num::NonZeroU64::new(bundle_version)
        .ok_or_else(|| "bundleVersion is zero".to_string())?;
    let mut entries: Vec<t::SecretEntry> = Vec::with_capacity(secrets.len());
    for (s, state) in secrets.iter().zip(states) {
        // Every other member first, so nothing can fail once the key is in.
        let key_id: t::SecretEntryKeyId = s.key_id.parse().map_err(|e| format!("keyId: {e}"))?;
        let key_type: t::SecretEntryKeyType =
            serde_json::from_value(serde_json::to_value(&s.key_type).map_err(|e| e.to_string())?)
                .map_err(|e| format!("keyType: {e}"))?;
        let state_name: t::SecretEntryState =
            serde_json::from_value(serde_json::Value::from(state.as_str()))
                .map_err(|e| format!("state: {e}"))?;
        // `holdUntil` exactly when `retiring` (2.0 Definitions).
        let hold_until = match state {
            ReleaseState::Retiring { hold_until } => Some(
                serde_json::from_value(serde_json::Value::from(crate::clock::unix_rfc3339_secs(
                    *hold_until,
                )))
                .map_err(|e| format!("holdUntil: {e}"))?,
            ),
            _ => None,
        };
        let private: t::SecretEntryPrivateKeyMultibase =
            s.private_key_multibase
                .as_str()
                .parse()
                .map_err(|_| "privateKeyMultibase is empty".to_string())?;
        // Moved through the builder, never copied.
        let entry = t::SecretEntry::builder()
            .key_id(key_id)
            .key_type(key_type)
            .state(state_name)
            .hold_until(hold_until)
            .private_key_multibase(private)
            .try_into()
            .map_err(|e: t::error::ConversionError| e.to_string())?;
        entries.push(entry);
    }
    let payload = vta_sdk::sealed_transfer::ContextSecretsSealed::new(
        t::ContextSecretsPayload::builder()
            .did(did)
            .bundle_version(bundle_version)
            .secrets(entries)
            .try_into()
            .map_err(|e: t::error::ConversionError| e.to_string())?,
    );
    // The one computation the holder checks against (`vta_sdk`).
    let digest = payload.bundle_digest().map_err(|e| e.to_string())?;
    Ok((payload, digest))
}

/// A proposed `bundleVersion`: the version and the row it was read from.
#[derive(Debug, Default)]
pub struct BundleVersion {
    version: u64,
    /// The `ctx-bundle:<DID>` row as read, `None` when absent.
    row: Option<Vec<u8>>,
    /// The state hash the version is for.
    state: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BundleRow {
    version: u64,
    state: String,
}

fn bundle_key(did: &str) -> String {
    format!("ctx-bundle:{did}")
}

/// Propose a DID's `bundleVersion` for the key state `fingerprint` (2.0),
/// reading only: the recorded version if it is for this state, else the next.
/// A counter per DID, raised by [`commit_bundle_version`] every time the state
/// a release reads differs from the one it was last raised for, so it changes
/// whenever the set of keys a holder of record would be released, or the
/// state of any of them, changes.
pub async fn propose_bundle_version(
    contexts_ks: &KeyspaceHandle,
    did: &str,
    fingerprint: &str,
) -> Result<BundleVersion, AppError> {
    use sha2::{Digest, Sha256};
    let state = hex::encode(Sha256::digest(fingerprint.as_bytes()));
    let row = contexts_ks.get_raw(bundle_key(did)).await?;
    let read: Option<BundleRow> = match &row {
        Some(bytes) => Some(serde_json::from_slice(bytes)?),
        None => None,
    };
    let version = match &read {
        Some(r) if r.state == state => r.version,
        Some(r) => r.version.saturating_add(1),
        None => 1,
    };
    Ok(BundleVersion {
        version,
        row,
        state,
    })
}

/// Raise the DID's `bundleVersion` to `proposed`: a compare-and-set against
/// the row as proposed, so a version another release raised since is never
/// overwritten (`Ok(false)`, unless that release raised the same version for
/// the same state). A proposal for the recorded state writes nothing.
pub async fn commit_bundle_version(
    contexts_ks: &KeyspaceHandle,
    did: &str,
    proposed: &BundleVersion,
) -> Result<bool, AppError> {
    let key = bundle_key(did);
    let same = |bytes: &[u8]| {
        serde_json::from_slice::<BundleRow>(bytes)
            .is_ok_and(|r| r.state == proposed.state && r.version == proposed.version)
    };
    let mut batch = vti_common::store::Batch::new();
    match &proposed.row {
        Some(bytes) if same(bytes) => {
            // Already recorded: the row must still be as read.
            batch.require_unchanged(key.clone(), bytes.clone());
            return Ok(contexts_ks.apply_batch(batch).await?.is_applied()
                || contexts_ks.get_raw(key).await?.is_some_and(|b| same(&b)));
        }
        Some(bytes) => batch.require_unchanged(key.clone(), bytes.clone()),
        None => batch.require_absent(key.clone()),
    };
    batch.insert(
        key.clone(),
        &BundleRow {
            version: proposed.version,
            state: proposed.state.clone(),
        },
    )?;
    if contexts_ks.apply_batch(batch).await?.is_applied() {
        return Ok(true);
    }
    Ok(contexts_ks.get_raw(key).await?.is_some_and(|b| same(&b)))
}

/// [`propose_bundle_version`] as a refusal: an unreadable row is internal.
#[cfg(feature = "webvh")]
async fn propose(
    deps: &ExportDeps<'_>,
    did: &str,
    fingerprint: &str,
) -> Result<BundleVersion, Refused> {
    propose_bundle_version(deps.contexts_ks, did, fingerprint)
        .await
        .map_err(|_| {
            tracing::warn!(%did, "bundleVersion could not be read");
            Refused::Internal
        })
}

/// Move every recorded removal of the capability into the audit log
/// (VTI-CTX-032), naming the entry, the context and the granter, then delete
/// the record. The entry write that removed the capability wrote the record in
/// its own batch, whatever the path, so no path skips this; a record whose
/// audit row cannot be written stays for the next pass. Run after a removal by
/// `acl/update` and on every storage-thread pass.
///
/// The record is deleted only after its row is written, so a crash between
/// the two, or two passes draining at once, can audit one removal twice; each
/// row carries the record's id (`record=`), by which a duplicate is known.
/// `remover` names who removed the capability from the entry with that
/// `entryId`, where the caller knows it (`acl/update`); the store layer that
/// writes the record does not.
pub async fn audit_capability_removals(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    remover: Option<(&str, &str)>,
) -> Result<usize, AppError> {
    let mut done = 0;
    for (key, read) in vti_common::acl::list_capability_removals(acl_ks).await? {
        let record = String::from_utf8_lossy(&key)
            .trim_start_matches(vti_common::acl::CAPABILITY_REMOVAL_PREFIX)
            .to_string();
        let (resource, context, detail) = match &read {
            Ok(r) => (
                r.subject.clone(),
                r.context.clone(),
                format!(
                    "authority={AUTHORITY}; record={record}; entry={}; subject={}; context={}; \
                     granter={}; remover={}; how={}; held={}{}",
                    r.entry,
                    r.subject,
                    r.context.as_deref().unwrap_or("-"),
                    r.granter,
                    remover
                        .filter(|(entry, _)| *entry == r.entry)
                        .map_or("-", |(_, by)| by),
                    r.how,
                    if r.held.is_empty() {
                        "-".to_string()
                    } else {
                        r.held.join(",")
                    },
                    if r.held.is_empty() {
                        ""
                    } else {
                        "; recommend=rotate"
                    },
                ),
            ),
            Err(e) => (
                "-".to_string(),
                None,
                format!("authority={AUTHORITY}; record={record}; record unreadable: {e}"),
            ),
        };
        if read.is_err() {
            tracing::warn!(security_alert = true, %detail, "capability removal record unreadable");
        }
        if vta_audit::record_with_detail(
            audit,
            "acl.context_secrets_release.removed",
            "system:acl",
            Some(&resource),
            "success",
            None,
            context.as_deref(),
            Some(&detail),
        )
        .await
        .is_err()
        {
            continue;
        }
        tracing::info!(%detail, "acl.context_secrets_release.removed (VTI-CTX-032)");
        vti_common::acl::clear_capability_removal(acl_ks, key).await?;
        done += 1;
    }
    Ok(done)
}

/// The backstop for VTI-CTX-032: remove every holder-of-record row whose
/// entry no longer exists or no longer holds the capability, and alert. Every
/// write of an entry removes its rows in the same batch
/// (`vti_common::acl::secrets_holder`), so this finds a row only where that
/// could not: a write by a build without it, or an entry that lapsed by expiry
/// before the sweep removed it. Run by the storage thread after the ACL sweep.
pub async fn prune_holders(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
) -> Result<(), AppError> {
    use std::collections::BTreeSet;
    let held_by: BTreeSet<String> = vti_common::acl::list_secrets_holders(acl_ks)
        .await?
        .into_iter()
        .map(|h| h.entry)
        .collect();
    if held_by.is_empty() {
        return Ok(());
    }
    // The entries that hold the capability now. An unreadable ACL row could be
    // one of them: keep every row rather than remove one whose entry stands.
    let mut live: BTreeSet<String> = BTreeSet::new();
    for (_key, raw) in acl_ks.prefix_iter_raw("acl:").await? {
        let Ok(entry) = serde_json::from_slice::<AclEntry>(&raw) else {
            tracing::warn!(
                security_alert = true,
                key = %String::from_utf8_lossy(&_key),
                "an ACL row cannot be read: holder-of-record rows are kept until it can, \
                 since it may be an entry that still holds context-secrets-release \
                 (VTI-CTX-032)"
            );
            return Ok(());
        };
        if vti_common::acl::holds_release_capability(&entry)
            && let Some(id) = entry.entry_id
        {
            live.insert(id);
        }
    }
    for entry in held_by.difference(&live) {
        let dids = vti_common::acl::remove_secrets_holders_of_entry(acl_ks, entry).await?;
        for did in dids {
            tracing::warn!(
                security_alert = true,
                entry = %entry,
                %did,
                "an entry that took delivery of this DID's keys under a release capability \
                 is gone or lost it: its holder-of-record row is removed; rotate \
                 the DID's keys (VTI-CTX-032)"
            );
            vta_audit::record_with_detail_best_effort(
                audit,
                "acl.context_secrets_release.holder_removed",
                "system:sweeper",
                Some(&did),
                "success",
                None,
                None,
                Some(&format!("entry={entry}; did={did}; recommend=rotate")),
            )
            .await;
        }
    }
    Ok(())
}

#[cfg(feature = "webvh")]
fn zeroize_all(secrets: &mut [SecretEntry]) {
    use zeroize::Zeroize;
    for s in secrets {
        s.private_key_multibase.zeroize();
    }
}
