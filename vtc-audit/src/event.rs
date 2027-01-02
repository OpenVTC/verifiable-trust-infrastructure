//! [`AuditEvent`] — the tagged enum of every audit-log variant.
//!
//! Ships the **Phase-0 vocabulary** matching spec §11.4. Phase-1+
//! variants land alongside their owning features (join requests,
//! members, policies, registry, VRC, etc.) and follow the same
//! pattern: one variant per semantically distinct event, with a
//! purpose-built data struct.
//!
//! ## Wire contract
//!
//! - Tagged form `#[serde(tag = "type", content = "data")]` so
//!   external consumers (SIEM, later webhooks) discriminate on the
//!   `type` field. **Variant identifiers are part of the wire
//!   contract — don't rename them without bumping
//!   `EVENT_VERSION`.**
//! - Data structs use `#[serde(rename_all = "camelCase")]` for
//!   downstream tooling friendliness. Field names are also wire
//!   contract.
//!
//! ## Sensitive-field redaction
//!
//! [`ConfigChange::redact_if`] walks a [`ConfigChangedData`] and
//! masks `old_value` / `new_value` for any key matched by the caller-
//! supplied sensitivity predicate. The emitter (config endpoint
//! handlers, M0.8) calls this **before** persisting the event so
//! sensitive values never reach the audit keyspace in cleartext.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;

use vti_common::audit::key_store::RotationReason;

/// Marker used in place of redacted config values. Distinguishable
/// from a JSON null / empty string by callers introspecting an
/// archived audit row.
pub const REDACTED_MARKER: &str = "<redacted>";

// ---------------------------------------------------------------------------
// AuditEvent
// ---------------------------------------------------------------------------

/// Audit-event payload. Tagged on `type` with the variant name and
/// the variant's data under `data`. Phase-0 vocabulary only;
/// Phase-1+ adds variants alongside the features that emit them.
/// **Non-exhaustive on purpose**, and for the reason the doc comment above already
/// states: variants arrive alongside the features that emit them, so the set is
/// designed to grow. `RoomOperation` shipped in `vti-common` 0.16.2 — a patch — and
/// broke every downstream exhaustive `match`.
///
/// A consumer that cannot name an event still has to record it; a `_ =>` arm is the
/// honest shape for that, and dropping an unrecognised event on the floor is the
/// failure this prevents being silent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "data")]
#[non_exhaustive]
pub enum AuditEvent {
    /// Bootstrap completed — the first admin DID was written into the
    /// ACL and the install carve-out was permanently closed.
    CommunityInstalled(CommunityInstalledData),

    /// `vtc admin emergency-bootstrap` was invoked with a valid
    /// master-seed mnemonic, re-opening the install carve-out exactly
    /// once. Loud event — surfaced prominently in diagnostics on next
    /// daemon start so a forgotten emergency action is impossible to
    /// miss.
    EmergencyBootstrapInvoked(EmergencyBootstrapData),

    /// A data-room operation — §8 of `docs/05-design-notes/data-rooms.md`.
    ///
    /// One variant for reads and writes alike, because on shared material **reads are the
    /// interesting event**: a write log says what a room contains, a read log says who has
    /// seen it, and the second is the question an incident review asks.
    ///
    /// **`actor_did` is not always a DID here.** On a `private` room the caller passes the
    /// actorless marker, because an audit log naming every actor *is* the membership the
    /// host was built never to learn — assembled one entry at a time. What may be recorded
    /// per tier is decided once, in `vti_rooms::audit`, and never at a call site.
    RoomOperation(RoomOperationData),

    /// A passkey was registered against an admin DID (initial enrol
    /// at install **or** a subsequent additional-device enrolment).
    AdminPasskeyRegistered(AdminPasskeyData),

    /// A passkey was revoked from an admin DID. The CAS check that
    /// refuses to leave zero passkeys runs *before* the event is
    /// emitted, so any persisted `AdminPasskeyRevoked` leaves at
    /// least one passkey behind.
    AdminPasskeyRevoked(AdminPasskeyData),

    /// A console signing key was enrolled against an admin DID — the
    /// delegation "console key K may act as admin DID D" (VTC #1684).
    ///
    /// Security-relevant for the same reason `AdminPasskeyRegistered` is, and
    /// then some: the credential it records can author *signed documents* in
    /// the delegating admin's name, and unlike a passkey it needs no gesture
    /// at use time. Enrolment demands a live step-up, so a row here says a
    /// human touched an authenticator at that moment.
    AdminConsoleKeyEnrolled(AdminConsoleKeyData),

    /// A console signing key's delegation was revoked — by its own admin, or
    /// by a super-admin doing incident response. Takes effect on the very next
    /// document, because the verification path reads the row rather than a
    /// cached decision.
    AdminConsoleKeyRevoked(AdminConsoleKeyData),

    /// One or more runtime configuration keys were modified via
    /// `PATCH /v1/admin/config`. Per-key sensitivity is honoured —
    /// values for keys flagged sensitive are redacted via
    /// [`ConfigChange::redact_if`] before persistence.
    ConfigChanged(ConfigChangedData),

    /// `POST /v1/admin/config/reload` applied hot-reloadable settings
    /// in-place. Lists which keys actually re-applied (a key that
    /// was unchanged-or-already-active doesn't appear).
    ConfigReloaded(ConfigReloadedData),

    /// `POST /v1/admin/config/restart` initiated graceful shutdown.
    /// Emitted **before** the process exits so the next-boot replay
    /// can correlate the restart with the prior config patches that
    /// triggered it.
    RestartRequested(RestartRequestedData),

    /// `PUT /v1/community/profile` updated one or more profile
    /// fields. Records which fields changed by name; the values
    /// themselves stay out of the audit log (profile data isn't
    /// security-sensitive by nature, but keeping the event small
    /// is operator-friendly).
    CommunityProfileUpdated(CommunityProfileUpdatedData),

    /// The community `audit_key` was rotated. Emitted under the
    /// **new** key (the rotation itself is what creates the new
    /// epoch), so an investigator can find the row by querying the
    /// `audit_by_type` index without needing to walk the prior
    /// epoch.
    AuditKeyRotated(AuditKeyRotatedData),

    /// `PATCH /v1/members/{did}` updated profile or non-role
    /// metadata on a member's record. Lists the field names that
    /// changed; values stay out of the envelope.
    MemberUpdated(MemberUpdatedData),

    /// An administrator read a member's credential bodies
    /// (`GET /v1/members/{did}/credentials`, `vtc/members/credentials/0.1`).
    ///
    /// A read, audited because of what it discloses: the task returns every
    /// claim the community asserted about the member and every claim the
    /// member asserted about the community, and its specification says a
    /// maintainer SHOULD record that the read happened — "members are entitled
    /// to know that their community's administrators looked". Envelope
    /// `target_did` is the member. The bodies themselves stay out of the log;
    /// only which documents were disclosed is recorded.
    MemberCredentialsRead(MemberCredentialsReadData),

    /// `PATCH /v1/members/{did}` reassigned the member's role.
    /// Distinct event from `MemberUpdated` because role changes
    /// are security-significant — SIEM filters key on this
    /// variant separately. Admin promotion uses
    /// [`AdminPromoted`] instead (spec §10.4 keeps the two
    /// paths separate).
    RoleChanged(RoleChangedData),

    /// A role change reached `admin`. Spec §10.4 makes this its own
    /// variant (distinct from `RoleChanged`) so SIEM rules can target
    /// it; admin elevation is the highest-privilege grant the
    /// community emits.
    ///
    /// The authorising user-verification is recorded on its own
    /// [`AuthSteppedUp`](Self::AuthSteppedUp) row, joined by
    /// `authorising_session_id`. See [`AdminPromotedData`].
    AdminPromoted(AdminPromotedData),

    /// A passkey step-up ceremony elevated a session — the
    /// user-verification event that authorises whatever privileged
    /// operation follows inside the elevation window.
    ///
    /// Emitted where the gesture actually happens, which since the
    /// promote-to-admin fold is not the same request as the operation
    /// it authorises. Recording it separately is what keeps the chain
    /// of authority auditable across an API split: this row names the
    /// credential, the operation's row names the session.
    AuthSteppedUp(AuthSteppedUpData),

    /// A passkey gesture was recorded against **one operation** rather than a
    /// session: the operation-bound step-up a signed Trust Task document needs,
    /// since a document has no session to elevate (VTI-APV-003, VTI-APV-015).
    ///
    /// Nothing is elevated. The gesture authorizes exactly the operation whose
    /// digest `bound_to` names, once, before `expires_at`; the operation's own
    /// row follows under the same actor when the document is re-sent.
    OperationStepUpRecorded(OperationStepUpData),

    /// A step in the life of a member's **step-up passkey**
    /// (`auth/passkey/enroll/invite/0.3`, `purpose: stepUp`): an administrator
    /// invited the member to enrol one, the member redeemed the invite, an
    /// invite was invalidated after too many wrong claim codes, or the
    /// credential was revoked. A step-up passkey never opens a session; it
    /// only answers operation-bound step-ups of its own subject.
    ///
    /// The actor is the administrator for `invited` and `revoked`, the member
    /// for `registered`, and the member the invite named for
    /// `inviteInvalidated`. The invite token and claim code are never recorded.
    StepUpPasskeyChanged(StepUpPasskeyData),

    /// A member added or removed a **member-portal** passkey for their own
    /// DID (VTC). Such a passkey opens a member-portal session and nothing
    /// else: it is kept apart from administrator and step-up passkeys, never
    /// opens a console session and never answers a step-up. The actor is the
    /// member, whose wallet-proven session is the only one that may change it.
    MemberPasskeyChanged(MemberPasskeyData),

    /// A step of a **wallet sign-in** to the member portal (`auth/oob/*`, the
    /// key-grant flow started by a trigger link): a request opened, a claim,
    /// a proof (failed and "peeking" ones included), an approval with the
    /// signed grant, a decline, a cancellation, a redemption or an expiry.
    /// Never the requester's address — city and country only (T22).
    MemberWalletSignIn(MemberWalletSignInData),

    /// A step of a **wallet sign-in to the operator console** — the same
    /// `auth/oob/*` key-grant flow as [`AuditEvent::MemberWalletSignIn`],
    /// started by the console's login page with the `admin` session audience
    /// (`ext["org.openvtc.session"]`). It ends in a console session only for
    /// a DID the ACL holds as an administrator; any other identity is
    /// declined. Refused at `respond` after approving, the step is
    /// `proofFailed` with the operator's reason ("not an administrator");
    /// refused at `redeem`'s re-check, it is `declined` with `reason:
    /// notAdministrator`. Its own variant so console access
    /// reads beside the other console sign-ins rather than the portal's.
    AdminWalletSignIn(MemberWalletSignInData),

    /// A document a **member-portal sign-in key** signed was accepted as the
    /// member's (`auth/oob/grant/0.3` consumer item 7): one row per document,
    /// against the member, naming the key that acted and the grant that let it.
    /// Written before the document's own effect, and the document is refused
    /// when it cannot be — a delegated document is never unaudited.
    MemberPortalKeyUsed(MemberPortalKeyUsedData),

    /// A step in the life of a **step-up approver** binding — a `did:key`
    /// bound to one subject as that subject's step-up factor (VTI-APV-015):
    /// an invite issued, voided after five wrong claim codes, an approver
    /// enrolled or revoked, a binding discarded because its install claim was
    /// never bootstrapped. Every binding names the anchor it rested on
    /// (`enrolled_via` and `anchor`, VTI-APV-016). The invite token, the claim
    /// code and any statement are never recorded.
    StepUpApproverChanged(StepUpApproverData),

    /// An operation-bound step-up answered by a **step-up approver's signed
    /// statement** (`auth/step-up/approve-response/0.7`, evidence
    /// `approverSigned`) rather than a passkey. Kept beside
    /// [`Self::OperationStepUpRecorded`] so the row names the evidence kind and
    /// the approver DID (approve-response 0.7, consumer item 7). Nothing is
    /// elevated, exactly as for a passkey.
    OperationStepUpApproved(OperationStepUpApprovedData),

    /// A step of the second-party consent that unrestricted admin authority
    /// needs (VTI-APV-014): asked for, approved or declined by another admin,
    /// granted once enough have approved, or spent by the operation it names.
    ///
    /// The actor is whoever took the step — the requester for `requested` and
    /// `consumed`, the approver for `approved` and `declined`. `payload_digest`
    /// is the salted digest the approvers were shown, never the unsalted one.
    TaskConsentRecorded(TaskConsentData),

    /// An ACL row was written or removed by an **offline** command, with the
    /// daemon stopped — the break-glass. It did not pass the checks the daemon
    /// makes on the same change: the step-up, another admin's consent to an
    /// unrestricted grant (VTI-APV-014), the attrition rules (VTI-APV-009).
    /// That is what it is for, and this row says it happened. Written by the
    /// daemon on its next boot, from what the command left behind; the actor
    /// is `did:key:vtc-break-glass`.
    AclBreakGlassWritten(BreakGlassAclData),

    /// `POST /v1/join-requests` (REST or DIDComm) accepted a
    /// well-formed submission and persisted it as `Pending`. The
    /// actor on this event is the applicant DID — they're the
    /// principal, even though the daemon's authenticated identity
    /// did not vouch for them.
    JoinRequestSubmitted(JoinRequestData),

    /// An admin / moderator approved a pending join request via
    /// `POST /v1/join-requests/{id}/approve`. Always paired with a
    /// `MemberAdded` emission in the same transaction (the
    /// approve flow writes the ACL + Member rows atomically).
    JoinRequestApproved(JoinRequestData),

    /// An admin / moderator rejected a pending join request. The
    /// `reason` field is operator-supplied and may be empty.
    JoinRequestRejected(JoinRequestRejectedData),
    /// The **applicant** closed their own open request
    /// (`vtc/join-requests/withdraw/0.1`).
    ///
    /// Kept distinct from `JoinRequestRejected` because "the applicant
    /// changed their mind" and "the community said no" are different
    /// outcomes, and a maintainer reading the record later is entitled to
    /// tell them apart. It is also where the applicant's free-text reason
    /// lives: the `JoinRequest` row has a canonical spec'd shape and no
    /// member for it, and `JoinDecision` means *refusal*, so writing it
    /// there would make a withdrawn request read as rejected.
    JoinRequestWithdrawn(JoinRequestWithdrawnData),
    /// The **applicant** answered a community's request for more evidence
    /// against their existing request (`vtc/join-requests/supplement/0.1`),
    /// and the community re-ran its policy.
    ///
    /// Kept distinct from `JoinRequestSubmitted` because nothing was
    /// submitted: the request already existed, and what changed is the
    /// evidence it will be decided on. Conflating the two would make a
    /// community's audit trail report more applications than it received, and
    /// would lose the fact that an admission was granted on the *second* set
    /// of evidence rather than the first.
    JoinRequestSupplemented(JoinRequestSupplementedData),

    /// New member row written. Companion event to
    /// `JoinRequestApproved` — the latter is what an audit
    /// query for "who approved this" matches, the former is
    /// what "when did <did> join" matches. Spec §10.1.
    MemberAdded(MemberAddedData),

    /// An administrator admitted a DID **directly**, without a join request
    /// (VTC `vtc/members/admit/0.1`, `vtc/members/make-membership/0.1`): added
    /// a member, or made an existing access-control entry a membership. It
    /// bypasses the join criteria, so it is recorded on its own, beside the
    /// `MemberAdded` / `VmcIssued` / `VecIssued` rows every admission writes,
    /// with how it was allowed — by the community's `admission` policy
    /// outright, by another administrator's approval of the parked action, or
    /// by single-administrator mode's waiver. The actor is the requesting
    /// administrator; the subject is the DID admitted.
    MemberAdmittedDirectly(MemberAdmittedDirectlyData),

    /// An administrator moved a subject's **community** role (VTC
    /// `vtc/members/role/set/0.1`, item 18): from which role to which, the
    /// administrative authority the entry held before and after, how the move
    /// was allowed — by the community's role-change policy outright, by other
    /// administrators' approval of the parked action, or by
    /// single-administrator mode's waiver — and why. The actor is the
    /// requesting administrator; the subject is the DID whose role moved.
    CommunityRoleSet(CommunityRoleSetData),

    /// Member row removed (or anonymised) per spec §10.2. Spec §5
    /// `Disposition` decides whether the row is purged outright,
    /// tombstoned with the DID retained, or kept historical.
    MemberRemoved(MemberRemovedData),

    /// A member discharged the `reciprocate_vmc` obligation: they
    /// counter-signed the issued VMC with a member-issued reciprocal
    /// VC, completing the bidirectional DTG membership edge
    /// (`join-requests/accept/1.0`). The audit envelope's
    /// `target_did` carries the member.
    MembershipReciprocated(MembershipReciprocatedData),

    /// `POST /v1/policies` accepted an upload, compiled the source,
    /// and persisted a new revision. The row is **not yet active** —
    /// activation is a separate event. Spec §7.1; Phase 2 M2.3.
    PolicyUploaded(PolicyUploadedData),

    /// `POST /v1/policies/{id}/activate` flipped the active pointer
    /// for a purpose. Carries the predecessor's id so a forensic
    /// audit can chain backwards through revisions without scanning
    /// the whole `policies:` keyspace. Spec §7.1; Phase 2 M2.3.
    PolicyActivated(PolicyActivatedData),

    /// A new VMC was minted (join-approve or renewal). Spec §6.1.
    VmcIssued(CredentialIssuedData),

    /// A community credential other than a VMC was minted: a role VAC
    /// (join-approve, renewal, role change, vetter grant) or a statement VSC
    /// (`vtc/endorsements/issue`). Spec §6.1. The envelope name predates
    /// role credentials becoming VACs and endorsements becoming VSCs; it is
    /// kept because SIEM rules key on it. `credentialType` says which.
    VecIssued(CredentialIssuedData),

    /// `POST /v1/members/me/renew` re-minted the member's VMC +
    /// role VAC. Spec §6.3. `personhood_changed` flips when the
    /// renewal's `personhood.rego` re-eval produced a different
    /// flag than the prior VMC.
    MembershipRenewed(MembershipRenewedData),

    /// A status-list bit was flipped (revocation / suspension).
    /// Spec §6.2.
    StatusListFlipped(StatusListFlippedData),

    /// A member rotated to a fresh DID. The audit envelope's
    /// `actor_did` is the **new** DID (it's the principal going
    /// forward); the prior DID lives in the data struct. Spec
    /// §10.5; Phase 2 M2.15.
    DidRotated(DidRotatedData),

    /// The daemon's trust-registry reachability state flipped
    /// (`active` ↔ `degraded`). Spec §8.1; Phase 3 M3.2. SIEM
    /// filters key on this to alert when the registry connection
    /// drops or recovers.
    RegistryStatusChanged(RegistryStatusChangedData),

    /// A `MembershipSyncer` job completed successfully against
    /// the registry. Spec §8.3; Phase 3 M3.4.
    RegistrySyncSucceeded(RegistrySyncOutcomeData),

    /// A `MembershipSyncer` job flipped to the `Failed` state
    /// after exhausting its retry budget. Spec §8.3 calls these
    /// out for operator attention — failed `Purge` jobs are
    /// silent privacy regressions. Phase 3 M3.4.
    RegistrySyncFailed(RegistrySyncOutcomeData),

    /// A member-initiated `Purge` (RTBF) bypassed the active
    /// `registry.rego.min_disposition` floor. Spec §8.2 calls
    /// these out: RTBF always overrides the policy envelope.
    /// The audit envelope's `actor_did_hash` is the HMAC-hashed
    /// identifier per §11.1; the `actor_did_plain` field is
    /// `None` for these envelopes (privacy-preserving by
    /// construction). Phase 3 M3.6.
    RegistryRecordPolicyOverride(RegistryRecordPolicyOverrideData),

    /// A cross-community session was minted (or denied). Spec
    /// §8.4; Phase 3 M3.10. The `outcome` field discriminates
    /// `minted` from `denied`; the `reason` is populated only
    /// on `denied` and carries one of [`RecognitionError`]'s
    /// stable reason codes
    /// (`issuer-key-unresolved` / `proof-invalid` /
    /// `status-list-failed` / `issuer-not-recognised` /
    /// `registry-unreachable` / `validity-window` / `malformed`
    /// / `role-mapping-denied`).
    CrossCommunitySessionMinted(CrossCommunitySessionMintedData),

    // ─── Phase 4 lifecycle ─────────────────────────────────
    /// A member published a self-issued Verifiable Relationship
    /// Credential (VRC) — a trust edge `issuer-member → subject-
    /// member` per spec §5.4 + §6.1. Phase 4 M4.6. The actor is
    /// the issuer; the target is the subject DID.
    VrcPublished(VrcPublishedData),

    /// A VRC was revoked — either by the original issuer or by
    /// an admin acting on behalf of the community. Phase 4 M4.6.
    /// Per D7, VRCs carry no `credentialStatus`; revocation is
    /// row deletion in the local `relationships:` keyspace.
    VrcRevoked(VrcRevokedData),

    /// A VRC was suspended: made temporarily ineffective
    /// without being withdrawn. #1079.
    ///
    /// Distinct from [`Self::VrcRevoked`] because the acts are
    /// different, not because the wording is. Revocation deletes
    /// the row and cannot be undone; a suspension leaves the
    /// credential and its signature untouched and has a
    /// supported reversal. Collapsing the two into one event
    /// would leave an operator unable to answer why an edge
    /// stopped counting, which is the question the trail exists
    /// for.
    VrcSuspended(VrcLifecycleData),

    /// A suspension was reversed. #1079.
    ///
    /// Reversal returns the edge to the governance of its own
    /// validity window; it does not extend it, so an edge whose
    /// `validUntil` passed while suspended is restored and still
    /// out of force. See `vtc-service`'s
    /// `credentials::lifecycle`.
    VrcRestored(VrcLifecycleData),

    /// A VRC was displaced by a later one between the same two
    /// parties. #1079.
    ///
    /// Recorded against the *displaced* edge rather than folded
    /// into the [`Self::VrcPublished`] entry for the credential
    /// that replaced it, so an operator asking what happened to
    /// an edge finds the answer under that edge's own id.
    VrcSuperseded(VrcSupersededData),

    /// A member attached a Verifiable Persona Credential (VPC)
    /// to one of their published relationship edges — DTG
    /// Credentials §Annotation Credentials. The actor is the
    /// authenticated member; `persona_did` is the VPC's issuer,
    /// the P-DID the member chose to be correlated under.
    ///
    /// Recording the P-DID alongside the member is the same
    /// deliberate, narrow exception the VRC publish trail makes
    /// for the actor: the audit store is access-controlled,
    /// redactable and tamper-evident, and without it no operator
    /// could answer "who asserted this persona" for moderation.
    /// See `docs/05-design-notes/vpc-persona-annotation.md`.
    VpcAttached(VpcAnnotationData),

    /// A member removed the VPC annotation from one of their
    /// edges. Withdrawing a persona is as much a privacy act as
    /// asserting one, so it leaves the same trail.
    VpcDetached(VpcAnnotationData),

    /// A member's personhood flag was asserted true via
    /// `POST /v1/members/{did}/personhood/assert`. Phase 4
    /// M4.3. The actor is the asserter (admin or issuer); the
    /// target is the member. Per D2 review (VP-only assert),
    /// the presented evidence is verified at assert time and
    /// discarded — no `evidence_sha256` field on this envelope.
    PersonhoodAsserted(PersonhoodAssertedData),

    /// A member's personhood flag was revoked. Phase 4 M4.4 +
    /// M4.2.2. The `reason` discriminator pins which of the
    /// three triggers fired: `"admin"` (admin `DELETE`),
    /// `"self"` (member `DELETE`), or `"renewal-policy"`
    /// (renewal-time policy downgrade per D5 review's
    /// `downgrade` arm).
    PersonhoodRevoked(PersonhoodRevokedData),

    /// A custom (non-role) endorsement credential was issued
    /// by an issuer or admin. Phase 4 M4.8. Per D8 review, the
    /// credential carries a `credentialStatus` entry on the
    /// shared `Revocation` status list — `status_list_index`
    /// records the allocated slot.
    CustomEndorsementIssued(CustomEndorsementIssuedData),

    /// A custom endorsement was revoked. Phase 4 M4.8. Flips
    /// the `Revocation` status-list bit at the credential's
    /// `status_list_index`. Paired with a
    /// `StatusListFlipped { purpose: "revocation", index,
    /// revoked: true }` envelope (existing variant) so the
    /// status-list audit surface stays uniform.
    CustomEndorsementRevoked(CustomEndorsementRevokedData),

    /// A vetter withdrew a vetting statement they had issued
    /// (`vtc/vetting/revoke-statement/0.1`). The actor is the vetter; the
    /// statement stops counting toward any join decided after this.
    VettingStatementRevoked(VettingStatementRevokedData),

    /// A community admin named a member a vetter by issuing them a vetter
    /// role credential (`vtc/vetting/vetters/grant/0.1`). Paired with a
    /// `VecIssued` envelope for the same slot. The grant is withdrawn like any
    /// endorsement — `CustomEndorsementRevoked` + `StatusListFlipped` — and on
    /// the member's departure.
    VetterGranted(VetterGrantedData),

    /// The automatic-grant sweep named a member a vetter because the community's
    /// `vetter_eligibility` policy allowed it. Same payload and pairing as
    /// [`Self::VetterGranted`]; a distinct event so an auditor can tell a grant
    /// no human made from one an admin made. The actor is the community DID.
    VetterAutoGranted(VetterGrantedData),

    /// A vetter published or replaced their profile
    /// (`vtc/vetting/vetters/profile/0.1`). The actor is the vetter.
    /// A vetter was issued a hidden-vetting class credential
    /// (`vetter/<period>`) — the blind half of enrolment.
    ///
    /// Worth its own event because it is the one moment a community can see
    /// the pairing at all: after this, the vetter's attestations carry a tag
    /// and nothing else. An auditor reading "who can vet anonymously in this
    /// period" reads these rows, and no later ones.
    HiddenVetterEnrolled(HiddenVetterEnrolledData),

    /// A vetter was re-issued the hidden-vetting class credential they
    /// already held under a label, because their client lost the answer
    /// before it could unblind it. Same member, same label, same PCS
    /// identifier as the enrolment it repeats — a re-issue adds no vetter,
    /// and is a distinct event so an auditor can count enrolments without it.
    HiddenVetterReissued(HiddenVetterReissuedData),

    /// A vetter drew a tick of the attestation-token drip.
    ///
    /// The drip is deliberately constant — a vetter asks whether or not they
    /// have vetted anyone — so these rows say nothing about activity, which is
    /// the property they are there to preserve. They exist to account for what
    /// the community signed.
    HiddenVetterTokensIssued(HiddenVetterTokensIssuedData),

    /// An administrator reset a vetter's hidden-vetting identifier binding,
    /// because the key behind it was lost
    /// (`vtc/vetting/vetters/pcs-binding/reset/0.1`). The actor is the
    /// administrator, the target the member. Carries the reason and the labels
    /// the reset waits on — never the identifier.
    HiddenVetterBindingReset(HiddenVetterBindingResetData),

    /// A reset binding was cancelled because the member enrolled again with the
    /// identifier they were bound to: the key was found, and nothing changes
    /// about who the member is. The actor is the community.
    HiddenVetterResetCancelled(HiddenVetterResetCancelledData),

    /// A member whose binding was reset enrolled under a new PCS identifier,
    /// once no label the old one enrolled under was live. The old labels are
    /// retired for good. The actor is the community; never carries either
    /// identifier.
    HiddenVetterRebound(HiddenVetterReboundData),

    /// An administrator turned hidden vetting on for a criterion, changed what
    /// it publishes (labels, drip rate, events, an event's approval), or turned
    /// it off (`vtc/vetting/hidden/{publish,withdraw}/0.1`).
    ///
    /// The actor is the administrator. Carries what changed, never a reason and
    /// never which vetters enrolled or asked to vet at an event.
    HiddenVettingChanged(HiddenVettingChangedData),

    /// A community election changed: created (parked or registered), its
    /// registration answered, closed, cancelled or certified (VTI-VOT-100).
    ///
    /// Carries what governs the election — its identifier, its manifest's
    /// digest, the ballot box's answer — and never a ballot, a tag or a
    /// ticket: the community never holds one.
    ElectionChanged(ElectionChangedData),

    /// A ticket was issued for a community election (VTI-VOT-100). The row's
    /// subject is the party it was issued to.
    ///
    /// Carries the election only. Never the request's identifier, the blinded
    /// request or the pre-credential, nor anything derived from them: those
    /// are what a later deanonymisation would join a ticket to its holder by.
    ElectionTicketIssued(ElectionTicketIssuedData),

    VetterProfileUpdated(VetterProfileUpdatedData),

    /// A vetter's profile was deleted because they no longer hold a live grant —
    /// the grant was revoked, or they departed.
    VetterProfileDeleted(VetterProfileDeletedData),

    /// A vetter grant credential was delivered again
    /// (`vtc/vetting/vetters/resend/0.2`, or the admin resend route).
    VetterGrantResent(VetterGrantResentData),

    /// An admin changed the automatic vetter-grant configuration
    /// (`PUT /v1/vetting/auto-grant`).
    VetterAutoGrantConfigured(VetterAutoGrantConfiguredData),

    /// An automatic vetter-grant sweep finished. Each grant and revocation it
    /// made is audited on its own; this records the pass.
    VetterAutoGrantSwept(VetterAutoGrantSweptData),

    /// An admin changed the community's branding (`PUT /v1/community/branding`),
    /// which `join-requests/manifest/0.4` publishes.
    CommunityBrandingUpdated(CommunityBrandingUpdatedData),

    /// An admin replaced or removed the community's theme — the stylesheet the
    /// console and member portal are drawn with
    /// (`vtc/community/theme/update/0.1`). Names the stylesheet by digest,
    /// never its text (update item 6).
    CommunityThemeUpdated(CommunityThemeUpdatedData),

    /// An admin replaced or removed the community's logo — the image the
    /// community serves from its own origin (`vtc/community/logo/update/0.1`).
    /// Names the stored re-encoding by digest, never the image (update item 6).
    CommunityLogoUpdated(CommunityLogoUpdatedData),

    /// An administrator defined, changed or retired a member-directory field,
    /// or the retention period of a retired one ran out and its values were
    /// erased (`vtc/directory/fields/*`). Each ceiling in force is a promise
    /// to members about who may see their values, so the community keeps when
    /// each changed and who changed it.
    DirectoryFieldChanged(DirectoryFieldChangedData),

    /// A directory card changed: its member updated it
    /// (`vtc/directory/card/update`) or an administrator asserted values on it
    /// (`vtc/directory/card/assert`). By reference only — the entry and the
    /// fields named, never a value (VTI-AUD-005).
    DirectoryCardChanged(DirectoryCardChangedData),

    /// A member's external card was published (`vtc/directory/card/publish`)
    /// or withdrawn — by the member, by consent withdrawn, by their public
    /// values changing, or at departure. By reference only: the entry, the
    /// card's digest and the signed document, never a value.
    DirectoryCardPublication(DirectoryCardPublicationData),

    /// A picture was stored for a directory card
    /// (`vtc/directory/images/upload`). The digest of the community's own
    /// encoding, never the image.
    DirectoryImageStored(DirectoryImageStoredData),

    /// An administrator's note about a member was written or read
    /// (`vtc/directory/notes/{append,list}`, VTI-DIR-032). By reference only:
    /// the entry and the note, never its text.
    DirectoryNoteAccessed(DirectoryNoteAccessData),

    /// Data held about members was exported: one member's notes, to answer
    /// their request for it (`vtc/directory/notes/export`, VTI-DIR-033), or the
    /// whole directory (`vtc/directory/export`). Recorded at
    /// [`AuditSeverity::Critical`], with the reason given and how much left.
    DirectoryExported(DirectoryExportedData),

    /// A community group was created, changed or deleted (`vtc/groups/*`). By
    /// reference: the group, what changed and the reason given — never a name
    /// or description.
    GroupChanged(GroupChangedData),

    /// A community board changed (VTI-BRD-080): a board created, changed, closed or
    /// archived; an idea accepted, declined, merged, reopened or selected; a note hidden
    /// or shown again.
    ///
    /// Carries identifiers only — never an idea's or a note's text, and never anything
    /// about an election's tickets or ballots (VTI-VOT-100).
    BoardChanged(BoardChangedData),

    /// A badge was defined, changed, retired or promoted; an award was offered,
    /// accepted, declined, withdrawn or taken back; a holder hid or showed a badge; the
    /// badge settings changed (`vtc/badges/*`, VTI-BDG-091). By reference — the badge,
    /// the award and the entries — never a note or a picture.
    BadgeChanged(BadgeChangedData),

    /// A calendar was created or changed; an event was created, changed, published,
    /// cancelled or deleted; a registration was made, changed, withdrawn, decided or
    /// removed; a host was appointed or removed; an event was reported (`vtc/events/*`,
    /// VTI-EVT-091). By reference — the calendar, the event, the registration and the entry —
    /// never an answer, a note or a report's text.
    EventChanged(EventChangedData),

    /// A member joined or left a community group, or a request to join one was
    /// made or decided (`vtc/groups/*`). By reference: the group and the
    /// member's entry, never their DID or a request's message.
    GroupMembershipChanged(GroupMembershipChangedData),

    /// Capabilities a group carrying authority provisioned onto a member's
    /// access-control entry, or withdrew from it (VTI-DIR-100). By reference:
    /// the group, the binding, the member's entry and the capabilities — the
    /// source an auditor asks of provisioned authority.
    GroupGrantsChanged(GroupGrantsChangedData),

    /// An admin changed whether the join manifest answers a caller the
    /// community cannot identify (`PUT /v1/community/join-discovery`).
    ///
    /// Worth its own event rather than a line in a profile diff: it changes
    /// who can read the community's admission criteria, and "when did we stop
    /// publishing those, and who decided?" is a question an operator is later
    /// asked.
    CommunityJoinDiscoveryUpdated(CommunityJoinDiscoveryUpdatedData),

    /// An admin changed what the community asks an applicant to tell it about
    /// themselves (`PUT /v1/community/requested-attributes`), which
    /// `join-requests/manifest/0.4` publishes as `requestedAttributes`.
    CommunityRequestedAttributesUpdated(CommunityRequestedAttributesUpdatedData),

    /// An operator registered a new custom endorsement type
    /// via `POST /v1/endorsement-types`. Phase 4 M4.8.1 (D4
    /// review). The actor is the admin; the `type_uri` field
    /// records what was registered.
    EndorsementTypeRegistered(EndorsementTypeRegisteredData),

    /// An operator deleted a custom endorsement type via
    /// `DELETE /v1/endorsement-types/{uri}`. Phase 4 M4.8.1.
    /// The registry refuses deletion when at least one live
    /// endorsement of this type still exists; this envelope
    /// only fires after a successful delete.
    EndorsementTypeDeleted(EndorsementTypeDeletedData),

    /// `PUT /v1/website/files/{path}` succeeded. Phase 5 M5.5.2.
    /// Records the path + size + SHA-256 of the new content so the
    /// audit log carries enough material to reconstruct a deploy
    /// without persisting the full file body.
    WebsiteFileWritten(WebsiteFileWrittenData),

    /// `DELETE /v1/website/files/{path}` succeeded. Phase 5
    /// M5.5.2. Records the path; no content digest because the
    /// file no longer exists.
    WebsiteFileDeleted(WebsiteFileDeletedData),

    /// `POST /v1/website/deploy` succeeded. Phase 5 M5.5.3.
    /// Captures the bundle's SHA-256, byte size, target deploy
    /// mode, and (managed mode only) the new generation number
    /// + how many old generations were pruned.
    WebsiteBundleDeployed(WebsiteBundleDeployedData),

    /// `POST /v1/website/rollback/{gen}` succeeded. Phase 5
    /// M5.5.4. Managed mode only. Records the symlink swap so
    /// the audit log surfaces which generation served before vs.
    /// after.
    WebsiteGenerationRolledBack(WebsiteGenerationRolledBackData),

    /// Emitted exactly once at daemon boot when the embedded
    /// admin UX (`admin-ui` cargo feature) is enabled. Captures
    /// the SHA-256 of the baked `index.html` so an operator can
    /// correlate which build of the admin SPA is currently
    /// serving. Phase 5 M5.7.2.
    AdminUiServed(AdminUiServedData),

    /// An ACL entry was created — a DID was granted a community role
    /// (`POST /v1/acl`). Authorization grants are the highest-value
    /// forensic events: this records who now holds what authority,
    /// scoped to which contexts, until when. Envelope `target_did` is
    /// the granted DID.
    AclGranted(AclChangeData),

    /// An existing ACL entry was modified (`PATCH /v1/acl/{did}`) —
    /// role / contexts / expiry changed. Envelope `target_did` is the
    /// affected DID; the payload carries the new state.
    AclUpdated(AclChangeData),

    /// An ACL entry was deleted (`DELETE /v1/acl/{did}`) — the DID lost
    /// its community authority. Envelope `target_did` is the revoked DID.
    AclRevoked(AclRevokedData),

    /// A Verifiable Invitation Credential (VIC) was issued
    /// (`POST /v1/invitations`). Records the invitee, granted role, and
    /// the revocation slot so the credential's whole lifecycle is
    /// traceable. Envelope `target_did` is the invitee.
    InvitationIssued(InvitationIssuedData),

    /// An invitation was revoked (`DELETE /v1/invitations/{id}`) — its
    /// revocation bit flipped. Envelope `target_did` is the invitee.
    InvitationRevoked(InvitationRevokedData),

    /// An invitation was delivered (`vtc/invitations/deliver/0.1`): an offer
    /// pushed to the invited DID, or returned to the inviter for a QR code.
    InvitationDelivered(InvitationDeliveredData),

    /// One or more authenticated sessions were revoked
    /// (`auth/revoke-session`). Cutting off access is security-relevant and
    /// must be attributable. Envelope `target_did` is the session owner.
    SessionRevoked(SessionRevokedData),

    /// A revocation of another subject's sessions (`auth/revoke-session`'s
    /// `subject` form) was **refused**: the producer could not withdraw that
    /// subject's access. `auth/revoke-session/0.2` consumer item 7 requires
    /// every such refusal in the audit trail, with the producer and the
    /// subject, so an investigation can see who reached for whose sessions.
    /// Envelope `actor` is the producer; `target_did` the named subject.
    SessionRevocationRefused(SessionRevocationRefusedData),

    /// A principal ended their **own** session (`POST
    /// /v1/auth/sign-out`).
    ///
    /// Deliberately distinct from [`Self::SessionRevoked`] rather than
    /// a flag on it: voluntary sign-out is routine, admin-forced
    /// revocation is a security signal, and a SIEM rule that has to
    /// tell them apart by comparing actor to target will get it wrong
    /// the first time an admin revokes their own session. Same
    /// reasoning as [`Self::AdminPromoted`] versus [`Self::RoleChanged`].
    SignedOut(SignedOutData),

    /// An encrypted state backup was exported (`POST /v1/backup/export`).
    BackupExported(BackupData),

    /// An encrypted state backup was imported, restoring community state
    /// (`POST /v1/backup/import`). A full-state restore is among the most
    /// sensitive operations — recorded so a restore is never silent.
    BackupImported(BackupData),

    /// An admin onboarding invite was minted (`POST /v1/admin/invites`),
    /// optionally pre-creating an ACL grant. Envelope `target_did` is the
    /// invited admin DID (when bound to one).
    AdminInviteCreated(AdminInviteData),

    /// An admin onboarding invite was revoked (`DELETE /v1/admin/invites/{jti}`).
    AdminInviteRevoked(AdminInviteData),

    /// A self-hosted community installed a delivered log for its own DID
    /// (`did-management/did/register/0.1`, `POST /v1/admin/did/register`) —
    /// the DID document every resolver of the community receives changed.
    CommunityDidLogInstalled(CommunityDidLogInstalledData),

    /// A credential schema or accepts-criterion was registered
    /// (`POST /v1/schemas` or `/v1/schemas/accepts`) — what the community
    /// accepts/recognises changed.
    SchemaRegistered(SchemaChangeData),

    /// A credential schema or accepts-criterion was deleted
    /// (`DELETE /v1/schemas/{type_uri}` or `/v1/schemas/accepts/{id}`).
    SchemaDeleted(SchemaChangeData),

    /// A change to a community's governance of forge repositories — the
    /// `git-ns/*` Trust Task family: a namespace bound or unbound, a
    /// repository created, adopted, archived, renamed or detached, a git right
    /// granted, revoked or lapsed, a forge account linked.
    ///
    /// One variant for the family, with the action as a dotted string (the
    /// shape `vta-audit`'s `VtaOperation` uses for a VTA's operations): the
    /// vocabulary grows with the task family, and a variant per action would
    /// make the enum change whenever a task does. The subject of a right travels in the envelope's hashed
    /// `target_did_*` members, where an erasure reaches it; a grant's free-text
    /// `reason` is never recorded here, because the audit log outlives the
    /// right and the reason is the granter's, not the community's.
    GitNsOperation(GitNsOperationData),

    /// A **break-glass** on a git right (`git-ns/right/break-glass/0.3`): a
    /// member recorded an elevated right for themselves, bypassing separation
    /// of duties — or another administrator ratified or revoked such a record.
    ///
    /// [`AuditSeverity::Critical`], the highest severity this log has: it is
    /// the one way a single person widens their own authority. Unlike
    /// [`Self::GitNsOperation`] it carries the actor's free-text justification
    /// and the step-up evidence, because the specification requires both in
    /// the record (step 9). Written alongside the ordinary `GitNsOperation`
    /// row, which is what wakes the projector and feeds the activity view.
    GitNsBreakGlass(GitNsBreakGlassData),

    /// An administrator removed, demoted or narrowed another **unrestricted**
    /// administrator with nobody else left to consent — **VTI-APV-019**.
    ///
    /// Ending unrestricted authority ordinarily needs consent from a party
    /// other than the requester and the subject. Where no such party exists (a
    /// community of two unrestricted administrators) the act proceeds on the
    /// requester's re-authentication alone, the subject is notified, and this
    /// row records it at [`AuditSeverity::Critical`]: one person ended another's
    /// authority without a second person agreeing. The subject travels in the
    /// envelope's hashed `target_did_*` members.
    AuthorityReducedUnopposed(AuthorityReducedUnopposedData),

    /// The VTC's ACL rows written before role-based administration were
    /// migrated in place at boot (`vtc-admin-roles.md` §9). One row per boot
    /// that migrated anything, naming the counts and every context-scoped
    /// administrator that came across with **no** administrative role.
    /// [`AuditSeverity::Critical`]: those subjects lost authority without any
    /// administrator acting, and the remaining community administrators must
    /// re-grant or accept that.
    AclMigrated(AclMigratedData),

    /// One administrator raised more actions for approval in a short window
    /// than a person plausibly means to — the approval-fatigue pattern, where
    /// a compromised requester raises requests until a tired approver clicks
    /// Approve (`vtc-action-list.md` §7a.1).
    ///
    /// [`AuditSeverity::Critical`]: it is the signal an approver needs before
    /// approving the next one, and each of those approvers' cards carries the
    /// same flag. Nothing is refused by it; the per-requester cap does that.
    AdminActionBurst(AdminActionBurstData),

    /// An approved action's operation has written its effect — recorded by
    /// the operation itself, at its write, while the action executes
    /// (VTI-APV-017).
    ///
    /// It is how an execution interrupted by a crash is reconciled
    /// truthfully: the action was persisted as executing (with
    /// `execution_id`) before the operation ran, so on restart a row naming
    /// that execution says the effect landed, and its absence that it did
    /// not (CLAUDE.md R2.1).
    AdminActionEffect(AdminActionEffectData),

    /// **Single-administrator mode** (VTI-APV-022): a node that does not apply
    /// second-party consent (VTI-APV-014, VTI-APV-018 – 020) where nobody but
    /// the requester could give it, authorizing such an operation on the
    /// requester's operation-bound re-authentication (VTI-APV-015) instead.
    ///
    /// [`AuditSeverity::Critical`] in every case, as the specification
    /// requires: when the mode takes effect or is removed by host
    /// configuration (`event`: `enabled` / `disabled`), each time the node
    /// starts with it in effect (`inEffect`), for every operation whose
    /// consent it waived (`consentWaived`, naming the operation), and for every
    /// elevated git right a VTC recorded for its requester because nobody else
    /// could grant it (`selfGrantWaived`, naming the operation, the right and
    /// the resource).
    SingleAdminMode(SingleAdminModeData),
    /// A community defined or replaced a **custom administrative role**
    /// (`vtc/roles/define/0.1`) — a named ceiling every entry holding it is
    /// bounded by. Executed only after an N-of-M approval; `approvers` names
    /// who agreed. A replacement that narrows the ceiling is a privilege
    /// reduction for every holder, and `narrowed` says so.
    AdminRoleDefined(AdminRoleChangeData),

    /// A community deleted a custom administrative role that no entry held
    /// (`vtc/roles/delete/0.1`).
    AdminRoleDeleted(AdminRoleChangeData),

    /// A subject rolled its own ACL entry to a new key (`acl/swap-key/0.1`,
    /// **VTI-CLT-025 – 032**): the entry moved to `new_did` with its authority
    /// exactly as it was. Written **before** the move commits; a node that
    /// cannot write it does not move the entry (VTI-CLT-032).
    AclKeyRotated(AclKeyRotatedData),

    /// What became of one **dependant** of a departed ACL entry — an entry it
    /// wrote, an appointment or grant it delegated, a group binding it made —
    /// when the entry was revoked, removed, lapsed or withdrawn: transferred to
    /// an adopting administrator, suspended, re-established, or withdrawn
    /// (**VTI-ACL-074 – 079**, **VTI-VTC-055**). Written in the same store
    /// batch as the change and moved here after it.
    AclDependant(AclDependantData),

    /// A community turned a **capability module** on or off
    /// (`governance/capability/enable/0.1`, `governance/capability/disable/0.1`),
    /// or its Trust Registry projection of that decision settled
    /// (`event`: `enabled`, `disabled`, `projected`, `projectionFailed`).
    ///
    /// "Capability" here is a pluggable governance module such as `git-trust`
    /// (`vtc-capability-modules.md`) — not an ACL capability on an
    /// administrator's entry, which [`Self::AclGranted`] and its neighbours
    /// record.
    CapabilityModuleChanged(CapabilityModuleChangedData),
    /// The community's membership of a Verifiable Trust Network changed, or it relayed one of
    /// the network's broadcasts to a group (`vtc/networks/*`).
    NetworkMembershipChanged(NetworkMembershipChangedData),
    /// An administrator decided that the community relays a notification it received to its
    /// members (`vtc/notifications/relay`, VTI-NTF-073). Names the selection and how many it
    /// added, never whom it reached.
    NotificationRelayDecided(NotificationRelayDecidedData),

    /// A change to where a community keeps its rooms' files: a storage config
    /// created, changed or retired (`vtc/storage/configs/*`), a room pointed
    /// at another config (`vtc/rooms/storage/assign`), or a room's files moved
    /// onto it (`vtc/rooms/storage/migrate`). Never carries a credential.
    RoomStorageChanged(RoomStorageChangedData),

    /// A room's file limits overridden or an override cleared
    /// (`vtc/rooms/limits/set`): the room, the scope, what it was, what it is
    /// now, and why. Sizes and counts only; never a file.
    RoomLimitsChanged(RoomLimitsChangedData),

    /// A change to a room the community **owns** (`vtc/rooms/community/*`,
    /// `vtc/rooms/offers/accept`): the room created, a member offered,
    /// admitted or removed, an offer withdrawn. The owner's record, never the
    /// host's. Never carries a credential, a key, a Welcome or a KeyPackage.
    CommunityRoomChanged(CommunityRoomChangedData),

    /// A room's records pruned under its record retention, or the retention
    /// replaced (`rooms/records/prune`, `rooms/records/retention/set`): the
    /// mark, the reason, the rule and the kinds asked. Counts and rules only —
    /// never a removed record's key or anything it said.
    RoomRetention(RoomRetentionData),

    /// A room's signal delay changed (`rooms/signal-delay/set`): whether its host waits a
    /// randomised interval before its watch signals — the setting replaced, the one
    /// recorded, and the reason.
    RoomSignalDelay(RoomSignalDelayData),
}

/// Data of [`AuditEvent::RoomSignalDelay`]: what the audit trail keeps of a change to a
/// room's signal delay — an audit row, not a wire type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomSignalDelayData {
    /// The room's own identifier.
    pub room_id: String,
    /// The room's visibility, so a reader can tell an actorless entry from a missing one.
    pub visibility: String,
    /// The setting replaced: `randomised` or `none`.
    pub previous: String,
    /// The setting recorded: `randomised` or `none`.
    pub signal_delay: String,
    /// The administrator's stated reason.
    pub reason: String,
}

/// Payload for [`AuditEvent::RoomRetention`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomRetentionData {
    /// The room's own identifier.
    pub room_id: String,
    /// `room.records.prune` or `room.records.retention.set`.
    pub action: String,
    /// The room's visibility, so a reader can tell an actorless entry from a missing one.
    pub visibility: String,
    /// What the specification asks a host to keep: for a prune the mark
    /// (`prune`), `reason`, `recordRetention`, `kinds` and `blobsReleased`; for a
    /// change, `previous`, `recordRetention` and `reason`.
    pub detail: serde_json::Value,
}

/// Payload for [`AuditEvent::RoomStorageChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomStorageChangedData {
    /// `configCreated`, `configUpdated`, `configRetired`, `roomAssigned`, or a
    /// migration's `migrationStarted`, `migrationResumed`, `migrationCompleted`,
    /// `migrationPaused` or `migrationFailed`.
    pub event: String,
    /// The config the change is to, or the room was assigned to.
    pub config_id: String,
    /// The room, on `roomAssigned` and a migration's events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    /// What it was: the config before the change, the room's previous
    /// config, or the configs a migration moves files from. Absent on a create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<serde_json::Value>,
    /// What it is now.
    pub current: serde_json::Value,
    /// The administrators whose approvals executed it, when it was parked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
    /// The requester's stated reason.
    pub reason: String,
}

/// Payload for [`AuditEvent::RoomLimitsChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomLimitsChangedData {
    pub room_id: String,
    /// The `LimitTarget`: `{ kind, member? }`.
    pub target: serde_json::Value,
    /// The target's override before the change, and the room's `filesEnabled`
    /// override on a `room` target. Absent when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<serde_json::Value>,
    /// The same after it; absent when the change cleared it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<serde_json::Value>,
    /// The requester's stated reason.
    pub reason: String,
}

/// Payload for [`AuditEvent::CommunityRoomChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityRoomChangedData {
    /// `created`, `detailsUpdated`, `memberOffered`, `memberAdmitted`,
    /// `memberRemoved`, `offerWithdrawn`, `authorityRenewed`,
    /// `authorityRenewalFailed`, or — a room's owner lifecycle — `archived`,
    /// `unarchived`, `removalScheduled`, `removedNow`, `removalExpedited` (a
    /// removal brought forward before the community's minimum, VTI-APV-025),
    /// `removalCancelled`, `purgeStarted`, `removed`, `memberRestored`, or — the
    /// community's room-removal settings, under the room `*` —
    /// `removalSettingsChanged` / `removalSettingsRequested`, or `roomRetired` (the room retired
    /// at the VTA through `rooms/owner/retire`, its note naming the deactivating
    /// entry's `versionId`) or — written before room retirement, still read —
    /// `didRetired` (the room's DID deleted at the VTA by a retry after the purge).
    pub event: String,
    /// The room: its DID.
    pub room_id: String,
    /// The room's tier.
    pub visibility: String,
    /// The member the change is about; absent on `created`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// The actions granted, on `memberOffered`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    /// The room epoch after the change, where the change advanced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// What the change does not do, where that needs saying: a removal recalls
    /// nothing the member already read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The requester's stated reason; absent on a member's own acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The room's details that changed — `field` is `label`, `description` or
    /// `tags` — each with its value before (`old`, absent when it had none)
    /// and after (`new`, absent when removed): on `detailsUpdated`
    /// (`vtc/rooms/community/update/0.3` item 6), and on `created` the details
    /// it was created with. The earlier values are kept here and nowhere on
    /// the wire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<FieldChange>,
}

/// Payload for [`AuditEvent::CapabilityModuleChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityModuleChangedData {
    /// The capability module's slug, e.g. `git-trust`.
    pub capability: String,
    /// The module version the decision concerns.
    pub version: String,
    /// `enabled`, `disabled`, `projected` or `projectionFailed`.
    pub event: String,
    /// The authority the module acts under at the trust registry (its
    /// `config.authority`), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// The operator's free-text reason on a disable, if one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Why a projection failed (`projectionFailed` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Payload for [`AuditEvent::NotificationRelayDecided`] (VTI-NTF-073): the administrator is
/// the row's actor. **Never** carries the parties the decision reached (VTI-NTF-044).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotificationRelayDecidedData {
    /// The community's record of the received notification.
    pub record_id: String,
    /// The notification's originator and identifier.
    pub originator: String,
    pub notification_id: String,
    /// The revision relayed.
    pub revision: u64,
    /// `allMembers`, `group` or `role`.
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// How many parties the decision added.
    pub recipient_count: u32,
    /// Whether the administrator acknowledged what the relay discloses (VTI-NTF-046).
    pub disclosure_acknowledged: bool,
}

/// Payload for [`AuditEvent::NetworkMembershipChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkMembershipChangedData {
    /// The network's DID.
    pub network: String,
    /// `joined`, `repudiated`, `left`, `groupRegistered` or `broadcastRelayed`.
    pub event: String,
    /// The network role a group was registered for, or a broadcast was addressed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The community group concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// The administrator's reason, for a repudiation or a departure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// For `broadcastRelayed`: the broadcast's message id and how many members it was
    /// queued for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<u32>,
}

/// Payload for [`AuditEvent::AdminRoleDefined`] / [`AuditEvent::AdminRoleDeleted`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminRoleChangeData {
    /// The role's name.
    pub name: String,
    /// The ceiling after the change, as `cap[@resource]` (empty on a delete).
    #[serde(default)]
    pub ceiling: Vec<String>,
    /// The approve ceiling after the change (empty on a delete).
    #[serde(default)]
    pub approve_scope: Vec<String>,
    /// Whether this replaced an existing definition.
    #[serde(default)]
    pub replaced: bool,
    /// Whether the replacement narrowed what holders could exercise or
    /// approve — a privilege reduction for each of them.
    #[serde(default)]
    pub narrowed: bool,
    /// How many entries held the role when the change was made.
    #[serde(default)]
    pub holders: u32,
    /// The administrators whose approval the change executed under.
    #[serde(default)]
    pub approvers: Vec<String>,
}

/// Payload for [`AuditEvent::AclDependant`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AclDependantData {
    /// `transfer`, `suspend`, `reestablish` or `withdraw`.
    pub event: String,
    /// The subject the departed entry had when it departed.
    pub departed: String,
    /// The departed entry's id, where it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departed_entry: Option<String>,
    /// `entry`, `grant`, `appointment` or `groupBinding`.
    pub kind: String,
    /// The subject the dependant confers authority on, where it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The grant, appointment or binding, where `subject` alone does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The adopting entry's subject, for a transfer or re-establishment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopter: Option<String>,
    /// Why it was suspended, for a suspension or withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
}

impl AclDependantData {
    /// One record (field docs).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event: impl Into<String>,
        departed: impl Into<String>,
        departed_entry: Option<String>,
        kind: impl Into<String>,
        subject: Option<String>,
        resource: Option<String>,
        adopter: Option<String>,
        cause: Option<String>,
    ) -> Self {
        Self {
            event: event.into(),
            departed: departed.into(),
            departed_entry,
            kind: kind.into(),
            subject,
            resource,
            adopter,
            cause,
        }
    }
}

/// Payload for [`AuditEvent::AclKeyRotated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AclKeyRotatedData {
    /// The subject swapped out.
    pub old_did: String,
    /// The subject swapped in, proven by its own key.
    pub new_did: String,
    /// The administrative role the entry holds (or its community role, with
    /// none) — unchanged by the rotation.
    pub role: String,
    /// The operator's free-text reason, if the request carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// How much an audit event matters to someone reviewing the log. Ordered:
/// a consumer filtering for "at least `Notice`" compares with `>=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditSeverity {
    /// The ordinary record of an operation.
    Info,
    /// The highest severity: an act that bypasses a control another person
    /// would ordinarily have to take part in — the emergency bootstrap, a git
    /// break-glass. Surfaces that show the log SHOULD make these impossible
    /// to miss.
    Critical,
}

impl AuditEvent {
    /// The serde tag for this variant — the same string that appears as
    /// `{"type": ...}` on the stored envelope.
    ///
    /// This is what the canonical `audit/list` Trust Task exposes as
    /// `action`, and what `audit/list`'s `action` filter matches on, so
    /// it must stay identical to the serialized tag. Kept as an explicit
    /// match (rather than round-tripping through `serde_json`) so listing
    /// does not pay a serialization per row just to learn the name.
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::CommunityInstalled(..) => "CommunityInstalled",
            Self::EmergencyBootstrapInvoked(..) => "EmergencyBootstrapInvoked",
            Self::AdminPasskeyRegistered(..) => "AdminPasskeyRegistered",
            Self::AdminPasskeyRevoked(..) => "AdminPasskeyRevoked",
            Self::AdminConsoleKeyEnrolled(..) => "AdminConsoleKeyEnrolled",
            Self::AdminConsoleKeyRevoked(..) => "AdminConsoleKeyRevoked",
            Self::ConfigChanged(..) => "ConfigChanged",
            Self::ConfigReloaded(..) => "ConfigReloaded",
            Self::RestartRequested(..) => "RestartRequested",
            Self::RoomOperation(..) => "RoomOperation",
            Self::CommunityProfileUpdated(..) => "CommunityProfileUpdated",
            Self::AuditKeyRotated(..) => "AuditKeyRotated",
            Self::MemberUpdated(..) => "MemberUpdated",
            Self::MemberCredentialsRead(..) => "MemberCredentialsRead",
            Self::RoleChanged(..) => "RoleChanged",
            Self::AdminPromoted(..) => "AdminPromoted",
            Self::AuthSteppedUp(..) => "AuthSteppedUp",
            Self::OperationStepUpRecorded(..) => "OperationStepUpRecorded",
            Self::StepUpPasskeyChanged(..) => "StepUpPasskeyChanged",
            Self::MemberPasskeyChanged(..) => "MemberPasskeyChanged",
            Self::MemberWalletSignIn(..) => "MemberWalletSignIn",
            Self::AdminWalletSignIn(..) => "AdminWalletSignIn",
            Self::MemberPortalKeyUsed(..) => "MemberPortalKeyUsed",
            Self::StepUpApproverChanged(..) => "StepUpApproverChanged",
            Self::OperationStepUpApproved(..) => "OperationStepUpApproved",
            Self::TaskConsentRecorded(..) => "TaskConsentRecorded",
            Self::AclBreakGlassWritten(..) => "AclBreakGlassWritten",
            Self::JoinRequestSubmitted(..) => "JoinRequestSubmitted",
            Self::JoinRequestApproved(..) => "JoinRequestApproved",
            Self::JoinRequestRejected(..) => "JoinRequestRejected",
            Self::JoinRequestWithdrawn(..) => "JoinRequestWithdrawn",
            Self::JoinRequestSupplemented(..) => "JoinRequestSupplemented",
            Self::MemberAdded(..) => "MemberAdded",
            Self::MemberAdmittedDirectly(..) => "MemberAdmittedDirectly",
            Self::CommunityRoleSet(..) => "CommunityRoleSet",
            Self::MemberRemoved(..) => "MemberRemoved",
            Self::MembershipReciprocated(..) => "MembershipReciprocated",
            Self::PolicyUploaded(..) => "PolicyUploaded",
            Self::PolicyActivated(..) => "PolicyActivated",
            Self::VmcIssued(..) => "VmcIssued",
            Self::VecIssued(..) => "VecIssued",
            Self::MembershipRenewed(..) => "MembershipRenewed",
            Self::StatusListFlipped(..) => "StatusListFlipped",
            Self::DidRotated(..) => "DidRotated",
            Self::RegistryStatusChanged(..) => "RegistryStatusChanged",
            Self::RegistrySyncSucceeded(..) => "RegistrySyncSucceeded",
            Self::RegistrySyncFailed(..) => "RegistrySyncFailed",
            Self::RegistryRecordPolicyOverride(..) => "RegistryRecordPolicyOverride",
            Self::CrossCommunitySessionMinted(..) => "CrossCommunitySessionMinted",
            Self::VrcPublished(..) => "VrcPublished",
            Self::VrcRevoked(..) => "VrcRevoked",
            Self::VrcSuspended(..) => "VrcSuspended",
            Self::VrcRestored(..) => "VrcRestored",
            Self::VrcSuperseded(..) => "VrcSuperseded",
            Self::VpcAttached(..) => "VpcAttached",
            Self::VpcDetached(..) => "VpcDetached",
            Self::PersonhoodAsserted(..) => "PersonhoodAsserted",
            Self::PersonhoodRevoked(..) => "PersonhoodRevoked",
            Self::CustomEndorsementIssued(..) => "CustomEndorsementIssued",
            Self::CustomEndorsementRevoked(..) => "CustomEndorsementRevoked",
            Self::VettingStatementRevoked(..) => "VettingStatementRevoked",
            Self::VetterGranted(..) => "VetterGranted",
            Self::VetterAutoGranted(..) => "VetterAutoGranted",
            Self::HiddenVetterEnrolled(..) => "HiddenVetterEnrolled",
            Self::HiddenVetterReissued(..) => "HiddenVetterReissued",
            Self::HiddenVetterTokensIssued(..) => "HiddenVetterTokensIssued",
            Self::HiddenVetterBindingReset(..) => "HiddenVetterBindingReset",
            Self::HiddenVetterResetCancelled(..) => "HiddenVetterResetCancelled",
            Self::HiddenVetterRebound(..) => "HiddenVetterRebound",
            Self::HiddenVettingChanged(..) => "HiddenVettingChanged",
            Self::ElectionChanged(..) => "ElectionChanged",
            Self::ElectionTicketIssued(..) => "ElectionTicketIssued",
            Self::VetterProfileUpdated(..) => "VetterProfileUpdated",
            Self::VetterProfileDeleted(..) => "VetterProfileDeleted",
            Self::VetterGrantResent(..) => "VetterGrantResent",
            Self::VetterAutoGrantConfigured(..) => "VetterAutoGrantConfigured",
            Self::VetterAutoGrantSwept(..) => "VetterAutoGrantSwept",
            Self::CommunityBrandingUpdated(..) => "CommunityBrandingUpdated",
            Self::CommunityThemeUpdated(..) => "CommunityThemeUpdated",
            Self::CommunityLogoUpdated(..) => "CommunityLogoUpdated",
            Self::DirectoryFieldChanged(..) => "DirectoryFieldChanged",
            Self::DirectoryCardChanged(..) => "DirectoryCardChanged",
            Self::DirectoryCardPublication(..) => "DirectoryCardPublication",
            Self::DirectoryImageStored(..) => "DirectoryImageStored",
            Self::DirectoryNoteAccessed(..) => "DirectoryNoteAccessed",
            Self::DirectoryExported(..) => "DirectoryExported",
            Self::GroupChanged(..) => "GroupChanged",
            Self::BoardChanged(..) => "BoardChanged",
            Self::BadgeChanged(..) => "BadgeChanged",
            Self::EventChanged(..) => "EventChanged",
            Self::GroupMembershipChanged(..) => "GroupMembershipChanged",
            Self::GroupGrantsChanged(..) => "GroupGrantsChanged",
            Self::CommunityJoinDiscoveryUpdated(..) => "CommunityJoinDiscoveryUpdated",
            Self::CommunityRequestedAttributesUpdated(..) => "CommunityRequestedAttributesUpdated",
            Self::EndorsementTypeRegistered(..) => "EndorsementTypeRegistered",
            Self::EndorsementTypeDeleted(..) => "EndorsementTypeDeleted",
            Self::WebsiteFileWritten(..) => "WebsiteFileWritten",
            Self::WebsiteFileDeleted(..) => "WebsiteFileDeleted",
            Self::WebsiteBundleDeployed(..) => "WebsiteBundleDeployed",
            Self::WebsiteGenerationRolledBack(..) => "WebsiteGenerationRolledBack",
            Self::AdminUiServed(..) => "AdminUiServed",
            Self::AclGranted(..) => "AclGranted",
            Self::AclUpdated(..) => "AclUpdated",
            Self::AclRevoked(..) => "AclRevoked",
            Self::InvitationIssued(..) => "InvitationIssued",
            Self::InvitationRevoked(..) => "InvitationRevoked",
            Self::InvitationDelivered(..) => "InvitationDelivered",
            Self::SessionRevoked(..) => "SessionRevoked",
            Self::SessionRevocationRefused(..) => "SessionRevocationRefused",
            Self::SignedOut(..) => "SignedOut",
            Self::BackupExported(..) => "BackupExported",
            Self::BackupImported(..) => "BackupImported",
            Self::AdminInviteCreated(..) => "AdminInviteCreated",
            Self::AdminInviteRevoked(..) => "AdminInviteRevoked",
            Self::CommunityDidLogInstalled(..) => "CommunityDidLogInstalled",
            Self::SchemaRegistered(..) => "SchemaRegistered",
            Self::SchemaDeleted(..) => "SchemaDeleted",
            // The variant name, not the action inside it. A consumer
            // discriminating on `type` sees one kind for the family and
            // reads `data.action` for which operation — the same shape a
            // SIEM already has to handle for any event carrying a subtype.
            Self::GitNsOperation(..) => "GitNsOperation",
            Self::GitNsBreakGlass(..) => "GitNsBreakGlass",
            Self::AuthorityReducedUnopposed(..) => "AuthorityReducedUnopposed",
            Self::AclMigrated(..) => "AclMigrated",
            Self::AdminActionBurst(..) => "AdminActionBurst",
            Self::AdminActionEffect(..) => "AdminActionEffect",
            Self::SingleAdminMode(..) => "SingleAdminMode",
            Self::AdminRoleDefined(..) => "AdminRoleDefined",
            Self::AdminRoleDeleted(..) => "AdminRoleDeleted",
            Self::AclKeyRotated(..) => "AclKeyRotated",
            Self::AclDependant(..) => "AclDependant",
            Self::CapabilityModuleChanged(..) => "CapabilityModuleChanged",
            Self::NetworkMembershipChanged(..) => "NetworkMembershipChanged",
            Self::NotificationRelayDecided(..) => "NotificationRelayDecided",
            Self::RoomStorageChanged(..) => "RoomStorageChanged",
            Self::RoomLimitsChanged(..) => "RoomLimitsChanged",
            Self::CommunityRoomChanged(..) => "CommunityRoomChanged",
            Self::RoomRetention(..) => "RoomRetention",
            Self::RoomSignalDelay(..) => "RoomSignalDelay",
        }
    }

    /// The event's severity. Everything is [`AuditSeverity::Info`] except the
    /// acts that bypass a second person: the emergency bootstrap, a git
    /// break-glass with its ratification or revocation, and the end of an
    /// unrestricted administrator's authority that nobody else was left to
    /// consent to (VTI-APV-019).
    pub fn severity(&self) -> AuditSeverity {
        match self {
            Self::EmergencyBootstrapInvoked(..)
            | Self::GitNsBreakGlass(..)
            | Self::AuthorityReducedUnopposed(..)
            | Self::AclMigrated(..)
            | Self::AdminActionBurst(..)
            | Self::SingleAdminMode(..)
            | Self::DirectoryExported(..) => AuditSeverity::Critical,
            _ => AuditSeverity::Info,
        }
    }
}

// ---------------------------------------------------------------------------
// Variant data structs
// ---------------------------------------------------------------------------

/// Payload for [`AuditEvent::AclGranted`] / [`AuditEvent::AclUpdated`] — the
/// state of an ACL entry after the change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AclChangeData {
    /// The DID whose authority changed.
    pub did: String,
    /// The role granted / now held (e.g. `"admin"`, `"moderator"`, `"member"`).
    pub role: String,
    /// Context scoping (empty = super-admin / community-wide).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    /// Expiry (RFC3339), if the grant is time-bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Payload for [`AuditEvent::AclRevoked`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AclRevokedData {
    pub did: String,
    /// The role the DID held immediately before revocation, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_role: Option<String>,
}

/// Payload for [`AuditEvent::InvitationIssued`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvitationIssuedData {
    /// The VIC's `id` (its consumption / revocation handle).
    pub invitation_id: String,
    /// The invited DID (`credentialSubject.id`).
    pub subject_did: String,
    /// Role the invite grants on redemption, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Expiry (RFC3339).
    pub valid_until: String,
    /// Revocation status-list slot allocated to this invite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_list_index: Option<u32>,
}

/// Payload for [`AuditEvent::InvitationRevoked`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvitationRevokedData {
    pub invitation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_did: Option<String>,
    /// `true` if this call flipped the bit, `false` if it was already revoked.
    pub newly_revoked: bool,
}

/// Payload for [`AuditEvent::InvitationDelivered`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvitationDeliveredData {
    pub invitation_id: String,
    pub subject_did: String,
    /// `message` (pushed to the invited DID) or `offer` (returned for a QR).
    pub channel: String,
    /// When the offer lapses (RFC 3339).
    pub expires_at: String,
}

/// Payload for [`AuditEvent::SessionRevoked`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionRevokedData {
    /// The specific session id revoked, for a single-session revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Number of sessions revoked (1 for a single id, N for revoke-by-DID).
    pub revoked_count: u32,
    /// The producer's stated rationale (`reason`), when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::SessionRevocationRefused`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionRevocationRefusedData {
    /// The producer's stated rationale (`reason`), when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::SignedOut`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedOutData {
    /// Session ended. Always known — the caller's own JWT names it.
    ///
    /// There is deliberately no "did it exist" flag: the `AuthClaims`
    /// extractor rejects a token whose session row is gone, so the
    /// handler only ever runs against a live session. A second
    /// sign-out with the same token 401s and never reaches here.
    pub session_id: String,
}

/// Payload for [`AuditEvent::BackupExported`] / [`AuditEvent::BackupImported`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupData {
    /// Number of keyspaces included in the backup.
    pub keyspace_count: u32,
    /// The `vtc_did` the backup belongs to (compatibility anchor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtc_did: Option<String>,
}

/// Payload for [`AuditEvent::AdminInviteCreated`] / [`AuditEvent::AdminInviteRevoked`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminInviteData {
    /// The invite token's `jti`.
    pub jti: String,
    /// The admin DID the invite is bound to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_did: Option<String>,
}

/// Payload for [`AuditEvent::CommunityDidLogInstalled`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityDidLogInstalledData {
    /// The community's DID.
    pub did: String,
    /// The `versionId` of the last entry now served.
    pub version_id: String,
    /// The `versionId` of the last entry served before.
    pub previous_version_id: String,
    /// How many entries the install added.
    pub entries_added: u64,
}

/// Payload for [`AuditEvent::GitNsOperation`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct GitNsOperationData {
    /// Dotted action name — `gitNs.right.granted`, `gitNs.namespace.bound`,
    /// `gitNs.repo.renamed`, … Part of the wire contract for consumers that
    /// filter on it.
    pub action: String,
    /// The namespace the operation acted in, by the VTC's identifier for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The forge-qualified resource acted on (`github.com/acme/widgets`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The right, where the operation concerns one (`git.repo.own`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
    /// The version of the git-namespace policy that governed the decision,
    /// where one was consulted (VTI-VTC-031: a past decision must be
    /// explicable by the policy that made it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u32>,
    /// A short machine-readable qualifier — `departed`, `lapsed`,
    /// `unbound`, the previous resource of a rename. Never free text a
    /// member wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Payload for [`AuditEvent::AuthorityReducedUnopposed`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityReducedUnopposedData {
    /// The Trust Task type URI of the act — `acl/revoke`, `acl/change-role`,
    /// `acl/update`, `acl/grant` or `vtc/members/admin-remove`.
    pub task: String,
    /// The subject's role before the act.
    pub prior_role: String,
    /// The subject's scopes before the act (empty: unrestricted).
    pub prior_scopes: Vec<String>,
}

/// Payload for [`AuditEvent::AclMigrated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AclMigratedData {
    /// Rows rewritten in the role-based shape.
    pub migrated: u32,
    /// Of those, the rows that came across holding an administrative role.
    pub administrators: u32,
    /// Context-scoped administrators that came across with no administrative
    /// role, to be re-granted (`acl/update`) or let go.
    pub lost_admin_authority: Vec<String>,
}

/// Payload for [`AuditEvent::AdminActionBurst`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminActionBurstData {
    /// The action whose raising crossed the threshold.
    pub action_id: String,
    /// Its kind (`acl.grant.authority`, …).
    pub kind: String,
    /// How many actions the requester raised inside the window, this one
    /// included.
    pub raised: u32,
    /// The window, in seconds.
    pub window_secs: u64,
}

/// Payload for [`AuditEvent::SingleAdminMode`] (VTI-APV-022).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SingleAdminModeData {
    /// `enabled` / `disabled` — the host configuration changed the mode since
    /// the last start; `inEffect` — the node started with it on;
    /// `consentWaived` — an operation ran on the requester's re-authentication
    /// where another party's consent would otherwise be required;
    /// `selfGrantWaived` — a VTC recorded an elevated git right for the
    /// requester themselves (separation of duties, fixed rule 7 of
    /// `git-ns/right/grant/0.5`) under the mode; `selfEditWaived` — a subject
    /// with unrestricted act scope modified its own ACL entry under the mode
    /// (VTI-ACL-052 item 3); `reductionImmediate` — a VTC reduced another
    /// administrator now, or landed an open cooling-off now, under the mode
    /// (VTI-APV-019; `resource` names the cooling-off landed, if any).
    pub event: String,
    /// For `consentWaived`: the requirement whose consent was waived
    /// (`VTI-APV-018`, `VTI-APV-020`, `VTI-VTC-022`). For `selfGrantWaived`:
    /// the rule waived (`git-ns/right/grant/0.5#rule-7`). For
    /// `selfEditWaived`: `VTI-ACL-052`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    /// For `consentWaived` and `selfGrantWaived`: the Trust Task type URI of
    /// the operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    /// For `consentWaived` and `selfGrantWaived`: the operation's payload
    /// digest (VTI-APV-004) — the one its re-authentication was bound to
    /// (VTI-APV-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// For `consentWaived`: the action-list kind of the operation
    /// (`acl.grant.authority`, …). For `selfGrantWaived`: the git-ns action
    /// (`right.grant`, `repo.create`, `repo.adopt`, `namespace.reseat`,
    /// `drift.adopt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// For `selfGrantWaived`: the git right recorded for the requester
    /// (`git.repo.own`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
    /// For `selfGrantWaived`: the resource it was recorded on
    /// (`github.com/acme/widgets`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Payload for [`AuditEvent::AdminActionEffect`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminActionEffectData {
    /// The action whose operation wrote its effect.
    pub action_id: String,
    /// The execution that wrote it — one per attempt, persisted with the
    /// action before the operation ran.
    pub execution_id: String,
    /// The Trust Task type URI of the operation.
    pub task: String,
}

/// Payload for [`AuditEvent::GitNsBreakGlass`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GitNsBreakGlassData {
    /// `breakGlass`, `ratified` or `revoked` — the
    /// `git-ns/right/break-glass-notice` event names.
    pub event: String,
    /// The namespace, by the VTC's identifier for it.
    pub namespace: String,
    /// The forge-qualified resource (`github.com/acme/widgets`).
    pub resource: String,
    /// The elevated right (`git.repo.own`).
    pub right: String,
    /// The record's `breakGlass.at` — which break-glass this row is about.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub break_glass_at: SystemTime,
    /// The subject's justification, verbatim. Required by
    /// `git-ns/right/break-glass/0.3` step 9 to be in the audit record.
    pub justification: String,
    /// The ratifier's statement or the revoker's reason, where given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// When the right takes effect, where policy deferred it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub effective_at: Option<SystemTime>,
    /// Which entitlement the break-glass relied on: `grantAuthority` or
    /// `communityAdministratorHeadless`. Absent on ratify and revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    /// The authentication step the VTC required for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<StepUpEvidence>,
    /// The git-namespace policy version that governed the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u32>,
    /// How many administrators a notice was queued for.
    #[serde(default)]
    pub notified: u32,
    /// The administrators whose notice could not be queued
    /// (`git-ns/right/break-glass-notice/0.3`, producer requirement 5). A
    /// break-glass nobody could be told about has `notified == 0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undeliverable: Vec<String>,
}

/// The evidence of an operation-bound step-up, as recorded against the act it
/// authorized.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepUpEvidence {
    /// `webauthn` — a user-verified passkey assertion.
    pub kind: String,
    /// Credential id (hex) of the passkey that answered.
    pub credential_id: String,
    /// The salted operation digest the approver was shown.
    pub bound_to: String,
}

/// Payload for [`AuditEvent::SchemaRegistered`] / [`AuditEvent::SchemaDeleted`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SchemaChangeData {
    /// The schema `type_uri` or accepts-criterion id.
    pub id: String,
    /// `"schema"` or `"accepts"`.
    pub kind: String,
    /// For an accepts criterion registered, its `admission` (`automatic` or
    /// `review`) — what the criterion obliges the community to do, which
    /// `vtc/schemas/accepts/register/0.2` requires the audit to name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityInstalledData {
    pub community_did: String,
    /// `jti` of the install token that was consumed. Lets a forensic
    /// audit correlate the bootstrap with the specific install URL
    /// the operator clicked.
    pub install_token_jti: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyBootstrapData {
    /// Host name of the machine running the CLI command, as
    /// reported by the OS. Recorded for forensic context — the CLI
    /// can't be trusted, but a mismatch with the expected operator
    /// host is a useful smoke signal.
    pub operator_hostname: String,
    /// Wall clock at the time the CLI ran. Distinct from the
    /// envelope timestamp, which is when the daemon next started
    /// and emitted the event — the gap between the two is itself
    /// audit-worthy.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub invoked_at: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminPasskeyData {
    /// Hex-encoded WebAuthn credential id. Operator-recognisable;
    /// distinct from the cred_id bytes the storage layer holds.
    pub credential_id_hex: String,
    /// Operator-friendly label (e.g. `"MacBook Air Touch ID"`).
    pub label: String,
    /// `usb` / `nfc` / `ble` / `internal` etc., as WebAuthn reports
    /// them. Helpful for "which device just got revoked" UX.
    pub transports: Vec<String>,
}

/// Payload for [`AuditEvent::AdminConsoleKeyEnrolled`] /
/// [`AuditEvent::AdminConsoleKeyRevoked`].
///
/// The console DID travels here *and* as the envelope's target, matching
/// [`AclChangeData`]: the target member is what an erasure can reach, and the
/// data member is what a SIEM rule can read without re-deriving an HMAC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminConsoleKeyData {
    /// The console key's `did:key`. Not a person — a browser profile.
    pub console_did: String,
    /// Operator-supplied label, absent when nobody chose one. Never
    /// synthesized: an invented label is indistinguishable from a chosen one
    /// to somebody deciding which key to revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigChangedData {
    pub changes: Vec<ConfigChange>,
    /// `true` when at least one changed key is restart-required.
    /// Emitter computes this from the per-key taxonomy (M0.8) so the
    /// audit consumer doesn't need to know the schema.
    pub requires_restart: bool,
}

/// One field's worth of change. `old_value` is `None` if the key
/// wasn't previously set (default-only); `new_value` is the
/// post-PATCH value. Use [`Self::redact_if`] before persisting to
/// mask sensitive values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigChange {
    pub key: String,
    pub old_value: Option<Value>,
    pub new_value: Value,
    pub source_before: ConfigSource,
}

impl ConfigChange {
    /// Mask the value fields in-place if `sensitive(&self.key)`.
    /// Returns `true` if a redaction was applied so the caller can
    /// log it.
    pub fn redact_if<F>(&mut self, sensitive: F) -> bool
    where
        F: Fn(&str) -> bool,
    {
        if sensitive(&self.key) {
            self.old_value = Some(Value::String(REDACTED_MARKER.to_string()));
            self.new_value = Value::String(REDACTED_MARKER.to_string());
            true
        } else {
            false
        }
    }
}

/// Where the prior value came from in the three-layer config
/// overlay. Mirrors the source annotation surfaced on
/// `GET /v1/admin/config` (spec §14.6). Reproduced here so the
/// audit log is self-contained and doesn't need the config module's
/// type to deserialise.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Env,
    Db,
    Toml,
    Default,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConfigReloadedData {
    /// Keys that actually re-applied. Excludes keys whose new value
    /// equalled the live value (no-op).
    pub keys_reloaded: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomOperationData {
    /// The room's own identifier.
    pub room_id: String,
    /// The `room.*` action — `room.records.get`, `room.records.put`, `room.epoch.mint`, …
    pub action: String,
    /// The record acted on, where the operation named one.
    ///
    /// Opaque on the sealed tiers by schema requirement, so it identifies a record without
    /// describing it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_key: Option<String>,
    /// The room's visibility, so a reader can tell an actorless entry from a missing one.
    pub visibility: String,
    /// On a read, the purpose it was served or refused for, or `unstated` where it named
    /// none (VTI-ACL-106). A purpose is a registered name or an IRI, never content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RestartRequestedData {
    /// `restart.drain_timeout` value (seconds) the daemon will use
    /// when draining in-flight requests. Lets an oncall correlate a
    /// long-tail timeout with a restart.
    pub drain_timeout_seconds: u64,
}

/// One field's before/after change, recorded on enrichable "Updated"
/// audit events so the log can reconstruct *what* changed, not just
/// which field. `old` / `new` are JSON values; either is omitted when
/// the field was newly set or cleared.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct FieldChange {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CommunityProfileUpdatedData {
    /// Names of fields that changed (e.g. `name`, `description`,
    /// `logo_url`, `extensions`).
    pub fields_changed: Vec<String>,
    /// Before/after values for each changed field. Additive over
    /// `fields_changed` (kept for back-compat); empty on pre-enrichment
    /// rows and emitters that don't diff.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<FieldChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditKeyRotatedData {
    pub previous_key_id: String,
    pub new_key_id: String,
    pub rotation_reason: RotationReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberUpdatedData {
    /// Names of the fields changed on this PATCH (e.g.
    /// `["publishConsent", "departurePreference"]`).
    pub fields_changed: Vec<String>,
    /// Before/after values for each changed field, so the change is
    /// reconstructable. Additive over `fields_changed`; empty on
    /// pre-enrichment rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<FieldChange>,
}

/// Payload for [`AuditEvent::MemberCredentialsRead`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberCredentialsReadData {
    /// The response members that carried a document, by their wire name
    /// (`membershipCredential`, `roleCredential`, `memberVmc`). Empty when the
    /// community held none — still a disclosure of that fact, so still
    /// recorded.
    pub disclosed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoleChangedData {
    /// Previous role, serialised via the service's role-enum
    /// `Display` impl (e.g. `"moderator"`, `"custom:editor"`).
    /// String-typed so this struct stays in vti-common without
    /// taking a dep on vtc-service's `VtcRole`.
    pub previous_role: String,
    pub new_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminPromotedData {
    /// Role the member held immediately before promotion.
    pub previous_role: String,
    /// Credential id of the passkey whose UV authorised the promotion.
    ///
    /// Populated when the ceremony and the promotion were the same request
    /// (the retired fused `promote-to-admin` endpoint). Since the fold, the UV
    /// happens in a separate step-up ceremony, so this is empty and
    /// `authorising_session_id` is the link to the
    /// [`AuthSteppedUp`](AuditEvent::AuthSteppedUp) row carrying the
    /// credential. Retained rather than removed so archived envelopes still
    /// deserialise — `#[serde(default)]` on both fields means rows written on
    /// either side of the fold read back cleanly.
    #[serde(default)]
    pub authorising_credential_id: String,
    /// Session whose live step-up elevation authorised this promotion. Join
    /// key to the `AuthSteppedUp` row for the credential and the moment of
    /// user verification.
    #[serde(default)]
    pub authorising_session_id: String,
}

/// Payload for [`AuditEvent::AuthSteppedUp`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthSteppedUpData {
    /// The elevated session. Privileged operations performed inside the
    /// window record this id, so a reviewer can walk from an operation back to
    /// the gesture that authorised it.
    pub session_id: String,
    /// Credential id (hex) of the passkey that asserted user verification.
    pub credential_id: String,
    /// Assurance level the session now holds.
    pub acr: String,
    /// When the elevation lapses. After this, the same session must re-run the
    /// ceremony before it can authorise anything else.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
}

/// Payload for [`AuditEvent::OperationStepUpRecorded`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationStepUpData {
    /// Type URI of the operation the gesture authorizes.
    pub task: String,
    /// The operation's digest salted with the step-up challenge — the value
    /// the approver was shown. Never the unsalted digest, which over a short
    /// payload is a confirmation oracle for what was authorized.
    pub bound_to: String,
    /// Credential id (hex) of the passkey that asserted user verification.
    pub credential_id: String,
    /// When the unspent authorization lapses.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
}

/// Payload for [`AuditEvent::AclBreakGlassWritten`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BreakGlassAclData {
    /// The command that made the change, e.g. `vtc acl add`.
    pub command: String,
    /// `grant` or `remove`.
    pub action: String,
    pub did: String,
    /// The role written; empty for a removal.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    /// The host the command ran on, and when.
    pub operator_hostname: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub invoked_at: SystemTime,
}

/// Payload for [`AuditEvent::StepUpApproverChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepUpApproverData {
    /// `invited`, `inviteVoided`, `enrolled`, `revoked` or `discarded`.
    pub stage: String,
    /// The subject the approver is (or was to be) bound to.
    pub subject: String,
    /// The approver `did:key`, once there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_did: Option<String>,
    /// For an enrolment: `install`, `invite`, `selfService` or `offline` — the
    /// anchor the binding rested on (VTI-APV-016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_via: Option<String>,
    /// What that anchor was: the inviting administrator's DID, the install
    /// token's `jti`, `host` for an offline invite, or the step-up evidence
    /// (`webauthn:<credentialId>` / `approverSigned:<did>`) that authorized a
    /// self-service enrolment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// An approver revoked in the same step (a self-service rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<String>,
    /// The caller's free-text reason for a revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When an issued invite lapses unredeemed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub expires_at: Option<SystemTime>,
}

/// Payload for [`AuditEvent::OperationStepUpApproved`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OperationStepUpApprovedData {
    /// Type URI of the operation the statement authorizes.
    pub task: String,
    /// The salted operation digest the approver signed over.
    pub bound_to: String,
    /// The evidence kind — `approverSigned`.
    pub evidence_kind: String,
    /// The step-up approver `did:key` whose statement answered.
    pub approver_did: String,
    /// When the unspent authorization lapses.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
}

/// Payload for [`AuditEvent::StepUpPasskeyChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StepUpPasskeyData {
    /// `invited`, `registered`, `inviteInvalidated` or `revoked`.
    pub stage: String,
    /// The member whose step-up passkey it is.
    pub subject: String,
    /// The administrator who issued the invite the credential came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invited_by: Option<String>,
    /// Credential id (hex), once there is a credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// When an issued invite lapses unredeemed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub expires_at: Option<SystemTime>,
}

/// Payload for [`AuditEvent::MemberWalletSignIn`] and
/// [`AuditEvent::AdminWalletSignIn`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberWalletSignInData {
    /// `requested`, `claimed`, `proved`, `proofFailed`, `approved`,
    /// `declined`, `cancelled`, `redeemed` or `expired`.
    pub stage: String,
    /// The request's id.
    pub request_id: String,
    /// The member DID, once one has proved (or tried to).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// Why a step failed, in the words the caller was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The requester's approximate location (`City, Country` or `unknown`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The signed grant, at `approved` and `declined` by the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<serde_json::Value>,
}

/// Payload for [`AuditEvent::MemberPortalKeyUsed`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberPortalKeyUsedData {
    /// The member the document was accepted as.
    pub member: String,
    /// The portal sign-in key that signed it (`K_b`, a `did:key`): the
    /// acting credential.
    pub start_key_did: String,
    /// The `id` of the `auth/oob/grant/0.3` that delegated to the key: the
    /// authority. Absent only for a delegation armed before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// The document's Type URI.
    pub task_type: String,
    /// The document's `id`.
    pub document_id: String,
}

/// Payload for [`AuditEvent::MemberPasskeyChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberPasskeyData {
    /// `registered` or `removed`.
    pub stage: String,
    /// The member whose passkey it is — always the actor too.
    pub subject: String,
    /// Credential id (hex).
    pub credential_id: String,
    /// The label the member gave it, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Payload for [`AuditEvent::TaskConsentRecorded`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TaskConsentData {
    /// The VTA's DTTE: `requested`, `approved`, `declined`, `granted` or
    /// `consumed`. The VTC's action list: `parked`, `approved`, `declined`,
    /// `cancelled`, `expired`, `invalidated`, `completed` or `failed`.
    pub stage: String,
    /// Type URI of the operation consented to.
    pub task: String,
    /// The DID that asked for the operation.
    pub requester: String,
    /// The DID the operation acts on.
    pub subject: String,
    /// The digest salted with the ceremony's challenge — what the approvers
    /// were shown.
    pub payload_digest: String,
    /// Approvals needed, and those recorded so far (on `granted` and
    /// `consumed`, the approvers whose consent the grant carries).
    pub min_approvals: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestData {
    /// UUID of the JoinRequest row in the `join_requests:` keyspace.
    pub request_id: String,
    /// Transport the request arrived over (`"rest"` / `"didcomm"`),
    /// recorded for diagnostics.
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestSupplementedData {
    /// UUID of the JoinRequest row whose evidence was replaced.
    pub request_id: String,
    /// The effect the re-run policy returned — `allow`, `deny`, `refer` or
    /// `requestMore`. Recorded because it is the answer to "what did the new
    /// evidence change?", which the request row alone cannot give: the row
    /// carries only the latest state, so a request deferred twice looks
    /// identical to one deferred once.
    pub verdict_effect: String,
    /// What the request's status was before the supplement. Always
    /// `deferred` today — the task refuses any other state — and recorded
    /// rather than assumed so the record stays readable if that ever widens.
    pub previous_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestWithdrawnData {
    /// UUID of the JoinRequest row the applicant closed.
    pub request_id: String,
    /// The applicant's own words, bounded at 1024 characters by the spec's
    /// schema. Absent when they supplied none.
    ///
    /// Recorded for the humans who will read this — a vetter who attested to
    /// the applicant, or a maintainer who was mid-review. Never interpreted:
    /// `vtc/join-requests/withdraw/0.1` forbids a consumer branching on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the request's status was when it was withdrawn — `pending` or
    /// `deferred`. A deferred request is the case the task exists for: the
    /// community asked for more and the applicant chose not to supply it.
    pub previous_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequestRejectedData {
    pub request_id: String,
    /// Operator-supplied reason, capped at 1024 chars at the
    /// route layer. May be empty.
    pub reason: String,
    /// Structured policy verdict that drove an automatic rejection
    /// (the serialized `Verdict::Deny`, incl. its `code`). `None` for
    /// a manual admin reject, where `reason` is the operator's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberAddedData {
    /// Role assigned at admission. Phase 1 always emits
    /// `"member"` (the default role on approve); future phases
    /// may emit `"moderator"` / `"issuer"` etc. when invite
    /// flows admit at higher tiers.
    pub role: String,
    /// `request_id` of the JoinRequest the admission resolved.
    /// `None` for out-of-band additions (e.g. emergency bootstrap)
    /// that don't pass through a join request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_join_request_id: Option<String>,
}

/// Payload for [`AuditEvent::MemberAdmittedDirectly`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MemberAdmittedDirectlyData {
    /// `add` (a new member) or `make-membership` (an existing entry made one).
    pub action: String,
    /// The community role the membership holds.
    pub role: String,
    /// The label an added member's entry was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The subject had been a member before and was removed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returning: bool,
    /// How it was allowed: `policyAllowed`, `approved` or `waived`.
    pub approval: String,
    /// The administrator action it ran as, when another administrator
    /// approved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// The requester's stated reason, when they gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl MemberAdmittedDirectlyData {
    /// A record of one direct admission. `#[non_exhaustive]`, so a field can
    /// be added later without breaking a caller.
    pub fn new(
        action: impl Into<String>,
        role: impl Into<String>,
        approval: impl Into<String>,
    ) -> Self {
        Self {
            action: action.into(),
            role: role.into(),
            label: None,
            returning: false,
            approval: approval.into(),
            action_id: None,
            reason: None,
        }
    }
}

/// Payload for [`AuditEvent::CommunityRoleSet`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CommunityRoleSetData {
    /// The community role the subject held before the move.
    pub from_role: String,
    /// The community role the subject holds now.
    pub to_role: String,
    /// The administrative authority the entry held before, as the service
    /// describes it (its administrative role and capabilities).
    pub authority_before: String,
    /// The administrative authority the entry holds now.
    pub authority_after: String,
    /// How it was allowed: `policyAllowed`, `approved` or `waived`.
    pub approval: String,
    /// The administrator action it ran as, when other administrators approved
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// The requester's stated reason, when they gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CommunityRoleSetData {
    /// A record of one community-role move. `#[non_exhaustive]`, so a field can
    /// be added later without breaking a caller.
    pub fn new(
        from_role: impl Into<String>,
        to_role: impl Into<String>,
        authority_before: impl Into<String>,
        authority_after: impl Into<String>,
        approval: impl Into<String>,
    ) -> Self {
        Self {
            from_role: from_role.into(),
            to_role: to_role.into(),
            authority_before: authority_before.into(),
            authority_after: authority_after.into(),
            approval: approval.into(),
            action_id: None,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberRemovedData {
    /// `disposition` after resolving `PolicyDefault`. One of
    /// `"purge"`, `"tombstone"`, `"historical"`.
    pub disposition: String,
    /// Optional operator-supplied reason on admin removal. Empty
    /// for self-removal.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// Role the member held immediately before removal (e.g.
    /// `"admin"`, `"member"`). `None` when removing a tombstone that
    /// no longer has an ACL row. The credential-revocation cascade is
    /// audited separately via the paired `StatusListFlipped` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_role: Option<String>,
}

/// Payload for [`AuditEvent::PolicyUploaded`].
///
/// Records the *immutable* outcome of compilation: the new id, what
/// purpose this revision targets, the source hash, and the
/// monotone per-purpose version. The actual Rego source stays in
/// the `policies:<id>` row — the audit envelope only carries the
/// hash so the log doesn't bloat for large policies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyUploadedData {
    /// UUID of the new Policy row.
    pub policy_id: String,
    /// Wire-form camelCase purpose (`"join"`, `"removal"`, …).
    pub purpose: String,
    /// SHA-256 of the source, lowercase hex.
    pub sha256: String,
    /// Per-purpose monotone counter the upload landed under.
    pub version: u32,
}

/// Payload for [`AuditEvent::MembershipReciprocated`].
///
/// The audit envelope's `target_did` already carries the member; this
/// adds the join request that admitted them, the VMC they reciprocated,
/// and the id of the member-issued reciprocal VC, so an investigator can
/// chain "admitted → reciprocated" without scanning the members keyspace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MembershipReciprocatedData {
    /// UUID of the JoinRequest the reciprocation closes.
    pub request_id: String,
    /// `id` of the VMC the member reciprocated (the community → member
    /// half of the edge).
    pub vmc_id: String,
    /// `id` of the member-issued reciprocal VC (the member → community
    /// half).
    pub reciprocal_vc_id: String,
}

/// Payload for [`AuditEvent::VmcIssued`] + [`AuditEvent::VecIssued`].
///
/// The audit envelope's `target_did` already carries the member;
/// this struct adds the credential id + type + the issuance
/// window so an investigator can correlate "who got which VC
/// when" without cross-referencing the credential store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialIssuedData {
    /// VC `id` URI (typically `urn:uuid:<server-allocated>`).
    pub credential_id: String,
    /// Wire-form credential type — the DTG tag exactly as issued
    /// (`"MembershipCredential"`, `"AuthorityCredential"`,
    /// `"StatementCredential"`).
    ///
    /// This once recorded `Verifiable`-prefixed tags no credential ever
    /// carried, in the one record meant to be authoritative after the fact.
    pub credential_type: String,
    /// RFC3339 `validFrom` from the issued VC.
    pub valid_from: String,
    /// RFC3339 `validUntil` from the issued VC.
    pub valid_until: String,
    /// Status-list slot, where the credential carries one. `None` for
    /// credentials that don't carry a status-list entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_list_index: Option<u32>,
}

/// Payload for [`AuditEvent::MembershipRenewed`]. Phase 2 M2.13.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MembershipRenewedData {
    /// New VMC id.
    pub vmc_id: String,
    /// New role credential (VAC) id. `roleVecId` on rows written before role
    /// credentials became VACs.
    #[serde(alias = "roleVecId")]
    pub role_vac_id: String,
    /// Whether the `personhood.rego` re-eval produced a different
    /// flag than the prior VMC (spec §6.3 step 3). Phase 2 ships
    /// the deny-all stub so this is always `false` in MVP; the
    /// field is on the wire from day one so Phase 4's
    /// `assert`/`revoke` endpoints don't break the audit schema.
    pub personhood_changed: bool,
}

/// Payload for [`AuditEvent::StatusListFlipped`]. Phase 2 M2.14.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StatusListFlippedData {
    /// Wire-form status purpose (`"revocation"` / `"suspension"`).
    pub purpose: String,
    /// Slot index that was flipped.
    pub index: u32,
    /// Direction of the flip — `true` = revoked/suspended,
    /// `false` = un-suspended. Revocation flips are one-way per
    /// spec §6.2; suspension flips can go either direction.
    pub revoked: bool,
}

/// Payload for [`AuditEvent::RegistryRecordPolicyOverride`].
/// Phase 3 M3.6. Carries `reason` (always `"rtbf"` in Phase 3
/// — future overrides could land additional reason codes),
/// the attempted disposition the policy would have enforced,
/// and the effective disposition the override produced.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryRecordPolicyOverrideData {
    /// Short reason code. Phase 3 only emits `"rtbf"`; the
    /// field is shaped as a free string so Phase 4+ can
    /// introduce additional codes (`"legal-hold"`, etc.)
    /// without bumping the envelope version.
    pub reason: String,
    /// The disposition the active `registry.rego.min_disposition`
    /// would have enforced (e.g. `"tombstone"`).
    pub attempted_disposition: String,
    /// The disposition the override applied (always `"purge"`
    /// for RTBF overrides; Phase 4+ may add new effective
    /// dispositions for legal-hold paths).
    pub effective_disposition: String,
}

/// Payload for [`AuditEvent::RegistrySyncSucceeded`] +
/// [`AuditEvent::RegistrySyncFailed`]. Phase 3 M3.4. The
/// `actor_did` on the envelope is the VTC's own DID; the
/// `target_did` is the member being synced.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySyncOutcomeData {
    /// UUID of the `SyncJob` row.
    pub job_id: String,
    /// Wire-form `SyncJobKind` — `"publishMember"`,
    /// `"updateMember"`, `"deleteMember"`, or
    /// `"markDeparted"`.
    pub kind: String,
    /// Number of attempts the job made (1 for happy-path
    /// succeed-on-first-try, higher when retries fired).
    pub attempts: u32,
    /// On failure: the last error message. On success:
    /// `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Payload for [`AuditEvent::CrossCommunitySessionMinted`].
/// Phase 3 M3.10. The envelope's `actor_did` (HMAC-hashed per
/// §11.1) is the bearer of the foreign credentials — i.e. the
/// caller of `POST /v1/auth/recognise`. The envelope's
/// `target_did` is the local subject DID the session was minted
/// to (same value on `minted`; absent on `denied` because no
/// local subject was established).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CrossCommunitySessionMintedData {
    /// `"minted"` or `"denied"`. Stable wire form so SIEM
    /// rules can key on it.
    pub outcome: String,
    /// Foreign community's issuer DID (e.g.
    /// `did:webvh:peer.example.com:abc`).
    pub foreign_issuer_did: String,
    /// Role from the foreign role VAC's `role:<name>` action — present even on
    /// `denied` so operators can see what was attempted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreign_role: Option<String>,
    /// Local role the foreign role mapped onto. Populated on
    /// `minted` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_role: Option<String>,
    /// Clamped session TTL in seconds. `min(jwt_default,
    /// vac.validUntil - now, vmc.validUntil - now)`. Populated
    /// on `minted` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// On `denied`: a short reason code from
    /// [`RecognitionError::reason_code`] or
    /// `"role-mapping-denied"` for the policy-rejection arm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ─── Phase 4 payload structs ──────────────────────────────

/// Payload for [`AuditEvent::VrcPublished`]. Phase 4 M4.6.
/// Self-issued trust edge from one member to another.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VrcPublishedData {
    /// Server-allocated id (UUID) of the relationship row.
    /// The wire-form `id` lives at `urn:uuid:<vrc_id>` on the
    /// VRC's top-level `id` field.
    pub vrc_id: String,
    /// Subject DID — the *other* member the edge points at.
    /// HMAC-hashed in `target_did_hash` on the envelope; the
    /// raw value lives here only when operator policy allows
    /// (default: omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_did: Option<String>,
    /// Free-form trust-relationship type tag from the VRC's
    /// `endorsement.type`. Examples: `"endorses"`, `"reports-to"`,
    /// `"collaborates-with"` — operator-defined.
    pub edge_type: String,
}

/// Payload for [`AuditEvent::VrcRevoked`]. Phase 4 M4.6.
/// Issued whether the original issuer or an admin performed
/// the revocation; the envelope's `actor_did` distinguishes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VrcRevokedData {
    pub vrc_id: String,
    /// `"issuer"` (the original member revoked their own VRC)
    /// or `"admin"` (an admin revoked on behalf of the
    /// community).
    pub revoked_by: String,
}

/// Payload for [`AuditEvent::VrcSuspended`] and
/// [`AuditEvent::VrcRestored`]. #1079. One shape for both
/// because the facts are the same in each direction — which
/// edge, who did it, why — and the verb is already the variant,
/// the same reasoning [`VpcAnnotationData`] records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VrcLifecycleData {
    /// Server-allocated id (UUID) of the relationship row whose
    /// lifecycle changed.
    pub vrc_id: String,
    /// `"issuer"` (the member who controls the edge, proven
    /// either by the session DID or by an authorization object)
    /// or `"admin"` (moderation on behalf of the community).
    /// Proving control of the issuing key *is* being the issuer,
    /// so a pairwise member's own decision is not misattributed
    /// to an admin.
    pub recorded_by: String,
    /// Free text supplied by whoever recorded the event.
    ///
    /// Held because a suspension a reader cannot interpret gives
    /// the counterparty nothing to act on. Nothing branches on
    /// it, and it is absent whenever the caller supplied none —
    /// never synthesised, so an empty reason stays visibly
    /// empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::VrcSuperseded`]. #1079.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VrcSupersededData {
    /// The displaced relationship row.
    pub vrc_id: String,
    /// Digest of the credential that displaced it, in the form
    /// DTG Credentials specifies (SHA-256 over the RFC 8785
    /// canonicalization, multihash, base58btc multibase) — the
    /// same value `POST /v1/relationships` returned for it.
    ///
    /// Named by digest rather than by row id so the record stays
    /// meaningful to a reader holding the credential but not
    /// this service's storage.
    pub superseded_by_digest_multibase: String,
}

/// Payload for [`AuditEvent::VpcAttached`] and
/// [`AuditEvent::VpcDetached`]. One shape for both because the
/// facts are the same in each direction — which edge, which
/// persona — and the verb is already the variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VpcAnnotationData {
    /// Server-allocated id (UUID) of the relationship row the
    /// VPC annotates. Annotation credentials do not create graph
    /// structure, so a VPC is always recorded against an edge
    /// that already exists.
    pub vrc_id: String,
    /// The VPC's `issuer` — the persona DID (P-DID) the member
    /// asserted. Unlike a relationship DID, a P-DID is *meant*
    /// to recur across edges: that is what makes the correlation
    /// deliberate rather than accidental.
    pub persona_did: String,
}

/// Payload for [`AuditEvent::PersonhoodAsserted`]. Phase 4
/// M4.3. The envelope's `actor_did` is the asserter (admin or
/// issuer); `target_did_hash` is the member.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersonhoodAssertedData {
    /// VMC id minted with the new `personhood: true` flag.
    /// Empty when the assert ran inside an idempotent retry
    /// that didn't mint a fresh credential.
    pub vmc_id: String,
    /// `now` at assert time, in RFC3339. Persisted on the
    /// Member row as `personhood_asserted_at` (per D2 review,
    /// only the timestamp persists — not the VP itself).
    pub asserted_at: String,
}

/// Payload for [`AuditEvent::PersonhoodRevoked`]. Phase 4
/// M4.4 / M4.2.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PersonhoodRevokedData {
    /// VMC id minted with the new `personhood: false` flag.
    /// `None` on the `refuse` arm of `on_personhood_fail`
    /// (no VMC re-mint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmc_id: Option<String>,
    /// Discriminator for the three triggers: `"admin"`,
    /// `"self"`, or `"renewal-policy"`.
    pub reason: String,
}

/// Payload for [`AuditEvent::CustomEndorsementIssued`]. Phase 4
/// M4.8.2. The envelope's `actor_did` is the issuer (issuer-
/// role member or admin); `target_did_hash` is the subject.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CustomEndorsementIssuedData {
    /// Server-allocated id (UUID) of the endorsement row.
    pub endorsement_id: String,
    /// The registered endorsement type URI.
    pub endorsement_type: String,
    /// Allocated slot index on the shared `Revocation` status
    /// list (D8 review). Paired with the credential's
    /// `credentialStatus.statusListIndex` field.
    pub status_list_index: u32,
}

/// Payload for [`AuditEvent::CustomEndorsementRevoked`]. Phase 4
/// M4.8.4. Paired with the existing `StatusListFlipped` envelope
/// so the bit-flip is independently auditable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CustomEndorsementRevokedData {
    pub endorsement_id: String,
    pub endorsement_type: String,
}

/// Payload for [`AuditEvent::VettingStatementRevoked`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VettingStatementRevokedData {
    /// The withdrawn statement's `id`.
    pub statement_id: String,
    /// Its `digestMultibase`, so the record names one credential, not an id
    /// another credential could reuse.
    pub statement_digest_multibase: String,
    /// The vetter's stated reason (`mistake`, `new-information`,
    /// `key-compromise`, `other`), when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::VetterGranted`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterGrantedData {
    /// The endorsement row recording the grant — what a revocation names.
    pub endorsement_id: String,
    /// The grant's slot on the `Revocation` status list.
    pub status_list_index: u32,
}

/// Payload for [`AuditEvent::HiddenVetterEnrolled`].
///
/// Deliberately carries no PCS identifier. The enrolment record binding a
/// member to their identifier is the other half of a future deanonymisation
/// (see the hidden-vetting design, §18); the audit log does not need to hold a
/// second copy of it to answer what it is asked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterEnrolledData {
    /// The class label issued under, e.g. `vetter/2026-09`.
    pub label: String,
    /// Whether this member already held a credential under an earlier label —
    /// a rotation rather than a first enrolment.
    pub rotation: bool,
}

/// Payload for [`AuditEvent::HiddenVetterReissued`].
///
/// Carries no PCS identifier, for the same reason
/// [`HiddenVetterEnrolledData`] does not.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterReissuedData {
    /// The class label re-issued under, e.g. `vetter/2026-10` — one this
    /// member already held.
    pub label: String,
    /// Which re-issue under this label this was, counting from 1. Bounded by
    /// the community; a row near the bound is a client that keeps losing its
    /// answer, or a vetter asking for signatures it does not need.
    pub reissue: u32,
}

/// Payload for [`AuditEvent::HiddenVetterTokensIssued`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterTokensIssuedData {
    /// The token label served, e.g. `token/2026-09`.
    pub label: String,
    /// The vetter's own schedule counter for this label.
    pub tick: u32,
    /// How many tokens were signed. Never more than the published drip rate.
    pub issued: usize,
}

/// Payload for [`AuditEvent::HiddenVetterBindingReset`].
///
/// Carries no PCS identifier, for the same reason [`HiddenVetterEnrolledData`]
/// does not.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterBindingResetData {
    /// Why, in the administrator's words.
    pub reason: String,
    /// The labels the old identifier enrolled under that were still live when
    /// the binding was reset. A new identifier is accepted once none is.
    #[serde(default)]
    pub waiting_on: Vec<String>,
}

/// Payload for [`AuditEvent::HiddenVetterResetCancelled`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterResetCancelledData {
    /// The class label the enrolment that cancelled the reset was issued under.
    pub label: String,
}

/// Payload for [`AuditEvent::HiddenVetterRebound`].
///
/// Carries no PCS identifier, old or new.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVetterReboundData {
    /// The class label the new identifier was first issued under.
    pub label: String,
    /// The labels the old identifier held, now retired: the community will not
    /// make any of them live again.
    pub retired_labels: Vec<String>,
}

/// Payload for [`AuditEvent::ElectionChanged`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ElectionChangedData {
    /// The election, by the identifier its manifest gives it.
    pub election_id: String,
    /// What happened: `created`, `parked`, `registered`, `registrationRefused`,
    /// `closed`, `closedEarly`, `cancelled`, `certified` or `tombstoneRemoved`; and, when the
    /// ballot box no longer holds a registered election, `registeringAgain` (the community sends
    /// the registration again, before anything could be cast or kept) or
    /// `ballotBoxLostElection` (it cannot, and an administrator is asked). Of an election under a
    /// crowd floor: `belowCrowdFloor` (fewer parties than the floor may vote), `ticketCountStated`,
    /// `ticketCountRefused`, and `withheld` (nothing of it is ever disclosed). After a restore from
    /// a backup: `issuanceClosedByRestore`, `ticketCountAgreedAfterRestore` and
    /// `keptOpenAfterRestore` (an administrator let a vote that had opened go on). And
    /// `heldFromBeforeUpgrade`: an election an earlier build left unregistered, which an
    /// administrator is asked about.
    pub change: String,
    /// The manifest's digest, multibase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    /// Whether the manifest states its result is binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<bool>,
    /// The parked action the change followed from, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// The ballot box's answer: `success`, `pending`, or the code it refused with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ballot_box_answer: Option<String>,
    /// Under a credential roll, the DID it names (`roll.memberOf`, create/0.5 Conformance item
    /// 11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_member_of: Option<String>,
    /// The crowd floor the election was created with (create/0.6 Conformance item 12): 2 for a
    /// small group vote, at least 10 for any other. Absent for one created under an earlier
    /// version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crowd_floor: Option<u64>,
    /// With `crowd_floor`: what the ballot box was given to register, the `manifest` or its
    /// `projection` without text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_form: Option<String>,
    /// The requester's stated reason (close, cancel), or the community's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The verified head a certification rests on: tree size and root hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_tree_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_root_hash: Option<String>,
    /// The certified result's digest, multibase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    /// The issuer of each auditor attestation a certification carried.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestation_issuers: Vec<String>,
}

/// Payload for [`AuditEvent::ElectionTicketIssued`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ElectionTicketIssuedData {
    /// The election the ticket is for.
    pub election_id: String,
    /// Under a credential roll, the issuer of the membership credential the claim presented
    /// (tickets/issue/0.3 Conformance item 12) — never the presentation or the credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_issuer: Option<String>,
}

/// Payload for [`AuditEvent::HiddenVettingChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HiddenVettingChangedData {
    /// The criterion whose hidden vetting changed.
    pub criterion_id: String,
    /// `"published"` or `"withdrawn"`.
    pub change: String,
    /// The vetter class labels live after the change; empty when withdrawn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vetter_labels: Vec<String>,
    /// The token labels live after the change; empty when withdrawn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_labels: Vec<String>,
    /// The drip rate after the change; absent when withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drip_per_tick: Option<usize>,
    /// The events configured after the change, by id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    /// Events this change approved. The approver is always the actor: an
    /// approver names themselves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_events: Vec<String>,
}

/// Payload for [`AuditEvent::VetterProfileUpdated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterProfileUpdatedData {
    /// Whether the stored profile appears in listings.
    pub listed: bool,
}

/// Payload for [`AuditEvent::VetterProfileDeleted`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterProfileDeletedData {
    /// Why: `grantRevoked` or `departed`.
    pub reason: String,
}

/// Payload for [`AuditEvent::VetterGrantResent`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterGrantResentData {
    /// The grant's endorsement row.
    pub endorsement_id: String,
    /// The credential delivered again.
    pub credential_id: String,
}

/// Payload for [`AuditEvent::VetterAutoGrantConfigured`] — the configuration
/// as stored, defaults applied.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterAutoGrantConfiguredData {
    /// Whether the sweep runs.
    pub enabled: bool,
    /// Minutes between sweeps.
    pub sweep_minutes: u32,
    /// Validity of a grant the sweep issues, in seconds.
    pub validity_seconds: u64,
}

/// Payload for [`AuditEvent::VetterAutoGrantSwept`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VetterAutoGrantSweptData {
    /// Grants issued.
    pub granted: u32,
    /// Automatic grants revoked.
    pub revoked: u32,
    /// Members the sweep could not decide or act on.
    pub errors: u32,
}

/// Payload for [`AuditEvent::CommunityBrandingUpdated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityBrandingUpdatedData {
    /// The branding members that changed, by wire name.
    pub fields_changed: Vec<String>,
}

/// Payload for [`AuditEvent::CommunityThemeUpdated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityThemeUpdatedData {
    /// Lowercase hex SHA-256 of the stored stylesheet; `None` when the theme
    /// was removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Its length in UTF-8 bytes; 0 when removed.
    pub bytes: u32,
}

/// Payload for [`AuditEvent::CommunityLogoUpdated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityLogoUpdatedData {
    /// Lowercase hex SHA-256 of the stored re-encoding; `None` when the logo
    /// was removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The stored media type; `None` when removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// The stored length in bytes; 0 when removed.
    pub bytes: u32,
}

/// Payload for [`AuditEvent::DirectoryFieldChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryFieldChangedData {
    /// The field's key.
    pub key: String,
    /// `define`, `update`, `retire` or `purge`.
    pub change: String,
    /// Whether the change lets some viewer see or find more than before.
    pub widens: bool,
    /// The administrator's stated reason. Configuration only: a producer
    /// places no personal data in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::DirectoryCardChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryCardChangedData {
    /// The card's entry identifier, never the member's DID.
    pub entry_id: String,
    /// `member` (`card/update`) or `admin` (`card/assert`).
    pub by: String,
    /// The fields whose value or visibility the write named.
    pub fields: Vec<String>,
    /// The card's revision after the write.
    pub revision: u64,
}

/// Payload for [`AuditEvent::DirectoryCardPublication`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryCardPublicationData {
    /// The card's entry identifier, never the member's DID.
    pub entry_id: String,
    /// `published`, or `withdrawn`.
    pub change: String,
    /// Why a card was withdrawn: `member`, `consent`, `stale` or `departure`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The digest of the card published or withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_digest: Option<String>,
    /// The `id` of the member's signed `card/publish` document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_id: Option<String>,
}

/// Payload for [`AuditEvent::DirectoryImageStored`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryImageStoredData {
    /// Lowercase hex SHA-256 of the stored, re-encoded bytes.
    pub sha256: String,
    /// `member` or `admin`: whose card may take it up.
    pub owner: String,
}

/// Payload for [`AuditEvent::DirectoryNoteAccessed`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryNoteAccessData {
    /// The member's entry identifier, never their DID.
    pub entry_id: String,
    /// `append` or `list`.
    pub access: String,
    /// The note written, for an append.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
    /// The note an append redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacts: Option<String>,
    /// How many notes a read returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

/// Payload for [`AuditEvent::GroupChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupChangedData {
    pub group_id: String,
    /// `created`, `updated` or `deleted`.
    pub change: String,
    /// The settings an update named, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::BadgeChanged`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BadgeChangedData {
    pub badge_id: String,
    /// The award the change concerns, by identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub award_id: Option<String>,
    /// The member the change concerns, by directory entry — never a DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    /// `created`, `updated`, `retired`, `promoted`, `settingsChanged`, `offered`,
    /// `accepted`, `declined`, `withdrawn`, `expired`, `revoked`, `kudosGiven`, `hidden`,
    /// `shown`, `arranged` or `imageUploaded`.
    pub change: String,
    /// The settings a change named, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// The badge group behind a community badge, where the change made or removed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
}

/// Payload for [`AuditEvent::EventChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EventChangedData {
    /// The event the change concerns; absent for a calendar's own change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// The calendar, where the change is a calendar's or an event was created in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar_id: Option<String>,
    /// The registration the change concerns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_id: Option<String>,
    /// The member the change concerns — the registrant or the host — by directory entry,
    /// never a DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    /// `calendarCreated`, `calendarUpdated`, `created`, `updated`, `published`,
    /// `cancelled`, `deleted`, `registered`, `registrationChanged`, `withdrawn`,
    /// `approved`, `declined`, `removed`, `promoted`, `hostAppointed`, `hostRemoved`,
    /// `hostWithdrawn`, `reported`, `invited`, `linkCreated`, `linkRevoked`, `announced`,
    /// `attachmentAdded`, `attachmentRemoved`, `optInRoomEntered` or `optInRoomLeft` (the last
    /// two by attachment only, never naming who entered).
    pub change: String,
    /// The settings an update named, by name; a registration's new status.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Payload for [`AuditEvent::BoardChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BoardChangedData {
    pub board_id: String,
    /// The idea the change concerns, by identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idea_id: Option<String>,
    /// The note the change concerns, by identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
    /// `created`, `updated`, `closed`, `archived`, `ideaAccepted`, `ideaDeclined`,
    /// `ideaMerged`, `ideaReopened`, `ideaSelected`, `ideaNotSelected`, `noteHidden`,
    /// `noteShown`, `facilitatorAppointed`, `facilitatorRemoved` or `facilitatorWithdrawn` (each
    /// with the facilitator's `entry:<entryId>` in `fields`, never a DID); or, for a post on an
    /// anonymous event's board, `anonymousIdeaProposed`, `anonymousNoteAdded`,
    /// `anonymousIdeaWithdrawn` or `anonymousNoteWithdrawn` — by post alone, never a tag or a
    /// member (VTI-EVT-252).
    pub change: String,
    /// The election an accepted idea was put to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election_id: Option<String>,
    /// The settings an update named, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// A facilitator deciding their own idea because no other facilitator existed
    /// (VTI-BRD-013).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_idea: bool,
}

/// Payload for [`AuditEvent::GroupMembershipChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupMembershipChangedData {
    pub group_id: String,
    /// The member's entry identifier, never their DID.
    pub entry_id: String,
    /// `added`, `joined`, `requested`, `approved`, `declined`, `withdrawn`,
    /// `removed` or `left`.
    pub change: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::GroupGrantsChanged`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupGrantsChangedData {
    pub group_id: String,
    pub binding_id: String,
    /// The member's entry identifier, never their DID.
    pub entry_id: String,
    /// Capabilities written, as `cap[@resource]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    /// Capabilities withdrawn, as `cap[@resource]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
}

/// Payload for [`AuditEvent::DirectoryExported`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryExportedData {
    /// `notes` (one member's notes) or `directory` (every member's card).
    pub what: String,
    /// The member whose notes were exported, by entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    /// Why, as the exporter stated it.
    pub reason: String,
    /// How many notes or cards left.
    pub count: usize,
}

/// Payload for [`AuditEvent::CommunityRequestedAttributesUpdated`].
///
/// Claim types only — what the community now asks for, never anything an
/// applicant answered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityRequestedAttributesUpdatedData {
    /// Types asked for now and not before.
    pub added: Vec<String>,
    /// Types asked for before and not now.
    pub removed: Vec<String>,
}

/// Payload for [`AuditEvent::CommunityJoinDiscoveryUpdated`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CommunityJoinDiscoveryUpdatedData {
    /// What it was set to: whether an unidentified caller is answered.
    pub public: bool,
}

/// Payload for [`AuditEvent::EndorsementTypeRegistered`].
/// Phase 4 M4.8.1 (D4 review).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EndorsementTypeRegisteredData {
    /// The newly-registered type URI. Operators use this on
    /// the issuance path's `body.type` field.
    pub type_uri: String,
    /// Optional human-readable description supplied at
    /// registration time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Payload for [`AuditEvent::EndorsementTypeDeleted`]. Phase 4
/// M4.8.1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EndorsementTypeDeletedData {
    pub type_uri: String,
    /// Count of live endorsements of this type at deletion. Deletion
    /// is refused while any exist, so this is `0` on success — recorded
    /// so the audit trail documents that the no-orphans precondition
    /// held. `default` keeps pre-enrichment rows parseable.
    #[serde(default)]
    pub live_endorsements_at_delete: u32,
}

/// Payload for [`AuditEvent::WebsiteFileWritten`]. Phase 5 M5.5.2.
/// Records enough material to audit the deploy without persisting
/// the file body itself — the SHA-256 + size pin what was written.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteFileWrittenData {
    /// Path **relative to** `website.root_dir`, NFC-normalised
    /// and free of `..` segments.
    pub path: String,
    /// File size in bytes (post-write).
    pub size_bytes: u64,
    /// SHA-256 of the written content, hex-encoded. Doubles as
    /// the ETag value the response returns to the caller.
    pub sha256: String,
}

/// Payload for [`AuditEvent::WebsiteFileDeleted`]. Phase 5 M5.5.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteFileDeletedData {
    /// Path **relative to** `website.root_dir`, NFC-normalised.
    pub path: String,
}

/// Payload for [`AuditEvent::WebsiteBundleDeployed`]. Phase 5
/// M5.5.3. Live + managed modes share this variant; the
/// `target_generation` + `pruned_generations` fields are populated
/// in managed mode and zero in live mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteBundleDeployedData {
    /// SHA-256 of the uploaded tar.gz, hex-encoded.
    pub bundle_sha256: String,
    /// Size of the uploaded tar.gz, in bytes.
    pub bundle_size_bytes: u64,
    /// `"live"` or `"managed"` (matches
    /// `website.deploy_mode`).
    pub deploy_mode: String,
    /// New generation number in managed mode; `0` in live mode.
    pub target_generation: u32,
    /// Number of old generations pruned to honour
    /// `managed_generations_keep` (managed mode only; `0` in
    /// live mode).
    pub pruned_generations: u32,
}

/// Payload for [`AuditEvent::WebsiteGenerationRolledBack`]. Phase
/// 5 M5.5.4. Managed mode only — the symlink swap is the audit
/// surface.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteGenerationRolledBackData {
    /// Generation `current` pointed at before the rollback.
    pub from_generation: u32,
    /// Generation `current` now points at.
    pub to_generation: u32,
}

/// Payload for [`AuditEvent::AdminUiServed`]. Phase 5 M5.7.2.
/// Captures enough material that an operator who suspects an
/// admin UX compromise can pin the exact bytes that were baked
/// into the running daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminUiServedData {
    /// SHA-256 of the baked `index.html` (hex-encoded). Doubles
    /// as the `version` field of `GET /admin/build-info.json`.
    pub index_sha256: String,
    /// Number of files baked into the binary (informational —
    /// surfaces accidental directory bloat).
    pub file_count: u32,
    /// `"embedded"` or `"directory"`. Embedded serves the baked SPA;
    /// directory serves the operator's console from `admin_ui.dir` (the
    /// hash is of its `index.html` at boot). `"external"` appears only on
    /// rows written before that mode was retired.
    pub mode: String,
    /// Daemon build version (`CARGO_PKG_VERSION`) that served this
    /// SPA, so the running admin-UI build correlates with a specific
    /// release. `None` on pre-enrichment rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
}

/// Payload for [`AuditEvent::RegistryStatusChanged`]. Phase 3
/// M3.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryStatusChangedData {
    /// Status before the flip — `"active"` or `"degraded"`.
    pub from: String,
    /// Status after the flip.
    pub to: String,
    /// Optional reason — error string from the last health
    /// probe when flipping to `degraded`, or a short
    /// confirmation message when flipping back to `active`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Payload for [`AuditEvent::DidRotated`]. Phase 2 M2.15.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DidRotatedData {
    pub old_did: String,
    pub new_did: String,
    /// DID method of the new DID — `"did:key"` /
    /// `"did:webvh"`. Spec §10.5 keeps the two paths
    /// cryptographically distinct so SIEM rules can target
    /// each.
    pub method: String,
    /// New VMC id minted in the same transaction (status-list
    /// slot reused). `None` if issuance was skipped (e.g.
    /// daemon misconfiguration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmc_id: Option<String>,
    /// New role credential (VAC) id minted in the same transaction.
    /// `roleVecId` on rows written before role credentials became VACs.
    #[serde(default, alias = "roleVecId", skip_serializing_if = "Option::is_none")]
    pub role_vac_id: Option<String>,
    /// Role the rotating member held before the rotation, carried
    /// across unchanged. Lets a reviewer see the privilege level a
    /// rotated key inherits. `None` on pre-enrichment rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_role: Option<String>,
    /// Why the member rotated, as declared when they requested the
    /// rotation challenge. `None` on pre-enrichment rows and whenever
    /// the member declined to say.
    ///
    /// **Self-asserted, not proven.** The rotation signatures cover
    /// `{rotationId, oldDid, newDid, expiresAt}` and nothing else, so
    /// this value is the member's own claim about their motive. It is
    /// bound to the authenticated session that opened the ceremony and
    /// cannot be altered by whoever submits the finish request, but a
    /// member who lies about *why* they rotated will be recorded
    /// faithfully lying. Treat it as intent, never as evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_reason: Option<DidRotationReason>,
}

/// Why a member rotated their DID, as declared at challenge time.
///
/// Separate from [`RotationReason`], which describes
/// *audit-HMAC-key* rotation: that enum serializes PascalCase, is
/// already persisted in `audit_key:` rows (so it cannot be re-cased),
/// and its variants (`Initial`, `Routine` meaning "the background task
/// fired") carry no sensible reading in this domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DidRotationReason {
    /// Routine hygiene — scheduled or self-directed key refresh, no
    /// suspected compromise.
    Routine,
    /// The old key is believed exposed. The security-relevant value:
    /// a SIEM rule keying on this should escalate, and everything the
    /// old DID did before the rotation is suspect.
    Compromise,
    /// The device holding the old key was lost, destroyed, or
    /// replaced. Distinct from `Compromise` — no exposure claimed.
    DeviceLoss,
    /// Moving between DID methods or hosts (e.g. `did:key` →
    /// `did:webvh`), the identity being otherwise unchanged.
    Migration,
    /// The member gave no reason.
    Unspecified,
}

/// Payload for [`AuditEvent::PolicyActivated`].
///
/// Records the active-pointer flip for a purpose. `previous_policy_id`
/// is `None` when the purpose had no prior active row (first
/// activation for that purpose) — that case is itself audit-worthy
/// and distinct from "activated a successor". Carries the new
/// revision's hash so consumers don't have to cross-reference the
/// `PolicyUploaded` event to know what bytecode is now live.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyActivatedData {
    pub policy_id: String,
    pub purpose: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn round_trip(event: &AuditEvent) {
        let s = serde_json::to_string(event).unwrap();
        let back: AuditEvent = serde_json::from_str(&s).unwrap();
        assert_eq!(&back, event);
    }

    fn wire_value(event: &AuditEvent) -> Value {
        serde_json::to_value(event).unwrap()
    }

    // ──────────── tag + content shape ────────────

    #[test]
    fn community_installed_tagged_wire_shape() {
        let e = AuditEvent::CommunityInstalled(CommunityInstalledData {
            community_did: "did:webvh:example.com:abc".into(),
            install_token_jti: "jti-1".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "CommunityInstalled");
        assert_eq!(v["data"]["communityDid"], "did:webvh:example.com:abc");
        assert_eq!(v["data"]["installTokenJti"], "jti-1");
        round_trip(&e);
    }

    /// Every event that carries an instant, as chrono's serde wrote it (`Z`,
    /// with none, 3, 6 or 9 fractional digits): it reads back as the instant
    /// it names and re-serializes byte for byte, so a hash-chained row stored
    /// before the move off chrono still verifies.
    #[test]
    fn instants_keep_the_form_chrono_stored() {
        let rows = [
            r#"{"type":"GitNsBreakGlass","data":{"event":"breakGlass","namespace":"ns_1","resource":"github.com/acme/widgets","right":"git.repo.own","breakGlassAt":"2026-05-12T00:00:00.123456Z","justification":"owners unreachable","effectiveAt":"2026-05-13T00:00:00Z","notified":2}}"#,
            r#"{"type":"EmergencyBootstrapInvoked","data":{"operatorHostname":"ops-01","invokedAt":"2026-05-12T00:00:00Z"}}"#,
            r#"{"type":"AuthSteppedUp","data":{"sessionId":"s","credentialId":"c","acr":"phr","expiresAt":"2026-05-12T00:05:00.250Z"}}"#,
            r#"{"type":"OperationStepUpRecorded","data":{"task":"t","boundTo":"b","credentialId":"c","expiresAt":"2026-05-12T00:05:00.123456789Z"}}"#,
            r#"{"type":"AclBreakGlassWritten","data":{"command":"acl","action":"grant","did":"did:key:z","operatorHostname":"ops-01","invokedAt":"2026-05-12T00:00:00Z"}}"#,
            r#"{"type":"StepUpApproverChanged","data":{"stage":"invited","subject":"did:key:z","expiresAt":"2026-05-19T00:00:00Z"}}"#,
            r#"{"type":"OperationStepUpApproved","data":{"task":"t","boundTo":"b","evidenceKind":"statement","approverDid":"did:key:z","expiresAt":"2026-05-12T00:05:00Z"}}"#,
            r#"{"type":"StepUpPasskeyChanged","data":{"stage":"invited","subject":"did:key:z","expiresAt":"2026-05-19T00:00:00.500Z"}}"#,
        ];
        for row in rows {
            let event: AuditEvent = serde_json::from_str(row).expect(row);
            let again = serde_json::to_string(&event).unwrap();
            assert_eq!(again, row, "{row}");
        }

        let AuditEvent::GitNsBreakGlass(d) = serde_json::from_str(rows[0]).unwrap() else {
            panic!("row 0 is a break-glass");
        };
        assert_eq!(
            d.break_glass_at,
            std::time::UNIX_EPOCH + std::time::Duration::new(1_778_544_000, 123_456_000)
        );
        // A missing optional instant stays missing, never `null`.
        let e = AuditEvent::StepUpPasskeyChanged(StepUpPasskeyData {
            stage: "enrolled".into(),
            subject: "did:key:z".into(),
            invited_by: None,
            credential_id: None,
            expires_at: None,
        });
        assert!(!serde_json::to_string(&e).unwrap().contains("expiresAt"));
    }

    #[test]
    fn emergency_bootstrap_tagged_wire_shape() {
        let invoked_at = affinidi_time::parse_rfc3339("2026-05-12T00:00:00Z").unwrap();
        let e = AuditEvent::EmergencyBootstrapInvoked(EmergencyBootstrapData {
            operator_hostname: "ops-01.example.com".into(),
            invoked_at,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "EmergencyBootstrapInvoked");
        assert_eq!(v["data"]["operatorHostname"], "ops-01.example.com");
        round_trip(&e);
    }

    #[test]
    fn git_ns_break_glass_is_critical_and_round_trips() {
        let e = AuditEvent::GitNsBreakGlass(GitNsBreakGlassData {
            event: "breakGlass".into(),
            namespace: "ns_1".into(),
            resource: "github.com/acme/widgets".into(),
            right: "git.repo.own".into(),
            break_glass_at: affinidi_time::now(),
            justification: "owners unreachable".into(),
            statement: None,
            effective_at: None,
            entitlement: Some("grantAuthority".into()),
            step_up: Some(StepUpEvidence {
                kind: "webauthn".into(),
                credential_id: "c0ffee".into(),
                bound_to: "zBound".into(),
            }),
            policy_version: Some(1),
            notified: 2,
            undeliverable: vec![],
        });
        round_trip(&e);
        assert_eq!(e.variant_name(), "GitNsBreakGlass");
        assert_eq!(wire_value(&e)["type"], "GitNsBreakGlass");
        assert_eq!(e.severity(), AuditSeverity::Critical);
        assert!(AuditSeverity::Critical > AuditSeverity::Info);
    }

    #[test]
    fn vti_apv_019_an_unopposed_authority_reduction_is_critical_and_round_trips() {
        let e = AuditEvent::AuthorityReducedUnopposed(AuthorityReducedUnopposedData {
            task: "https://trusttasks.org/spec/acl/revoke/0.2".into(),
            prior_role: "admin".into(),
            prior_scopes: vec![],
        });
        round_trip(&e);
        assert_eq!(e.variant_name(), "AuthorityReducedUnopposed");
        assert_eq!(wire_value(&e)["type"], "AuthorityReducedUnopposed");
        assert_eq!(wire_value(&e)["data"]["priorRole"], "admin");
        assert_eq!(e.severity(), AuditSeverity::Critical);
    }

    #[test]
    fn vti_apv_022_single_admin_mode_rows_are_critical_and_round_trip() {
        let e = AuditEvent::SingleAdminMode(SingleAdminModeData {
            event: "consentWaived".into(),
            requirement: Some("VTI-APV-018".into()),
            task: Some("https://trusttasks.org/spec/acl/grant/0.2".into()),
            digest: Some("zQm".into()),
            kind: Some("acl.grant.authority".into()),
            ..Default::default()
        });
        round_trip(&e);
        assert_eq!(e.variant_name(), "SingleAdminMode");
        assert_eq!(wire_value(&e)["type"], "SingleAdminMode");
        assert_eq!(wire_value(&e)["data"]["event"], "consentWaived");
        assert_eq!(e.severity(), AuditSeverity::Critical);
        let boot = AuditEvent::SingleAdminMode(SingleAdminModeData {
            event: "inEffect".into(),
            ..Default::default()
        });
        round_trip(&boot);
        assert!(wire_value(&boot)["data"].get("task").is_none());
        assert!(wire_value(&boot)["data"].get("right").is_none());
        assert_eq!(boot.severity(), AuditSeverity::Critical);
        let self_grant = AuditEvent::SingleAdminMode(SingleAdminModeData {
            event: "selfGrantWaived".into(),
            requirement: Some("git-ns/right/grant/0.5#rule-7".into()),
            task: Some("https://trusttasks.org/spec/git-ns/repo/adopt/0.4".into()),
            digest: Some("zQm".into()),
            kind: Some("repo.adopt".into()),
            right: Some("git.repo.own".into()),
            resource: Some("github.com/acme/widgets".into()),
        });
        round_trip(&self_grant);
        assert_eq!(wire_value(&self_grant)["data"]["right"], "git.repo.own");
        assert_eq!(
            wire_value(&self_grant)["data"]["resource"],
            "github.com/acme/widgets"
        );
        assert_eq!(self_grant.severity(), AuditSeverity::Critical);
    }

    #[test]
    fn admin_passkey_registered_round_trip() {
        let e = AuditEvent::AdminPasskeyRegistered(AdminPasskeyData {
            credential_id_hex: "deadbeef".into(),
            label: "MacBook Air Touch ID".into(),
            transports: vec!["internal".into(), "hybrid".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "AdminPasskeyRegistered");
        assert_eq!(v["data"]["credentialIdHex"], "deadbeef");
        assert_eq!(v["data"]["transports"][0], "internal");
        round_trip(&e);
    }

    #[test]
    fn admin_passkey_revoked_round_trip() {
        let e = AuditEvent::AdminPasskeyRevoked(AdminPasskeyData {
            credential_id_hex: "feedface".into(),
            label: "iPhone Face ID".into(),
            transports: vec!["hybrid".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "AdminPasskeyRevoked");
        round_trip(&e);
    }

    #[test]
    fn config_changed_round_trip() {
        let e = AuditEvent::ConfigChanged(ConfigChangedData {
            changes: vec![ConfigChange {
                key: "log.level".into(),
                old_value: Some(json!("info")),
                new_value: json!("debug"),
                source_before: ConfigSource::Toml,
            }],
            requires_restart: false,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "ConfigChanged");
        assert_eq!(v["data"]["changes"][0]["key"], "log.level");
        assert_eq!(v["data"]["changes"][0]["newValue"], "debug");
        assert_eq!(v["data"]["changes"][0]["sourceBefore"], "toml");
        round_trip(&e);
    }

    #[test]
    fn config_reloaded_round_trip() {
        let e = AuditEvent::ConfigReloaded(ConfigReloadedData {
            keys_reloaded: vec!["log.level".into(), "audit.retention.config_changed".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "ConfigReloaded");
        assert_eq!(
            v["data"]["keysReloaded"][1],
            "audit.retention.config_changed"
        );
        round_trip(&e);
    }

    #[test]
    fn restart_requested_round_trip() {
        let e = AuditEvent::RestartRequested(RestartRequestedData {
            drain_timeout_seconds: 30,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "RestartRequested");
        assert_eq!(v["data"]["drainTimeoutSeconds"], 30);
        round_trip(&e);
    }

    #[test]
    fn community_profile_updated_round_trip() {
        let e = AuditEvent::CommunityProfileUpdated(CommunityProfileUpdatedData {
            fields_changed: vec!["name".into(), "logo_url".into()],
            changes: vec![FieldChange {
                field: "name".into(),
                old: Some(json!("Old Name")),
                new: Some(json!("New Name")),
            }],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "CommunityProfileUpdated");
        assert_eq!(v["data"]["fieldsChanged"][0], "name");
        assert_eq!(v["data"]["changes"][0]["field"], "name");
        assert_eq!(v["data"]["changes"][0]["new"], "New Name");
        round_trip(&e);
    }

    #[test]
    fn audit_key_rotated_round_trip() {
        let e = AuditEvent::AuditKeyRotated(AuditKeyRotatedData {
            previous_key_id: "11111111-1111-1111-1111-111111111111".into(),
            new_key_id: "22222222-2222-2222-2222-222222222222".into(),
            rotation_reason: RotationReason::Rtbf,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "AuditKeyRotated");
        assert_eq!(v["data"]["rotationReason"], "Rtbf");
        round_trip(&e);
    }

    // ──────────── ConfigChange::redact_if ────────────

    #[test]
    fn redact_if_masks_sensitive_keys() {
        let mut change = ConfigChange {
            key: "server.tls.cert_path".into(),
            old_value: Some(json!("/etc/old.pem")),
            new_value: json!("/etc/new.pem"),
            source_before: ConfigSource::Db,
        };
        let redacted = change.redact_if(|k| k.starts_with("server.tls."));
        assert!(redacted);
        assert_eq!(change.old_value, Some(json!(REDACTED_MARKER)));
        assert_eq!(change.new_value, json!(REDACTED_MARKER));
        // Key + source survive — redaction is value-only.
        assert_eq!(change.key, "server.tls.cert_path");
        assert_eq!(change.source_before, ConfigSource::Db);
    }

    #[test]
    fn redact_if_leaves_non_sensitive_keys_untouched() {
        let mut change = ConfigChange {
            key: "log.level".into(),
            old_value: Some(json!("info")),
            new_value: json!("debug"),
            source_before: ConfigSource::Toml,
        };
        let original = change.clone();
        let redacted = change.redact_if(|k| k.starts_with("server.tls."));
        assert!(!redacted);
        assert_eq!(change, original);
    }

    #[test]
    fn redact_if_handles_unset_old_value() {
        let mut change = ConfigChange {
            key: "server.tls.key_path".into(),
            old_value: None,
            new_value: json!("/etc/new.key"),
            source_before: ConfigSource::Default,
        };
        change.redact_if(|k| k.starts_with("server.tls."));
        // Even when the previous value was unset, redaction inserts a
        // <redacted> marker so the audit record can't be distinguished
        // from "previously empty, now empty" — preserves the
        // sensitivity boundary.
        assert_eq!(change.old_value, Some(json!(REDACTED_MARKER)));
    }

    // ──────────── Variant catalog snapshot ────────────
    //
    // Pins the wire-discriminator strings. Renaming a variant
    // breaks SIEM ingestion and webhook consumers; this test makes
    // such a change visible in review.

    #[test]
    fn policy_uploaded_round_trip() {
        let e = AuditEvent::PolicyUploaded(PolicyUploadedData {
            policy_id: "11111111-1111-1111-1111-111111111111".into(),
            purpose: "join".into(),
            sha256: "abc123".into(),
            version: 4,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "PolicyUploaded");
        assert_eq!(
            v["data"]["policyId"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(v["data"]["purpose"], "join");
        assert_eq!(v["data"]["sha256"], "abc123");
        assert_eq!(v["data"]["version"], 4);
        round_trip(&e);
    }

    #[test]
    fn policy_activated_round_trip_with_predecessor() {
        let e = AuditEvent::PolicyActivated(PolicyActivatedData {
            policy_id: "22222222-2222-2222-2222-222222222222".into(),
            purpose: "removal".into(),
            sha256: "deadbeef".into(),
            previous_policy_id: Some("11111111-1111-1111-1111-111111111111".into()),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "PolicyActivated");
        assert_eq!(
            v["data"]["previousPolicyId"],
            "11111111-1111-1111-1111-111111111111"
        );
        round_trip(&e);
    }

    #[test]
    fn policy_activated_omits_predecessor_when_none() {
        // First activation for a purpose has no predecessor — verify
        // the field is omitted on the wire (Option skip), not
        // serialised as `null`. SIEM filters key on field presence.
        let e = AuditEvent::PolicyActivated(PolicyActivatedData {
            policy_id: "22222222-2222-2222-2222-222222222222".into(),
            purpose: "personhood".into(),
            sha256: "cafe".into(),
            previous_policy_id: None,
        });
        let v = wire_value(&e);
        assert!(
            v["data"].get("previousPolicyId").is_none(),
            "previousPolicyId should be omitted, got {v}"
        );
        round_trip(&e);
    }

    #[test]
    fn vmc_issued_round_trip() {
        let e = AuditEvent::VmcIssued(CredentialIssuedData {
            credential_id: "urn:uuid:11111111-1111-1111-1111-111111111111".into(),
            credential_type: "MembershipCredential".into(),
            valid_from: "2026-05-12T00:00:00Z".into(),
            valid_until: "2026-06-11T00:00:00Z".into(),
            status_list_index: Some(42),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VmcIssued");
        assert_eq!(v["data"]["credentialType"], "MembershipCredential");
        assert_eq!(v["data"]["statusListIndex"], 42);
        round_trip(&e);
    }

    #[test]
    fn vec_issued_round_trip_omits_status_list_index_when_none() {
        let e = AuditEvent::VecIssued(CredentialIssuedData {
            credential_id: "urn:uuid:22222222-2222-2222-2222-222222222222".into(),
            credential_type: "AuthorityCredential".into(),
            valid_from: "2026-05-12T00:00:00Z".into(),
            valid_until: "2026-06-11T00:00:00Z".into(),
            status_list_index: None,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VecIssued");
        assert!(
            v["data"].get("statusListIndex").is_none(),
            "statusListIndex should be omitted when None, got {v}"
        );
        round_trip(&e);
    }

    #[test]
    fn membership_renewed_round_trip() {
        let e = AuditEvent::MembershipRenewed(MembershipRenewedData {
            vmc_id: "urn:uuid:vmc-1".into(),
            role_vac_id: "urn:uuid:vac-1".into(),
            personhood_changed: true,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "MembershipRenewed");
        assert_eq!(v["data"]["personhoodChanged"], true);
        round_trip(&e);
    }

    #[test]
    fn status_list_flipped_round_trip() {
        let e = AuditEvent::StatusListFlipped(StatusListFlippedData {
            purpose: "revocation".into(),
            index: 7,
            revoked: true,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "StatusListFlipped");
        assert_eq!(v["data"]["purpose"], "revocation");
        assert_eq!(v["data"]["index"], 7);
        assert_eq!(v["data"]["revoked"], true);
        round_trip(&e);
    }

    #[test]
    fn did_rotated_round_trip_with_credential_ids() {
        let e = AuditEvent::DidRotated(DidRotatedData {
            old_did: "did:key:zOld".into(),
            new_did: "did:key:zNew".into(),
            method: "did:key".into(),
            vmc_id: Some("urn:uuid:vmc-2".into()),
            role_vac_id: Some("urn:uuid:vac-2".into()),
            prior_role: Some("member".into()),
            rotation_reason: Some(DidRotationReason::Compromise),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "DidRotated");
        assert_eq!(v["data"]["method"], "did:key");
        assert_eq!(v["data"]["oldDid"], "did:key:zOld");
        assert_eq!(v["data"]["newDid"], "did:key:zNew");
        assert_eq!(v["data"]["vmcId"], "urn:uuid:vmc-2");
        round_trip(&e);
    }

    #[test]
    fn did_rotated_omits_credential_ids_when_none() {
        let e = AuditEvent::DidRotated(DidRotatedData {
            old_did: "did:key:zOld".into(),
            new_did: "did:key:zNew".into(),
            method: "did:key".into(),
            vmc_id: None,
            role_vac_id: None,
            prior_role: None,
            rotation_reason: None,
        });
        let v = wire_value(&e);
        assert!(v["data"].get("vmcId").is_none());
        assert!(v["data"].get("roleVacId").is_none());
        round_trip(&e);
    }

    #[test]
    fn registry_sync_succeeded_round_trip() {
        let e = AuditEvent::RegistrySyncSucceeded(RegistrySyncOutcomeData {
            job_id: "11111111-1111-1111-1111-111111111111".into(),
            kind: "publishMember".into(),
            attempts: 1,
            last_error: None,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "RegistrySyncSucceeded");
        assert_eq!(v["data"]["kind"], "publishMember");
        assert_eq!(v["data"]["attempts"], 1);
        assert!(
            v["data"].get("lastError").is_none(),
            "lastError should be omitted on success: {v}"
        );
        round_trip(&e);
    }

    #[test]
    fn registry_sync_failed_round_trip_carries_last_error() {
        let e = AuditEvent::RegistrySyncFailed(RegistrySyncOutcomeData {
            job_id: "22222222-2222-2222-2222-222222222222".into(),
            kind: "deleteMember".into(),
            attempts: 17,
            last_error: Some("permanent: bad input".into()),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "RegistrySyncFailed");
        assert_eq!(v["data"]["attempts"], 17);
        assert_eq!(v["data"]["lastError"], "permanent: bad input");
        round_trip(&e);
    }

    #[test]
    fn registry_status_changed_round_trip() {
        let e = AuditEvent::RegistryStatusChanged(RegistryStatusChangedData {
            from: "active".into(),
            to: "degraded".into(),
            reason: Some("connection refused".into()),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "RegistryStatusChanged");
        assert_eq!(v["data"]["from"], "active");
        assert_eq!(v["data"]["to"], "degraded");
        assert_eq!(v["data"]["reason"], "connection refused");
        round_trip(&e);
    }

    #[test]
    fn registry_status_changed_omits_reason_when_none() {
        let e = AuditEvent::RegistryStatusChanged(RegistryStatusChangedData {
            from: "degraded".into(),
            to: "active".into(),
            reason: None,
        });
        let v = wire_value(&e);
        assert!(
            v["data"].get("reason").is_none(),
            "reason should be omitted when None, got {v}"
        );
        round_trip(&e);
    }

    #[test]
    fn registry_record_policy_override_round_trip() {
        let e = AuditEvent::RegistryRecordPolicyOverride(RegistryRecordPolicyOverrideData {
            reason: "rtbf".into(),
            attempted_disposition: "tombstone".into(),
            effective_disposition: "purge".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "RegistryRecordPolicyOverride");
        assert_eq!(v["data"]["reason"], "rtbf");
        assert_eq!(v["data"]["attemptedDisposition"], "tombstone");
        assert_eq!(v["data"]["effectiveDisposition"], "purge");
        round_trip(&e);
    }

    #[test]
    fn cross_community_session_minted_round_trip() {
        let e = AuditEvent::CrossCommunitySessionMinted(CrossCommunitySessionMintedData {
            outcome: "minted".into(),
            foreign_issuer_did: "did:webvh:peer.example.com:abc".into(),
            foreign_role: Some("moderator".into()),
            mapped_role: Some("monitor".into()),
            ttl_seconds: Some(900),
            reason: None,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "CrossCommunitySessionMinted");
        assert_eq!(v["data"]["outcome"], "minted");
        assert_eq!(
            v["data"]["foreignIssuerDid"],
            "did:webvh:peer.example.com:abc"
        );
        assert_eq!(v["data"]["foreignRole"], "moderator");
        assert_eq!(v["data"]["mappedRole"], "monitor");
        assert_eq!(v["data"]["ttlSeconds"], 900);
        assert!(
            v["data"].get("reason").is_none(),
            "reason should be omitted on minted: {v}"
        );
        round_trip(&e);
    }

    #[test]
    fn cross_community_session_minted_denied_carries_reason() {
        let e = AuditEvent::CrossCommunitySessionMinted(CrossCommunitySessionMintedData {
            outcome: "denied".into(),
            foreign_issuer_did: "did:webvh:peer.example.com:abc".into(),
            foreign_role: Some("admin".into()),
            mapped_role: None,
            ttl_seconds: None,
            reason: Some("issuer-not-recognised".into()),
        });
        let v = wire_value(&e);
        assert_eq!(v["data"]["outcome"], "denied");
        assert_eq!(v["data"]["reason"], "issuer-not-recognised");
        assert!(v["data"].get("mappedRole").is_none());
        assert!(v["data"].get("ttlSeconds").is_none());
        round_trip(&e);
    }

    // ─── Phase 4 round-trip coverage ───────────────────

    #[test]
    fn vrc_published_round_trip() {
        let e = AuditEvent::VrcPublished(VrcPublishedData {
            vrc_id: "11111111-1111-1111-1111-111111111111".into(),
            subject_did: Some("did:key:zSubject".into()),
            edge_type: "endorses".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VrcPublished");
        assert_eq!(v["data"]["vrcId"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(v["data"]["subjectDid"], "did:key:zSubject");
        assert_eq!(v["data"]["edgeType"], "endorses");
        round_trip(&e);
    }

    #[test]
    fn vrc_published_omits_subject_did_when_none() {
        let e = AuditEvent::VrcPublished(VrcPublishedData {
            vrc_id: "id".into(),
            subject_did: None,
            edge_type: "reports-to".into(),
        });
        let v = wire_value(&e);
        assert!(v["data"].get("subjectDid").is_none());
        round_trip(&e);
    }

    #[test]
    fn vrc_revoked_round_trip() {
        let e = AuditEvent::VrcRevoked(VrcRevokedData {
            vrc_id: "id".into(),
            revoked_by: "issuer".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VrcRevoked");
        assert_eq!(v["data"]["revokedBy"], "issuer");
        round_trip(&e);
    }

    /// #1079. The two verbs the graph had no vocabulary for. Asserted on the
    /// wire shape because the field names are what an operator's log query and
    /// the admin UI's label map both key on — a silent rename here is a
    /// silently unlabelled event, not a compile error.
    #[test]
    fn vrc_suspend_and_restore_share_one_payload_shape() {
        for (e, expected) in [
            (
                AuditEvent::VrcSuspended(VrcLifecycleData {
                    vrc_id: "id".into(),
                    recorded_by: "issuer".into(),
                    reason: Some("under moderation".into()),
                }),
                "VrcSuspended",
            ),
            (
                AuditEvent::VrcRestored(VrcLifecycleData {
                    vrc_id: "id".into(),
                    recorded_by: "admin".into(),
                    reason: None,
                }),
                "VrcRestored",
            ),
        ] {
            let v = wire_value(&e);
            assert_eq!(v["type"], expected);
            assert_eq!(v["data"]["vrcId"], "id");
            assert!(v["data"]["recordedBy"].is_string());
            round_trip(&e);
        }

        // An omitted reason stays omitted rather than becoming `null` — the
        // trail should not suggest a reason was recorded when none was.
        let none = wire_value(&AuditEvent::VrcRestored(VrcLifecycleData {
            vrc_id: "id".into(),
            recorded_by: "admin".into(),
            reason: None,
        }));
        assert!(none["data"].get("reason").is_none());
    }

    /// Supersession names the displacing credential by digest, not by row id,
    /// so the record still means something to a reader who holds the
    /// credential but not this service's storage.
    #[test]
    fn vrc_superseded_names_the_displacing_credential_by_digest() {
        let e = AuditEvent::VrcSuperseded(VrcSupersededData {
            vrc_id: "old".into(),
            superseded_by_digest_multibase: "zQmNew".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VrcSuperseded");
        assert_eq!(v["data"]["supersededByDigestMultibase"], "zQmNew");
        round_trip(&e);
    }

    #[test]
    fn vpc_attach_and_detach_share_one_payload_shape() {
        for (e, expected) in [
            (
                AuditEvent::VpcAttached(VpcAnnotationData {
                    vrc_id: "id".into(),
                    persona_did: "did:key:zPersona".into(),
                }),
                "VpcAttached",
            ),
            (
                AuditEvent::VpcDetached(VpcAnnotationData {
                    vrc_id: "id".into(),
                    persona_did: "did:key:zPersona".into(),
                }),
                "VpcDetached",
            ),
        ] {
            let v = wire_value(&e);
            assert_eq!(v["type"], expected);
            assert_eq!(v["data"]["vrcId"], "id");
            assert_eq!(v["data"]["personaDid"], "did:key:zPersona");
            round_trip(&e);
        }
    }

    #[test]
    fn personhood_asserted_round_trip() {
        let e = AuditEvent::PersonhoodAsserted(PersonhoodAssertedData {
            vmc_id: "vmc-7".into(),
            asserted_at: "2026-05-14T10:00:00Z".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "PersonhoodAsserted");
        assert_eq!(v["data"]["vmcId"], "vmc-7");
        assert_eq!(v["data"]["assertedAt"], "2026-05-14T10:00:00Z");
        round_trip(&e);
    }

    #[test]
    fn member_credentials_read_round_trip() {
        let e = AuditEvent::MemberCredentialsRead(MemberCredentialsReadData {
            disclosed: vec!["membershipCredential".into(), "memberVmc".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "MemberCredentialsRead");
        assert_eq!(e.variant_name(), "MemberCredentialsRead");
        assert_eq!(
            v["data"]["disclosed"],
            serde_json::json!(["membershipCredential", "memberVmc"])
        );
        round_trip(&e);
    }

    #[test]
    fn personhood_revoked_round_trip() {
        let e = AuditEvent::PersonhoodRevoked(PersonhoodRevokedData {
            vmc_id: Some("vmc-8".into()),
            reason: "admin".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "PersonhoodRevoked");
        assert_eq!(v["data"]["vmcId"], "vmc-8");
        assert_eq!(v["data"]["reason"], "admin");
        round_trip(&e);
    }

    #[test]
    fn personhood_revoked_omits_vmc_id_when_refuse_arm() {
        // `refuse` arm of on_personhood_fail doesn't re-mint
        // a VMC, so vmc_id is None.
        let e = AuditEvent::PersonhoodRevoked(PersonhoodRevokedData {
            vmc_id: None,
            reason: "renewal-policy".into(),
        });
        let v = wire_value(&e);
        assert!(v["data"].get("vmcId").is_none());
        assert_eq!(v["data"]["reason"], "renewal-policy");
        round_trip(&e);
    }

    #[test]
    fn vetter_granted_round_trip() {
        let e = AuditEvent::VetterGranted(VetterGrantedData {
            endorsement_id: "end-1".into(),
            status_list_index: 9,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "VetterGranted");
        assert_eq!(v["data"]["endorsementId"], "end-1");
        assert_eq!(v["data"]["statusListIndex"], 9);
        round_trip(&e);
    }

    /// A re-issue is its own event, carrying the label and which re-issue it
    /// was — never the PCS identifier.
    #[test]
    fn hidden_vetter_reissued_round_trip() {
        let e = AuditEvent::HiddenVetterReissued(HiddenVetterReissuedData {
            label: "vetter/2026-10".into(),
            reissue: 2,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "HiddenVetterReissued");
        assert_eq!(e.variant_name(), "HiddenVetterReissued");
        assert_eq!(v["data"]["label"], "vetter/2026-10");
        assert_eq!(v["data"]["reissue"], 2);
        assert_eq!(v["data"].as_object().unwrap().len(), 2, "{v}");
        round_trip(&e);
    }

    /// A binding reset, a cancelled reset and a re-binding carry labels and a
    /// reason — never a PCS identifier.
    #[test]
    fn hidden_vetter_binding_events_round_trip() {
        let e = AuditEvent::HiddenVetterBindingReset(HiddenVetterBindingResetData {
            reason: "lost the key".into(),
            waiting_on: vec!["vetter/2026-10".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "HiddenVetterBindingReset");
        assert_eq!(e.variant_name(), "HiddenVetterBindingReset");
        assert_eq!(v["data"]["waitingOn"][0], "vetter/2026-10");
        round_trip(&e);

        let e = AuditEvent::HiddenVetterResetCancelled(HiddenVetterResetCancelledData {
            label: "vetter/2026-11".into(),
        });
        assert_eq!(e.variant_name(), "HiddenVetterResetCancelled");
        round_trip(&e);

        let e = AuditEvent::HiddenVetterRebound(HiddenVetterReboundData {
            label: "vetter/2026-12".into(),
            retired_labels: vec!["vetter/2026-10".into()],
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "HiddenVetterRebound");
        assert_eq!(v["data"]["retiredLabels"][0], "vetter/2026-10");
        assert_eq!(v["data"].as_object().unwrap().len(), 2, "{v}");
        round_trip(&e);
    }

    #[test]
    fn vetter_registry_events_round_trip() {
        let events = [
            AuditEvent::VetterAutoGranted(VetterGrantedData {
                endorsement_id: "end-2".into(),
                status_list_index: 3,
            }),
            AuditEvent::VetterProfileUpdated(VetterProfileUpdatedData { listed: true }),
            AuditEvent::VetterProfileDeleted(VetterProfileDeletedData {
                reason: "grantRevoked".into(),
            }),
            AuditEvent::VetterGrantResent(VetterGrantResentData {
                endorsement_id: "end-2".into(),
                credential_id: "urn:uuid:g".into(),
            }),
            AuditEvent::VetterAutoGrantConfigured(VetterAutoGrantConfiguredData {
                enabled: true,
                sweep_minutes: 60,
                validity_seconds: 86_400,
            }),
            AuditEvent::VetterAutoGrantSwept(VetterAutoGrantSweptData {
                granted: 2,
                revoked: 1,
                errors: 0,
            }),
            AuditEvent::CommunityBrandingUpdated(CommunityBrandingUpdatedData {
                fields_changed: vec!["accentColor".into()],
            }),
        ];
        for e in &events {
            round_trip(e);
        }
        let v = wire_value(&events[4]);
        assert_eq!(v["type"], "VetterAutoGrantConfigured");
        assert_eq!(v["data"]["sweepMinutes"], 60);
        assert_eq!(v["data"]["validitySeconds"], 86_400);
        let v = wire_value(&events[6]);
        assert_eq!(v["data"]["fieldsChanged"][0], "accentColor");
    }

    #[test]
    fn custom_endorsement_issued_round_trip() {
        let e = AuditEvent::CustomEndorsementIssued(CustomEndorsementIssuedData {
            endorsement_id: "end-1".into(),
            endorsement_type: "https://example.com/v1/skills/rust".into(),
            status_list_index: 42,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "CustomEndorsementIssued");
        assert_eq!(
            v["data"]["endorsementType"],
            "https://example.com/v1/skills/rust"
        );
        assert_eq!(v["data"]["statusListIndex"], 42);
        round_trip(&e);
    }

    #[test]
    fn custom_endorsement_revoked_round_trip() {
        let e = AuditEvent::CustomEndorsementRevoked(CustomEndorsementRevokedData {
            endorsement_id: "end-1".into(),
            endorsement_type: "https://example.com/v1/skills/rust".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "CustomEndorsementRevoked");
        round_trip(&e);
    }

    #[test]
    fn endorsement_type_registered_round_trip() {
        let e = AuditEvent::EndorsementTypeRegistered(EndorsementTypeRegisteredData {
            type_uri: "https://example.com/v1/skills/rust".into(),
            description: Some("Rust proficiency endorsement".into()),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "EndorsementTypeRegistered");
        assert_eq!(v["data"]["typeUri"], "https://example.com/v1/skills/rust");
        assert_eq!(v["data"]["description"], "Rust proficiency endorsement");
        round_trip(&e);
    }

    #[test]
    fn endorsement_type_registered_omits_description_when_none() {
        let e = AuditEvent::EndorsementTypeRegistered(EndorsementTypeRegisteredData {
            type_uri: "https://example.com/v1/x".into(),
            description: None,
        });
        let v = wire_value(&e);
        assert!(v["data"].get("description").is_none());
        round_trip(&e);
    }

    #[test]
    fn endorsement_type_deleted_round_trip() {
        let e = AuditEvent::EndorsementTypeDeleted(EndorsementTypeDeletedData {
            type_uri: "https://example.com/v1/skills/rust".into(),
            live_endorsements_at_delete: 0,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "EndorsementTypeDeleted");
        round_trip(&e);
    }

    #[test]
    fn admin_wallet_sign_in_round_trip() {
        let e = AuditEvent::AdminWalletSignIn(MemberWalletSignInData {
            stage: "declined".into(),
            request_id: "r".into(),
            member: Some("did:webvh:x".into()),
            reason: Some("notAdministrator".into()),
            location: Some("unknown".into()),
            grant: None,
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "AdminWalletSignIn");
        assert_eq!(e.variant_name(), "AdminWalletSignIn");
        round_trip(&e);
    }

    #[test]
    fn member_portal_key_used_round_trip() {
        let e = AuditEvent::MemberPortalKeyUsed(MemberPortalKeyUsedData {
            member: "did:webvh:x".into(),
            start_key_did: "did:key:z6Mk".into(),
            grant_id: Some("urn:uuid:g".into()),
            task_type: "https://trusttasks.org/spec/git-ns/view/0.7".into(),
            document_id: "urn:uuid:d".into(),
        });
        let v = wire_value(&e);
        assert_eq!(v["type"], "MemberPortalKeyUsed");
        assert_eq!(v["data"]["startKeyDid"], "did:key:z6Mk");
        assert_eq!(v["data"]["grantId"], "urn:uuid:g");
        assert_eq!(e.variant_name(), "MemberPortalKeyUsed");
        round_trip(&e);
    }

    #[test]
    fn variant_discriminator_strings() {
        let cases: Vec<(AuditEvent, &str)> = vec![
            (
                AuditEvent::CommunityInstalled(CommunityInstalledData {
                    community_did: "did:webvh:x".into(),
                    install_token_jti: "j".into(),
                }),
                "CommunityInstalled",
            ),
            (
                AuditEvent::EmergencyBootstrapInvoked(EmergencyBootstrapData {
                    operator_hostname: "h".into(),
                    invoked_at: affinidi_time::now(),
                }),
                "EmergencyBootstrapInvoked",
            ),
            (
                AuditEvent::AdminPasskeyRegistered(AdminPasskeyData {
                    credential_id_hex: "0".into(),
                    label: "x".into(),
                    transports: vec![],
                }),
                "AdminPasskeyRegistered",
            ),
            (
                AuditEvent::AdminPasskeyRevoked(AdminPasskeyData {
                    credential_id_hex: "0".into(),
                    label: "x".into(),
                    transports: vec![],
                }),
                "AdminPasskeyRevoked",
            ),
            (
                AuditEvent::AdminConsoleKeyEnrolled(AdminConsoleKeyData {
                    console_did: "did:key:z6MkConsole".into(),
                    label: Some("Work laptop".into()),
                }),
                "AdminConsoleKeyEnrolled",
            ),
            (
                AuditEvent::AdminConsoleKeyRevoked(AdminConsoleKeyData {
                    console_did: "did:key:z6MkConsole".into(),
                    label: None,
                }),
                "AdminConsoleKeyRevoked",
            ),
            (
                AuditEvent::ConfigChanged(ConfigChangedData {
                    changes: vec![],
                    requires_restart: false,
                }),
                "ConfigChanged",
            ),
            (
                AuditEvent::ConfigReloaded(ConfigReloadedData {
                    keys_reloaded: vec![],
                }),
                "ConfigReloaded",
            ),
            (
                AuditEvent::RestartRequested(RestartRequestedData {
                    drain_timeout_seconds: 0,
                }),
                "RestartRequested",
            ),
            (
                AuditEvent::CommunityProfileUpdated(CommunityProfileUpdatedData {
                    fields_changed: vec![],
                    changes: vec![],
                }),
                "CommunityProfileUpdated",
            ),
            (
                AuditEvent::AuditKeyRotated(AuditKeyRotatedData {
                    previous_key_id: "p".into(),
                    new_key_id: "n".into(),
                    rotation_reason: RotationReason::Initial,
                }),
                "AuditKeyRotated",
            ),
            (
                AuditEvent::PolicyUploaded(PolicyUploadedData {
                    policy_id: "p".into(),
                    purpose: "join".into(),
                    sha256: "x".into(),
                    version: 1,
                }),
                "PolicyUploaded",
            ),
            (
                AuditEvent::PolicyActivated(PolicyActivatedData {
                    policy_id: "p".into(),
                    purpose: "join".into(),
                    sha256: "x".into(),
                    previous_policy_id: None,
                }),
                "PolicyActivated",
            ),
            (
                AuditEvent::VmcIssued(CredentialIssuedData {
                    credential_id: "id".into(),
                    credential_type: "MembershipCredential".into(),
                    valid_from: "vf".into(),
                    valid_until: "vu".into(),
                    status_list_index: None,
                }),
                "VmcIssued",
            ),
            (
                AuditEvent::VecIssued(CredentialIssuedData {
                    credential_id: "id".into(),
                    credential_type: "AuthorityCredential".into(),
                    valid_from: "vf".into(),
                    valid_until: "vu".into(),
                    status_list_index: None,
                }),
                "VecIssued",
            ),
            (
                AuditEvent::MembershipRenewed(MembershipRenewedData {
                    vmc_id: "v".into(),
                    role_vac_id: "r".into(),
                    personhood_changed: false,
                }),
                "MembershipRenewed",
            ),
            (
                AuditEvent::StatusListFlipped(StatusListFlippedData {
                    purpose: "revocation".into(),
                    index: 0,
                    revoked: true,
                }),
                "StatusListFlipped",
            ),
            (
                AuditEvent::DidRotated(DidRotatedData {
                    old_did: "o".into(),
                    new_did: "n".into(),
                    method: "did:key".into(),
                    vmc_id: None,
                    role_vac_id: None,
                    prior_role: None,
                    rotation_reason: None,
                }),
                "DidRotated",
            ),
            (
                AuditEvent::RegistryStatusChanged(RegistryStatusChangedData {
                    from: "active".into(),
                    to: "degraded".into(),
                    reason: None,
                }),
                "RegistryStatusChanged",
            ),
            (
                AuditEvent::RegistrySyncSucceeded(RegistrySyncOutcomeData {
                    job_id: "j".into(),
                    kind: "publishMember".into(),
                    attempts: 1,
                    last_error: None,
                }),
                "RegistrySyncSucceeded",
            ),
            (
                AuditEvent::RegistrySyncFailed(RegistrySyncOutcomeData {
                    job_id: "j".into(),
                    kind: "deleteMember".into(),
                    attempts: 1,
                    last_error: Some("x".into()),
                }),
                "RegistrySyncFailed",
            ),
            (
                AuditEvent::RegistryRecordPolicyOverride(RegistryRecordPolicyOverrideData {
                    reason: "rtbf".into(),
                    attempted_disposition: "tombstone".into(),
                    effective_disposition: "purge".into(),
                }),
                "RegistryRecordPolicyOverride",
            ),
            (
                AuditEvent::CrossCommunitySessionMinted(CrossCommunitySessionMintedData {
                    outcome: "minted".into(),
                    foreign_issuer_did: "did:webvh:peer".into(),
                    foreign_role: Some("moderator".into()),
                    mapped_role: Some("monitor".into()),
                    ttl_seconds: Some(900),
                    reason: None,
                }),
                "CrossCommunitySessionMinted",
            ),
            (
                AuditEvent::VrcPublished(VrcPublishedData {
                    vrc_id: "id".into(),
                    subject_did: Some("did:key:zX".into()),
                    edge_type: "endorses".into(),
                }),
                "VrcPublished",
            ),
            (
                AuditEvent::VrcRevoked(VrcRevokedData {
                    vrc_id: "id".into(),
                    revoked_by: "admin".into(),
                }),
                "VrcRevoked",
            ),
            (
                AuditEvent::VrcSuspended(VrcLifecycleData {
                    vrc_id: "id".into(),
                    recorded_by: "issuer".into(),
                    reason: None,
                }),
                "VrcSuspended",
            ),
            (
                AuditEvent::VrcRestored(VrcLifecycleData {
                    vrc_id: "id".into(),
                    recorded_by: "issuer".into(),
                    reason: None,
                }),
                "VrcRestored",
            ),
            (
                AuditEvent::VrcSuperseded(VrcSupersededData {
                    vrc_id: "id".into(),
                    superseded_by_digest_multibase: "zQmNew".into(),
                }),
                "VrcSuperseded",
            ),
            (
                AuditEvent::VpcAttached(VpcAnnotationData {
                    vrc_id: "id".into(),
                    persona_did: "did:key:zPersona".into(),
                }),
                "VpcAttached",
            ),
            (
                AuditEvent::VpcDetached(VpcAnnotationData {
                    vrc_id: "id".into(),
                    persona_did: "did:key:zPersona".into(),
                }),
                "VpcDetached",
            ),
            (
                AuditEvent::PersonhoodAsserted(PersonhoodAssertedData {
                    vmc_id: "v".into(),
                    asserted_at: "2026-05-14T10:00:00Z".into(),
                }),
                "PersonhoodAsserted",
            ),
            (
                AuditEvent::PersonhoodRevoked(PersonhoodRevokedData {
                    vmc_id: Some("v".into()),
                    reason: "self".into(),
                }),
                "PersonhoodRevoked",
            ),
            (
                AuditEvent::CustomEndorsementIssued(CustomEndorsementIssuedData {
                    endorsement_id: "end".into(),
                    endorsement_type: "https://x/v1/t".into(),
                    status_list_index: 0,
                }),
                "CustomEndorsementIssued",
            ),
            (
                AuditEvent::CustomEndorsementRevoked(CustomEndorsementRevokedData {
                    endorsement_id: "end".into(),
                    endorsement_type: "https://x/v1/t".into(),
                }),
                "CustomEndorsementRevoked",
            ),
            (
                AuditEvent::VettingStatementRevoked(VettingStatementRevokedData {
                    statement_id: "urn:uuid:statement".into(),
                    statement_digest_multibase: "zQmStatement".into(),
                    reason: Some("mistake".into()),
                }),
                "VettingStatementRevoked",
            ),
            (
                AuditEvent::VetterGranted(VetterGrantedData {
                    endorsement_id: "end".into(),
                    status_list_index: 7,
                }),
                "VetterGranted",
            ),
            (
                AuditEvent::VetterAutoGranted(VetterGrantedData {
                    endorsement_id: "end".into(),
                    status_list_index: 7,
                }),
                "VetterAutoGranted",
            ),
            (
                AuditEvent::VetterProfileUpdated(VetterProfileUpdatedData { listed: false }),
                "VetterProfileUpdated",
            ),
            (
                AuditEvent::VetterProfileDeleted(VetterProfileDeletedData {
                    reason: "departed".into(),
                }),
                "VetterProfileDeleted",
            ),
            (
                AuditEvent::VetterGrantResent(VetterGrantResentData {
                    endorsement_id: "end".into(),
                    credential_id: "urn:uuid:c".into(),
                }),
                "VetterGrantResent",
            ),
            (
                AuditEvent::VetterAutoGrantConfigured(VetterAutoGrantConfiguredData {
                    enabled: false,
                    sweep_minutes: 5,
                    validity_seconds: 86_400,
                }),
                "VetterAutoGrantConfigured",
            ),
            (
                AuditEvent::VetterAutoGrantSwept(VetterAutoGrantSweptData {
                    granted: 0,
                    revoked: 0,
                    errors: 1,
                }),
                "VetterAutoGrantSwept",
            ),
            (
                AuditEvent::CommunityBrandingUpdated(CommunityBrandingUpdatedData {
                    fields_changed: vec![],
                }),
                "CommunityBrandingUpdated",
            ),
            (
                AuditEvent::CommunityThemeUpdated(CommunityThemeUpdatedData {
                    digest: None,
                    bytes: 0,
                }),
                "CommunityThemeUpdated",
            ),
            (
                AuditEvent::CommunityLogoUpdated(CommunityLogoUpdatedData {
                    digest: None,
                    media_type: None,
                    bytes: 0,
                }),
                "CommunityLogoUpdated",
            ),
            (
                AuditEvent::DirectoryFieldChanged(DirectoryFieldChangedData {
                    key: "bio".into(),
                    change: "update".into(),
                    widens: false,
                    reason: None,
                }),
                "DirectoryFieldChanged",
            ),
            (
                AuditEvent::DirectoryCardChanged(DirectoryCardChangedData {
                    entry_id: "dir_aaaaaaaaaaaaaaaa".into(),
                    by: "member".into(),
                    fields: vec!["displayName".into()],
                    revision: 1,
                }),
                "DirectoryCardChanged",
            ),
            (
                AuditEvent::DirectoryCardPublication(DirectoryCardPublicationData {
                    entry_id: "dir_aaaaaaaaaaaaaaaa".into(),
                    change: "withdrawn".into(),
                    reason: Some("stale".into()),
                    card_digest: Some("zQmExample".into()),
                    document_id: None,
                }),
                "DirectoryCardPublication",
            ),
            (
                AuditEvent::DirectoryNoteAccessed(DirectoryNoteAccessData {
                    entry_id: "dir_aaaaaaaaaaaaaaaa".into(),
                    access: "append".into(),
                    note_id: Some("note_aaaaaaaaaaaaaaaa".into()),
                    redacts: None,
                    count: None,
                }),
                "DirectoryNoteAccessed",
            ),
            (
                AuditEvent::DirectoryExported(DirectoryExportedData {
                    what: "notes".into(),
                    entry_id: Some("dir_aaaaaaaaaaaaaaaa".into()),
                    reason: "subject-access request".into(),
                    count: 3,
                }),
                "DirectoryExported",
            ),
            (
                AuditEvent::GroupChanged(GroupChangedData {
                    group_id: "grp_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    change: "created".into(),
                    fields: Vec::new(),
                    reason: Some("the working group starts".into()),
                }),
                "GroupChanged",
            ),
            (
                AuditEvent::BoardChanged(BoardChangedData {
                    board_id: "brd_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    idea_id: Some("ida_AAAAAAAAAAAAAAAAAAAAAA".into()),
                    note_id: None,
                    change: "ideaAccepted".into(),
                    election_id: Some(
                        "board.brd_AAAAAAAAAAAAAAAAAAAAAA.ida_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    ),
                    fields: Vec::new(),
                    own_idea: false,
                }),
                "BoardChanged",
            ),
            (
                AuditEvent::BadgeChanged(BadgeChangedData {
                    badge_id: "bdg_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    award_id: Some("awd_AAAAAAAAAAAAAAAAAAAAAA".into()),
                    entry_id: Some("dir_aaaaaaaaaaaaaaaa".into()),
                    change: "accepted".into(),
                    fields: Vec::new(),
                    group_id: None,
                }),
                "BadgeChanged",
            ),
            (
                AuditEvent::EventChanged(EventChangedData {
                    event_id: Some("evt_AAAAAAAAAAAAAAAAAAAAAA".into()),
                    calendar_id: None,
                    registration_id: Some("reg_AAAAAAAAAAAAAAAAAAAAAA".into()),
                    entry_id: Some("dir_aaaaaaaaaaaaaaaa".into()),
                    change: "registered".into(),
                    fields: vec!["going".into()],
                }),
                "EventChanged",
            ),
            (
                AuditEvent::GroupMembershipChanged(GroupMembershipChangedData {
                    group_id: "grp_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    entry_id: "dir_aaaaaaaaaaaaaaaa".into(),
                    change: "joined".into(),
                    reason: None,
                }),
                "GroupMembershipChanged",
            ),
            (
                AuditEvent::GroupGrantsChanged(GroupGrantsChangedData {
                    group_id: "grp_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    binding_id: "gb_AAAAAAAAAAAAAAAAAAAAAA".into(),
                    entry_id: "dir_aaaaaaaaaaaaaaaa".into(),
                    added: vec!["vtc.invitations.manage".into()],
                    removed: Vec::new(),
                }),
                "GroupGrantsChanged",
            ),
            (
                AuditEvent::DirectoryImageStored(DirectoryImageStoredData {
                    sha256: "0".repeat(64),
                    owner: "member".into(),
                }),
                "DirectoryImageStored",
            ),
            (
                AuditEvent::CommunityRequestedAttributesUpdated(
                    CommunityRequestedAttributesUpdatedData {
                        added: vec!["name.display".into()],
                        removed: vec![],
                    },
                ),
                "CommunityRequestedAttributesUpdated",
            ),
            (
                AuditEvent::EndorsementTypeRegistered(EndorsementTypeRegisteredData {
                    type_uri: "https://x/v1/t".into(),
                    description: None,
                }),
                "EndorsementTypeRegistered",
            ),
            (
                AuditEvent::EndorsementTypeDeleted(EndorsementTypeDeletedData {
                    type_uri: "https://x/v1/t".into(),
                    live_endorsements_at_delete: 0,
                }),
                "EndorsementTypeDeleted",
            ),
            (
                AuditEvent::WebsiteFileWritten(WebsiteFileWrittenData {
                    path: "index.html".into(),
                    size_bytes: 42,
                    sha256: "deadbeef".into(),
                }),
                "WebsiteFileWritten",
            ),
            (
                AuditEvent::WebsiteFileDeleted(WebsiteFileDeletedData {
                    path: "old.html".into(),
                }),
                "WebsiteFileDeleted",
            ),
            (
                AuditEvent::WebsiteBundleDeployed(WebsiteBundleDeployedData {
                    bundle_sha256: "deadbeef".into(),
                    bundle_size_bytes: 1024,
                    deploy_mode: "managed".into(),
                    target_generation: 7,
                    pruned_generations: 2,
                }),
                "WebsiteBundleDeployed",
            ),
            (
                AuditEvent::WebsiteGenerationRolledBack(WebsiteGenerationRolledBackData {
                    from_generation: 7,
                    to_generation: 5,
                }),
                "WebsiteGenerationRolledBack",
            ),
            (
                AuditEvent::AdminUiServed(AdminUiServedData {
                    index_sha256: "deadbeef".into(),
                    file_count: 3,
                    mode: "embedded".into(),
                    daemon_version: None,
                }),
                "AdminUiServed",
            ),
        ];
        for (event, expected) in cases {
            let v = serde_json::to_value(&event).unwrap();
            assert_eq!(v["type"], expected, "discriminator drift for {expected}");
        }
    }
}
