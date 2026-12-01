# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.1.0...vta-hcp-v0.2.0) — 2026-12-01


### Added

- **hcp**: Audit read and the disclosure summary (A6) ([#2882](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2882))

`VtaHcp` now answers `hcp/audit/read` and `hcp/disclosures/summary`
  from `vta-hcp`'s own `audit`, `disclosures` and `cursor` modules, and no
  longer delegates any method to `StubHcp` (task A6 of
  docs/05-design-notes/hcp-tasks.md). `StubHcp` stays, unchanged, as the
  clients' fakes and for tests; `VtaHcp` is now a unit struct.

  Both reads answer only the Management Client (HCP 8.3, 8.6, 6.1.9): the
  spine's governance gate builds the ManagementAuthority only for the
  enrolled admin DID with no token, so a Context Client is refused both,
  at the ACL with no entry, and with `task.refused` holding one and its
  token. Both read hcp_audit_index (the chain's projection) and append no
  HCP event (HCP 8.1); the spine records a successful read as an
  `audit.read` VTA operation (VTI-AUD-006), and records the provider's
  refusals of these two tasks (a cursor it cannot honour) as
  `task.refused`, since they have no HCP event.

- **hcp**: Entries query and create (A4) ([#2880](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2880))

* feat(hcp): entries query and create (A4)

  `VtaHcp` now answers `hcp/entries/query` and `hcp/entries/create` from
  `vta-hcp`'s own `query`, `entries` and `refs` modules instead of
  `StubHcp`'s fixtures (task A4 of docs/05-design-notes/hcp-tasks.md).

  Query (HCP 5.2.1, 7.2-7.6; the demo contract, items 2 and 5): at most
  min(maxEntries (default 5), 20) entries, never padded, only from the
  categories the per-request check allowed for the purpose (an entry whose
  permittedPurposes excludes it, or whose validUntil has passed, is not a
  candidate); ordered by a lexical match on the query text with recency
  breaking ties, ordering and never filtering; minimization.method
  `lexical` (question 58). Each entry is a Disclosure under a grant-scoped
  ref (HcpKeys::disclosure_ref), with useUntil = min(retrieval + 1 h, the
  grant's expiresAt), classified only under the categories the grant reads.
  directives is an empty list for a Context Client. context.read is
  recorded before anything is disclosed, failing closed (VTI-AUD-003), with
  each entry's id, version and useUntil, the refs and the retrievalId,
  never the query text (HCP 8.2).

  Create (HCP 5.2.3, 9.6, 15.1): person-declared only. model-inferred is
  refused malformedRequest with a message naming HCP 15.1; issuer-attested,
  a non-null confidence, evidence items and relationships are refused too,
  and classification.permittedPurposes is refused by the spine on the
  document as received (question 7). A tokenless create stays the enrolled
  Management Client's (the spine); under a token every category needs
  write access and the subject must be the grant's. Entries are version 1
  (linear, no revise in V0); the stored record keeps no accessToken;
  context.created is recorded first, failing closed. The Management Client
  gets the whole Entry, a Context Client a Disclosure. An entry's id is
  derived from its author and the writing document's id, so a re-delivered
  document gets the original ref/id and version and no second event, and
  the same id with other content is idConflict (new HcpError::IdConflict).

  HcpEvent gains entry_id, disclosed and retrieval_id (non_exhaustive,
  serde defaults, so a rebuild from older chain rows still reads them);
  OutsideGrantCause gains Subject.

  The demo's section 5 now has Keyring write the entry the agent queries
  (the transcript is re-blessed: that section, directives [] for the
  Context Client, and the ids renumbered after it). Test fixtures build the
  HCP policy with the VTA's DID, as the server does.

- **hcp**: Revoke a grant and notify the client (A5) ([#2871](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2871))

HCP V0 task A5 (docs/05-design-notes/hcp-tasks.md; hcp.md §8; decisions 8
  and 21; the suite's hcp/grants/revoke 0.1 "Repeated requests" and
  hcp/grants/revoked 0.1 "Delivery rules carried from HCP").

- **hcp**: Hold hcp/grants/request for the person's consent (A3) ([#2867](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2867))

HCP V0 task A3 (docs/05-design-notes/hcp-tasks.md; hcp.md §4.1, §5;
  decisions 3, 4, 10, 18, 19, 22; the suite's hcp/grants/request 0.1,
  "Holding while the person decides" and "After approval").

- **hcp**: Wire the hcp/* tasks into the VTA spine behind the hcp feature (A8) ([#2864](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2864))

With the `hcp` feature the spine serves the six `hcp/*` 0.1 tasks through
  `AppState.hcp` (StubHcp until A3-A6) and discovery lists them; without it
  nothing changes. `hcp/grants/revoked` gets a TASK_* constant and is not
  served; its acknowledgement is dispatched to `notice_answered`.

  - The agent client (no ACL entry) is admitted only through
    `hcp::is_context_client_task` (grants/request, entries/query, the notice
    acknowledgement), after an ACL refusal, on a zero-authority claim.
  - Governance tasks and a tokenless entries/create need an unrestricted admin
    (act_scope) and ManagementAuthority::from_enrolled_admin; a governance task
    carrying a token is permissionDenied. hcp/* over REST is permissionDenied
    (new NotPermittedCause::UnboundTransport). Token-carrying requests run
    verify_grant first.
  - HcpError reaches the wire only through HcpError::refusal: declared codes
    with their declared retryable (reject_declared_as_declared), standard
    codes through the standard path. The spine's own refusals leave rows
    through vta_hcp::events (the governance reads as task.refused).
  - No token is retained: grants/request's response is never in the
    duplicate-execution record, a re-delivered copy reaches the handler and
    gets a new token for the same grant, retry_safety never keys it, and no
    schema-error log quotes a token-carrying payload. New hcp_token_census.
  - vta_call refuses hcp/* whatever its flags (guard::never_bridged), and the
    catalog omits them (hcp.md §9.4).

- **hcp**: Vta-hcp core, the per-request check and StubHcp (A2) ([#2862](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2862))

* feat(hcp): vta-hcp provider trait, context, errors and VerifiedGrant (A2, surface)

  The public surface of the vta-hcp core (docs/05-design-notes/hcp-tasks.md
  A2) that A3-A6 and A8 build against, with bodies still to come:

  - HcpProvider (object-safe, async-trait), one method per served hcp/* task
    plus the consent decision and the notice answer; StubHcp and its fixtures.
  - HcpCtx, RequestOrigin (what the spine proved, never authority),
    ManagementAuthority (sender == proven issuer == enrolled admin DID, hcp.md
    4.4) and HcpKeys, the key-custody port for the subject.id and ref secrets.
  - HcpError (non_exhaustive) and HcpError::refusal: hcp:invalidToken only as
    the answered task declares it, permissionDenied with one fixed message
    (HCP 5.5, SPEC 8.2.1), malformedRequest for HCP invalid request; never
    scope-denied or invalid-token on this wire.
  - VerifiedGrant, a typestate with private fields that only
    check::verify_grant builds; Demand.
  - AccessToken (256-bit, Zeroizing, redacting Debug) and TokenHash (SHA-256,
    the only stored form).
  - The stored records and HcpStores over the hcp_* keyspaces.
  - events: the HCP 8.1 vocabulary as hcp.* VtaOperation dotted actions, the
    single source the tasks record through (VTI-AUD-003, VTI-AUD-005).

  vta-keyspaces gains HCP_AUDIT_INDEX (hcp_audit_index), to be excluded from
  backup as rebuilt from the audit chain; like the other HCP names it joins ALL
  with the change that first writes it.



### Documentation

- **hcp**: V0 docs with the code and the merge gate (X3, X4) ([#2877](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2877))


### Fixed

- **hcp**: Check the token's binding before its status and expiry ([#2939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2939))

verify_grant checked a token's tombstone and expiry before the client
  binding, so a token presented from another VID answered hcp:invalidToken once
  dead and permissionDenied while live: whoever held a stolen token could tell
  whether it was still worth using. The binding now comes first (proof, token,
  grant, binding, tombstone, expiry, scope), so another VID gets
  permissionDenied whatever state the token is in, matching the suite's reference
  providers (trust-tasks-tf #1427). The owner still gets hcp:invalidToken for a
  dead token. Questions 22 and 49.

- **hcp**: Revocation.notified carries attempts and lastUseUntil ([#2935](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2935))

HCP 8.2 and 6.2.4 give the revocation.notified event's data outcome,
  attempts and lastUseUntil. The row carried the outcome only, so the person's
  app, which trust-tasks-tf #1408 (question 59) now points at this event for one
  grant's notice outcome, found neither count nor bound.

- **hcp**: The person's own subject id on a Management Client's create ([#2905](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2905))

A tokenless hcp/entries/create (the person's own write through the
  Management Client) stored whatever subject.id it was sent, asserted it as
  the person, and left the audit row naming the person only by the admin DID.

  Under HCP 3.4 each party sees the Context Subject only through its own
  pseudonym. The person's id, as the Management Client sees it, is now
  HcpKeys::pairwise_subject_id of the resolved Management Client's DID, the
  same construction every client gets (stable across restores, equal to no
  client's):

  - the entry is stored under that id, whatever subject.id was sent (ignored,
    not checked: Keyring cannot compute it and learns it from the first
    create's Entry); assertedBy and the Management Client's operator are that
    id, never the admin DID;
  - the context.created row names the person by it (HcpEvent::subject), and
    hcp/audit/read answers it as participants.authorizingPrincipal;
  - a client's create under a grant is checked exactly as before.

  The id is substituted before the re-delivery comparison, so a re-delivered
  document still gets the original answer. Verified that the answer path and
  the duplicate-execution record keep the JSON sent (trust-tasks-tf #1421):
  a re-delivered create is replayed byte for byte.

- **vta-hcp**: Re-queue unsent revocation notices, prune ended token hashes, name the leaked grant ([#2899](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2899))

* fix(vta-hcp): re-queue unsent revocation notices, prune ended token hashes, name the leaked grant

  The three findings of the HCP independent review accepted for V1
  (docs/05-design-notes/hcp-demo-contract.md §5.2).

  L5. A notice whose first attempt could not be queued (no VTA DID yet, a
  signing failure, no transport) had no push carrying it and was never
  retried. The push sweep's HCP hook (trust_tasks::hcp::requeue_notices) now
  queues again, through the same push engine, every notice still pending
  inside its 24 hours that no unsettled push carries
  (vta_hcp::notify::unsent; vti_common::trust_task_push::unsettled_threads,
  new), after a one-minute grace (policy::NOTICE_REQUEUE_AFTER) so the
  revoke's own attempt is never doubled. The engine stays the one retry
  owner; the 24 hours still run from first_attempt_at (NoticePlan gains
  gives_up_at, non_exhaustive); acknowledgement and abandonment are
  unchanged.

  I2. hcp_tokens rows were never removed. vta_hcp::check::sweep_ended_tokens,
  on operations::hcp::sweep_loop, forgets the hash of a token whose grant is
  tombstoned or not active, past expiresAt (a persistent grant's token past
  its own 24 hours), or not stored, using the check's own rules. A pruned
  token answers hcp:invalidToken, as an unknown token does.

  I1. A wrong-VID refusal's row named the presenter only. The per-request
  check's refusal row is now built by vta_hcp::check::denied_event, which
  adds the presented token's grant to a WrongClient row and its
  security_alert log line. HcpError is unchanged, so the wire answer is
  still permissionDenied with the fixed message and names no grant.

  No published type changes shape: new functions, a new const, and a field
  on the non_exhaustive NoticePlan.

- **hcp**: Sweep ended holds and tie governance to the Management Client ([#2875](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2875))

Ended holds and their consent: rows were kept in hcp_holds forever. The VTA
  now forgets a hold once no resubmission on its thread can be answered with
  anything but a refusal (hcp.md §5.2, §10; the suite's rule 6 and "After
  approval"): vta_hcp::request::remembered_until is the hold's expiry, the
  600-second window in which an approval is collected
  (policy::APPROVAL_COLLECT_WINDOW, the single-use consent grant's life, pinned
  by a test) and the one-hour resubmission window. sweep_ended_holds removes
  those holds and every consent: row whose hold is gone; vta-service runs it
  every minute (operations::hcp::sweep_loop), off the startup path.

  Governance (hcp/grants/revoke, hcp/audit/read, hcp/disclosures/summary) and a
  tokenless hcp/entries/create accepted any unrestricted admin, while a held
  request went to the one resolved Management Client. They now accept only that
  DID (hcp.md §4.4, "the enrolled admin DID"): another unrestricted admin is
  permissionDenied (NotPermitted(NotManagementClient)) with an audit row, and
  while no Management Client resolves (none configured and not exactly one
  unrestricted admin) nobody governs.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-hcp-v0.1.0) — 2026-11-28


### Added

- **hcp**: Skeleton vti-specs-hcp and vta-hcp crates behind the hcp feature (X0b) ([#2852](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2852))

HCP V0 task X0b (docs/05-design-notes/hcp-tasks.md):

  - vti-specs-hcp 0.1.0: the generated hcp/* wire-type crate on the
    vti-specs-vtn pattern (trust-tasks-build 0.2.2, empty trust-tasks.toml and
    lock); the hcp/* 0.1 pins and the vti-specs re-export are A1.
  - vta-hcp 0.1.0: an empty subsystem crate with no dependencies, never on
    vta-service.
  - vta-service feature `hcp` = ["dep:vta-hcp"], off by default; cargo-machete
    ignore until A2 uses it.
  - vta-keyspaces: the hcp.md §10 names (HCP_GRANTS … HCP_NOTICES) and an HCP
    slice, declared but not yet in ALL; each joins ALL with its backup,
    DID-deletion and context-deletion decisions when first written.
  - Workspace and default members, Dockerfile.nitro COPY lines, CLAUDE.md crate
    map and table, publish counts (42 of 53), semver-report.sh exclusion of
    vta-hcp, a feature-flags.md row and a `vta-service hcp` clippy step in
    Feature combos (vta-service builds).


