# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.25.0...vti-trust-task-server-v0.26.0) — 2026-12-05


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.24.0...vti-trust-task-server-v0.25.0) — 2026-12-04


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.23.0...vti-trust-task-server-v0.24.0) — 2026-12-03


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.22.0...vti-trust-task-server-v0.23.0) — 2026-12-02


### Fixed

- **hcp**: A hard delete survives a restore and a redelivery ([#2996](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2996))

* fix(hcp): a hard delete survives a restore and a redelivery

  HCP 5.4.2: a hard delete is permanent and the entry is never returned again,
  by any operation. Two ways it came back, both recorded as divergences in
  hcp.md §12 by #2990:

  - A restore of a backup taken before the delete brought the entry back. The
    delete now writes an `erased:<entryId>` marker (id only) in the same batch as
    the erasure. A restore carries every marker id across its wipe in
    `bootstrap` (the one keyspace it never wipes, so a crash after the wipe
    re-runs with the ids in hand) and erases each restored copy again before the
    store is read; the carry is dropped once the restore finishes.
  - The duplicate-execution record kept, for the acceptance window, responses
    that carried the entry. The delete now strips every stored hcp/* response
    that names the entry, and every stored hcp/entries/query response (which
    names entries only by a grant-scoped ref), keeping the record so nothing runs
    twice: a redelivery is absorbed with no body. hcp/export is included;
    erasure wins over its answer-the-original rule, recorded in §12.

  vti-trust-task-server gains StoreAcceptedIds::forget_responses.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.21.0...vti-trust-task-server-v0.22.0) — 2026-12-02


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.20.0...vti-trust-task-server-v0.21.0) — 2026-12-01


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.19.0...vti-trust-task-server-v0.20.0) — 2026-12-01


### Added

- **vtc**: Operation budgets on the shared Trust Task spine (VTI-TRN-029, VTI-EVT-154) ([#2860](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2860))

* feat(vtc)!: operation budgets on the shared Trust Task spine (VTI-TRN-029, VTI-EVT-154)

  The VTI-TRN-029 budget engine moves out of vta-service into
  vti-trust-task-server (`budget`): three token buckets (node, per client
  DID, signers without standing), weights in signs, a manually advanceable
  clock for tests. Each service supplies its weights, configuration and
  clock. The spine gains step 3a'' (`Spine::with_budget`): charged after the
  proof and the HTTPS door's admission, before the duplicate-execution
  record is claimed, on every transport, so a refused document is not
  recorded and resending it is a retry (VTI-OPS-026). A messaging refusal
  is a signed `unavailable` carrying a retry-after.

  The VTA's behaviour is unchanged: its operation_budget module is now a
  thin wrapper holding its weights and `[server]` keys, and its budget
  tests pass as before.

  The VTC now charges every proven signer: one with a live ACL entry to its
  own share and then the node's, any other (a guest, a credential-exchange
  counterparty) to the budget for signers without standing. New `[server]`
  keys `operation_rate_limit_per_sec`, `_burst`, `_per_subject_per_sec`
  (default 100) and `_unauthenticated_per_sec` (default 50) match the VTA's,
  are config-file only (never config/patch), and cannot turn a budget off.
  Group, badge and community-room creation weigh 10. The per-address HTTPS
  limits stay in front. The in-memory 30/hour guest limiter
  (`door::charge_guest`) is removed, closing the VTI-EVT-154 deviation.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.18.0...vti-trust-task-server-v0.19.0) — 2026-11-28


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.17.0...vti-trust-task-server-v0.18.0) — 2026-11-28


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.15.0...vti-trust-task-server-v0.17.0) — 2026-11-24


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.14.0...vti-trust-task-server-v0.15.0) — 2026-11-24


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.13.0...vti-trust-task-server-v0.14.0) — 2026-11-24


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.12.0...vti-trust-task-server-v0.13.0) — 2026-11-18


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.11.0...vti-trust-task-server-v0.12.0) — 2026-11-15


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.10.0...vti-trust-task-server-v0.11.0) — 2026-11-14


### Build & CI

- **deps**: Enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe ([#2708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2708))

* build(deps): enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe

  pgp, openssl only via webauthn-rs 0.5, no wildcards, and
  multiple-versions = "deny" with a skip list of today's duplicates grouped by
  cause. The two advisory ignores cargo-deny reports as not detected
  (RUSTSEC-2026-0381, RUSTSEC-2024-0436) are removed, the stale [graph]
  comment rewritten, and the yanked crypto-bigint 0.7.6 moved to 0.7.11.

  ring leaves the VTA and VTC graphs; it stays only under attest-verify.

  removed from 19 crates; deliberate ones are listed under
  [package.metadata.cargo-machete] ignored. A tier-0 "manifest hygiene" CI job
  runs cargo-machete and the lint check.

  once in [workspace.dependencies]; vta-tee inherits aws-lc-rs. The five
  crypto crates carry real minimum-patch floors, enforced by
  check-workspace-version-reqs.py.

  (check-workspace-lints.py); unsafe_code = "forbid" workspace-wide, with
  the four crates that need unsafe restating the table at "deny" and
  rewritten safely. The two missing publish = false comments are added.



### Changed

- **vta**: Decouple vta-cli-common, split key/room modules, extract vta-test-support, share reject helpers and service plumbing ([#2730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2730))

* refactor(vta): put vta-cli-common and dialoguer behind cli-synthesis ([#2566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2566))

  Only the `vta` binary's offline CLI modules and setup wizard use them,
  and the binary already requires `cli-synthesis`. The library — and so
  vta-enclave — no longer compiles vtc-client, ratatui, qrcode, dialoguer
  or crossterm: `cargo tree -p vta-enclave -e normal` drops from 981 to
  ~935 unique lines.

  The vti-rooms comment claimed `default-features = false` kept the host
  half out of the build; feature unification through vti-rooms-dtg (which
  verifies through `vti_rooms::authz`) turns `host` back on. Say so,
  and why it costs nothing new.

- **rooms**: Share the rooms/* handlers between hosts and run every host receive path on Spine ([#2731](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2731))

* refactor(room-host): receive every document through vti_trust_task_server::Spine

  room-host re-implemented the receive pipeline inline: size, freshness,
  validate_basic and the accepted-id claim/settle, with no spec-policy step
  and the proof verified lazily inside each handler. It now runs the shared
  Spine the VTC runs ([#2576](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2576)): the size gate holds each task to its declared
  maxDocumentBytes, the spec policy comes from
  vti_specs::schema_index::spec_policy_for, the proof is verified once over
  the document as received and bound to its issuer, DIDComm and TSP frames
  carry their authenticated sender so the spine binds it (VTI-OPS-021/093),
  and the duplicate-id record is StoreAcceptedIds (VTI-OPS-025..029).

  A host without a DID still refuses an expired document: the spine skips
  the recipient binding then, so before_proof applies the expiry check.
  A proof made by someone other than the issuer is now proofInvalid, as at
  the VTC, rather than permissionDenied.



### Performance

- **vta**: Cache compiled schemas and policies, verify once, bound sweeps and list pages ([#2713](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2713))

* perf(vta-sdk,vta-service): compile each Trust Task payload schema once ([#2622](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2622))

  trust-tasks-rs 0.37's against_schema / validate_value parse and compile the
  schema on every call. vta_sdk::schema_cache keeps the compiled validator by
  the &'static schema text's address (the same technique as trust-tasks-rs
  0.38's SchemaValidator), with the jsonschema release trust-tasks-rs 0.37 uses
  so the check and its error text are unchanged. The dispatch spine, the SDK's
  send-side check, room act, notifications, rooms, task consent, vetting and
  the VTA's per-handler payload checks use it.

  trust-tasks-rs 0.38 moves in lockstep with affinidi-tdk and the messaging
  SDK, so the bump is left to that train; this module then wraps
  SchemaValidator.



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.9.0...vti-trust-task-server-v0.10.0) — 2026-11-12


### Added

- **vta-sdk**: ResolvedMethods declarations and the VTI-KEY-009 refusals ([#2672](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2672))

* feat(vta-sdk): resolvedMethods declarations and the VTI-KEY-009 refusals

  The VTI specification now admits did:webs as an optional, alpha method
  for a node's durable identity (dtgwg-vti-spec#121). A node acts as an
  identity of an optional method only toward a peer whose verified current
  DID document declares it resolves that method, in a top-level
  resolvedMethods member (VTI-KEY-008); otherwise it sends nothing and
  fails with methodNotDeclared. A party that cannot rely on material
  without resolving a method it does not resolve refuses it with
  unsupportedDidMethod (VTI-KEY-009).

  - vta_sdk::resolved_methods: the required methods, what this build
    resolves and declares, the lenient reader of a peer's declaration,
    require_declared (the sending-side rule) and declare (with the JSON-LD
    term VTI-KEY-008 fixes).
  - The VTA declares did:webs in every document it mints, and so do the
    built-in templates for the nodes this workspace runs (vtc-host,
    room-host, dtg-witness, ballot-box). Templates for software outside it
    declare nothing.
  - Receive side: a proof by a DID of a method this party does not resolve
    is refused as DiProofError::UnsupportedDidMethod before any resolver is
    asked, and answered proofInvalid with details.reason
    unsupportedDidMethod and the method (the VTA, the shared Trust Task
    spine, the VTC).
  - Typed errors end to end: AppError::{MethodNotDeclared,
    UnsupportedDidMethod}, VtaError::{MethodNotDeclared,
    UnsupportedDidMethod}, read back from a Trust Task rejection and a REST
    body. The spine's app_error_to_reject also gains the NoMatchingProtocol
    arm it lacked (it answered internalError).

  Not breaking: DiProofError, AppError and VtaError are non_exhaustive.
  The documents the VTA mints and the four templates gain resolvedMethods
  and a further @context entry, which a DID-document consumer ignores.

  The sending-side check at the outbound seams follows separately; no
  node's own identity can be did:webs yet.



### Fixed

- **vta**: A did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008) ([#2697](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2697))

* fix(vta,vtc)!: a did:webs node acts toward any peer; withdraw the resolvedMethods gate (VTI-KEY-003, VTI-KEY-008)

  Each party chooses its own identity method and still works with every
  other: a did:webs client talks to a did:webvh service, and a did:webs
  node reaches any peer. dtgwg-vti-spec#123 makes did:webs a required
  method every node resolves, with the key-role designation extension
  (VTI-KEY-003); a node never requires a peer to use a particular durable
  method (VTI-KEY-001); VTI-KEY-008, the resolvedMethods declaration gate,
  is withdrawn with its methodNotDeclared refusal; VTI-KEY-009 keeps only
  the receiving side.

- **vtc-service**: Keep no copy of a token-bearing response for redelivery ([#2677](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2677))

The Trust Task spine records each successful response so that a redelivery
  of the same document `id` gets the first result back. Responses carrying a
  bearer secret are left out of that record. That list had invite claim codes,
  invitations and the event-stream grant, but not session tokens. So a
  redelivered `auth/authenticate/0.3` or `auth/refresh/0.2` got the recorded
  tokens back without the handler running: no single-use challenge check, no
  refresh rotation or reuse detection, no audit row. The tokens also stayed in
  the record for the acceptance window.

  Now also unrecorded (a redelivery is answered `204`):
  - `auth/authenticate/0.3`, `auth/refresh/0.2` (access and refresh tokens)
  - `vtc/install/claim/finish/0.3`, `vtc/install/claim/passkey/finish/0.1`
    (setup session token)
  - `vtc/auth/recognise/0.3` (cross-community access token)
  - `backup/initiate-export/0.1`, `backup/initiate-import/0.1` (transport token)



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.8.0...vti-trust-task-server-v0.9.0) — 2026-11-10


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.7.0...vti-trust-task-server-v0.8.0) — 2026-11-09


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.6.0...vti-trust-task-server-v0.7.0) — 2026-11-05


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.5.0...vti-trust-task-server-v0.6.0) — 2026-11-05


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.4.0...vti-trust-task-server-v0.5.0) — 2026-11-05


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.3.0...vti-trust-task-server-v0.4.0) — 2026-11-04


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.2.0...vti-trust-task-server-v0.3.0) — 2026-11-04


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.1.1...vti-trust-task-server-v0.2.0) — 2026-11-04


### Added

- **trust-tasks**: Honour a stated expiresAt up to 30 days, and keep the replay record to the acceptance end (VTI-OPS-024, VTI-OPS-028, VTI-OPS-029) ([#2423](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2423))

trust-tasks-rs 0.37 (trustoverip/dtgwg-trust-tasks-tf #1021), with
  affinidi-tdk 0.37, affinidi-messaging-sdk 0.45 (affinidi-tdk-rs #983) and
  mediator 0.50 (affinidi-messaging-mediator #55), which move with it.

  Acceptance. A document that states an expiresAt is accepted until then, up to
  thirty days after its issuedAt, whatever the ten-minute maximum age
  (VTI-OPS-024, VTI-OPS-028). An expiry beyond the horizon is clamped, not
  refused. A document without one keeps the ten-minute window. The horizon is
  `vti_common::trust_task::acceptance::EXPIRY_HORIZON`, applied by
  `AcceptanceWindow::freshness_policy`, so every VTI consumer takes it.

  Retention. Every record of an accepted document was capped at
  issuedAt + max_age + skew, relying on the freshness check to refuse anything
  older. Under 0.37 that check accepts a document with a later expiresAt, so
  the record would be dropped while its document was still acceptable and a
  replay would execute twice. One rule now decides retention for every consumer,
  `vti_common::trust_task::acceptance::retain_until`: the acceptance end plus the
  skew (VTI-OPS-029), bounded by the horizon. It is used by the shared receive
  pipeline (VTA and VTC accepted-id records), the VTC's spent step-up approver
  statements, vti-witness and room-host.

  Behaviour change for producers: a document stating a long expiresAt is no
  longer refused as stale after ten minutes. Step-up approver statements are
  included, as VTI-OPS-028 requires of any document that states an expiry.

  Not here: idempotency records still live 24 hours although a keyed document
  can now be acceptable for 30 days (VTI-OPS-066, next step); room-host's replay
  record is still in memory and lost on restart (VTI-OPS-029).



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-trust-task-server-v0.1.0...vti-trust-task-server-v0.1.1) — 2026-11-03


### Added

- **vta-service**: The accepted-document-id record in the store, shared with the VTC (VTI-OPS-026, VTI-OPS-027) ([#2417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2417))

The VTA kept its record of accepted document ids (SPEC §7.2 item 11) in a
  process-local InMemoryReplayGuard, so a document accepted before a restart
  executed again when replayed after it, still inside its acceptance window
  (VTI-OPS-026).

  The VTC's store-backed record moves into vti-trust-task-server as
  StoreAcceptedIds (with its sweep and tests) and the VTA adopts it over a new
  `accepted_ids` keyspace: encrypted, excluded from backup, Unrelated to DID
  deletion, swept on the storage thread's timer. Rows keep the `accepted:<id>`
  shape, so the VTC needs no migration. admit_carried_document now returns the
  claim it took, and the deposit handler settles it.

  Also fixes a document refused after its claim (schema, spec policy, proof,
  idempotency) keeping its id spent as in-flight: the corrected resend under
  the same id was answered 202 and never ran. The post-claim work is now
  dispatch_claimed, and the caller settles the claim on every outcome.

  Retention is unchanged (issuedAt + max_age + skew); it moves to expiresAt when
  the nodes adopt trust-tasks-rs 0.37.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-trust-task-server-v0.1.0) — 2026-11-03


### Changed

- **vtc-service**: The Trust Task receive pipeline as the vti-trust-task-server crate ([#2410](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2410))

The spine a received Trust Task goes through (size, parse, freshness,
  expiry and recipient, the spec's own policy, proof bound to issuer, the
  DIDComm/TSP sender binding, admission, the duplicate-id record, dispatch,
  signed replies) moves out of vtc-service into a new workspace crate, so the
  VTN service can speak Trust Tasks with the same pipeline instead of a copy.

  Service concerns are injected as traits: SpecPolicySource, SizeGate,
  ProofVerifier (ResolverProofVerifier over a TrustTaskVmResolver),
  SpineHooks (recipient, before/after-proof gates), VerifiedAdmission,
  AcceptedIdStore (InMemoryAcceptedIds for tests), Dispatcher and
  ResponseSigner. The crate also owns TrustTaskOutcome, ArrivalCtx/Transport,
  the reject and response helpers, typed payload/response validation, and an
  axum POST /v1/trust-tasks handler. It depends on no service and no
  vti-specs-* crate.

  vtc-service keeps its fjall-backed accepted-id record, its known-issuer
  size gate and large-document budget, the oob/install/delegation/did:scid
  hooks, the parked-operation submission scope, ACL and step-up, and its own
  HTTPS route (admission, cookies, event streams). JoinAuthCtx and
  JoinTransport are now the crate's ArrivalCtx and Transport. Behaviour is
  unchanged: four generic helper tests moved into the new crate.


