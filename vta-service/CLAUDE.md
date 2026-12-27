# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Rust workspace for **Verifiable Trust Infrastructure (VTI)**. The Verifiable Trust Agent (VTA) manages keys and policies for a Verifiable Trust Community. Part of the [First Person Network](https://www.firstperson.network/white-paper) project.

## Workspace Structure

This repo is a multi-crate workspace:

- **vti-common** (`../vti-common/`) — Shared library: auth, ACL, store (local + vsock), error types, config
- **vta-sdk** (`../vta-sdk/`) — SDK for Verifiable Trust Agents (types, client, protocols)
- **vta-service** (this crate) — VTA library + local/dev binary (key management, audit logging, routes, operations)
- **vta-enclave** (`../vta-enclave/`) — VTA binary for Nitro Enclaves (TEE bootstrap, KMS, vsock-store)
- **vtc-service** (`../vtc-service/`) — VTC binary service (community management)
- **vta-cli-common** (`../vta-cli-common/`) — Shared CLI command implementations
- **pnm-cli** (`../pnm-cli/`) — Personal Network Manager CLI

### Architecture: Core + Front-ends

`vta-service` is both a **library** (business logic) and a **binary** (local/dev front-end):
- `src/lib.rs` — Exports all shared modules (routes, operations, keys, auth, store, tee types)
- `src/main.rs` — Local/dev/cloud binary (no TEE bootstrap)

`vta-enclave` is a separate **binary crate** for Nitro Enclave deployments:
- Depends on `vta-service` as a library
- Has its own `main.rs` with TEE-specific bootstrap (KMS, vsock-store, attestation)
- No feature flags for TEE — it's always TEE mode

Future front-ends (SGX, serverless, etc.) follow the same pattern: new binary crate depending on `vta-service` lib.

All crates share configuration via `workspace.package` in the root `Cargo.toml`.

## Build Commands

```bash
# Build entire workspace
cargo build

# Check compilation (faster, no codegen)
cargo check

# Run the local/dev VTA
cargo run --package vta-service

# Build the enclave VTA (Linux only — vsock-store requires Linux)
cargo build --package vta-enclave --features rest,didcomm,vsock-store

# Run all tests
cargo test

# Run tests for a single crate
cargo test --package vta-service
cargo test --package vta-sdk

# Run a single test by name
cargo test test_name

# Lint
cargo clippy

# Format
cargo fmt
cargo fmt --check   # check only
```

## Rust Configuration

- **Edition**: 2024
- **Minimum Rust version**: 1.95.0
- **Resolver**: 3
- **License**: Apache-2.0

## Hot spots

Files to know about before editing (approximate source lines):
- `vta-service/src/operations/provision_integration/mod.rs` (~2.4k lines)
  — orchestrates template render → key mint → ACL wire-up → VC issue
  → seal. Split into a module directory; the seal helper extracted to
  `seal.rs` is the canonical place for new payload variants.
- `vta-service/src/operations/did_webvh/mod.rs` (~2.05k lines) —
  WebVH DID lifecycle + `did.jsonl` publication, used by every
  protocol-management operation that mutates the VTA's own DID.
- `vta-tee/src/kms_bootstrap.rs` (~1.8k lines) — KMS attest/
  decrypt, JWT fingerprint check, storage-key derivation, MODE_B_LOCK
  carve-out gating. **Moved out of `vta-service` in #791**; still
  reachable as `vta_service::tee::…` via the re-export facade.
- `vta-service/src/messaging/registry.rs` (~1.3k lines) — the
  `MediatorListenerRegistry`: active-mediator membership, drain
  windows, sticky outbound routing, telemetry emission. Load-bearing
  for the protocol-management surface.
- `vta-sdk/src/sealed_transfer/` — HPKE seal/open, armor, assertions
  (`DidSigned`, `Attested`, `PinnedOnly`).
- `vta-service/src/messaging/{drain_store,drain_sweeper,handshake,live_prover,transient_handshake}.rs`
  — protocol-management plumbing. Smaller individually (~120–420
  lines) but tightly coupled; touch one and you usually touch
  several.
- `vti-common/src/store/vsock.rs` — enclave-side store proxy;
  semantic parity with local fjall is asserted but under-tested.

## Integration flows

Moved here from the workspace `CLAUDE.md`, which keeps an index of every
flow. Each entry: what it does, the invariants to preserve, code, docs.
When adding a flow, add it here and a line to the root index.

### VTA first-boot setup
- **What**: Mints master seed, VTA DID, mediator DID, first admin credential.
- **Entry point**: `vta setup` (interactive) or `vta setup --from <file>` (TOML-driven).
- **Code**: `vta-service/src/setup/interactive.rs`, `vta-service/src/setup/from_toml.rs`.
- **Seed**: 24-word BIP-39 mnemonic, stored via `affinidi-secrets-resolver`
  backend (OS keyring by default; AWS/GCP/Azure via feature flags).
- **Docs**: `docs/02-vta/cold-start.md`, `docs/02-vta/non-interactive-setup.md`.
- **A level-2 did:webvh VTA** (`create_webvh` with `key_assurance_level = 2`
  or the wizard's Level 2: an explicit choice. Level 1 is the default for a
  new VTA again since 2026-12-17, by the user's decision reversing the
  level-2 default of 2026-12-16, until peers ship vta-sdk 0.112.0 or later
  and the VTC runs against a level-2 VTA (services slices 3–4) — so an unset
  level is 1 and takes `portable`, `pre_rotation_count` and the advanced
  modes. An explicit 2 beside an advanced mode, `portable = true` or
  `pre_rotation_count != 1` is refused naming both fixes, never a fallback,
  in `parse_setup_inputs` and in `validate_inputs` for code-built inputs.
  Setup warns, never refuses, that peers and the mediator need vta-sdk
  0.112.0 (#3328) for the proof sets, that provisioning needs a super-admin
  and that the VTC does not support a level-2 VTA yet; existing level-2 VTAs
  and their raise marker are untouched by the default): setup mints the own identity through the key-role creation
  path (`did_webvh::key_roles::create_own_identity`, the `vta-key-roles`
  layout, ML-KEM-1024 in `messaging` when DIDComm is on, pre-rotation on),
  marks it raised before the commit, and skips the network path's step-up on
  a `first_boot::FirstBootAuthority` — its fields private to `first_boot`,
  each constructor with one caller: `setup()` in `setup::from_toml`,
  `tee_first_boot()` in `tee_webvh`; `tests/it/first_boot_minter_census.rs`
  fails on any other reach, and on a call of the TEE mint from anywhere but
  `vta-enclave`'s `main` (VTI-VTA-008). Never let a route, Trust Task or
  messaging handler reach the minter, never add a constructor, and never make
  one public. Boot loads it by role like a raised VTA (and refuses an
  unreadable document).
- **A level-2 TEE VTA** (`[tee.kms] vta_did_template` with
  `key_assurance_level = 2`, opt-in; 1 is the default again since
  2026-12-17, anything else refuses the boot; baked only, never in the fleet
  tenant overlay — a parent must not change it):
  `vta_tee::did_autogen` keeps the store-wins, baked-DID and both-configured
  checks and mints level 1 only, refusing (`Config`, `security_alert`) when
  the `vta` context already names a DID the store does not record **and**
  that DID carries the raise marker — an interrupted level-2 first boot,
  never minted over (#3382 review, L1). The marker is read on the log DID: a
  `did:scid` context DID is mapped with `webvh_store::log_did_for` first, as
  `adopt` does, and one that maps to nothing is refused too (#3385 review,
  L1). Without the marker it is its own
  interrupted level-1 mint (the context DID is written before `tee:vta_did`,
  in another keyspace, and nothing is published before `tee:vta_did` and the
  KEYS log copy, one batch): it mints again, no alert (#3385 review, S1), and
  retires the first attempt's key records once the new identity is recorded
  (`retire_interrupted_keys`; a retired key is never usable). At
  level 2 it returns and
  `tee_webvh::maybe_generate_key_role_vta_did` (after `tee_webs`) mints
  through the same `create_own_identity` setup calls, its
  `CreateDidWebvhDeps` built by hand before `AppState` exists, with setup's
  services (`key_roles::own_level2_services`, shared) and the raise marker. It
  writes `tee:vta_did` and `tee:did_log` (KEYS and BOOTSTRAP) as level 1 does,
  logs the vta-sdk 0.112.0 peer warning, and adopts an identity an interrupted
  first boot committed (only one carrying the marker). The webvh backfill
  leaves a raised identity alone — copying `tee:did_log` (the first entry)
  over a lost log would hand boot a document whose keys may be retired; the
  strict boot read refuses instead. A backup restore carries the marker as an
  ordinary `webvh` row beside the two TEE rows (`vta-backup` enclave test).
  The marker is not in the anti-rollback manifest, so a missing marker is
  never "level 1" beside a key-role document (#3364 review, S1): the backfill
  refuses a key-role (or unreadable) `tee:did_log` with `Forbidden`, which
  `vta-enclave` stops the boot on whatever the platform; and a key-role own
  did:webvh document without the marker refuses the boot
  (`refuse_boot_if_unreadable`), the strict read and `self_keys`
  (`self_keys::unmarked_key_role_document`). Never weaken either into a
  fallback. An adopted identity whose host the current template no longer
  names is kept and logged (store wins, as `did_autogen`).
- **A did:webs VTA** (`vta_did` kind `create_webs`, alpha): setup mints a
  key-role identity (`CreateDidWebsParams { key_roles, defer_publish }`) and
  records it unpublished — setup is offline and the VTA has no standing at the
  host. `server::publish_own_webs_identity` publishes it at first boot, before
  messaging starts, through `operations::did_webs::publish_own_identity`: a
  self-certifying `did/register/0.1` the host accepts from a did:webs outside
  its ACL. Its authentication key (the `operational` role) is the resident key
  every request and response proves with; its attestation key signs
  credentials (`SelfKeys`). Never let first boot fall back to another
  identifier (VTI-KEY-009), and never treat `published: false` on any record
  but `vta_did`'s as normal.
  It acts toward any peer exactly as a did:webvh VTA does: every node resolves
  did:webs (VTI-KEY-003) and none requires a peer's method (VTI-KEY-001). The
  `resolvedMethods` declaration and its send-side gate (VTI-KEY-008) are
  withdrawn — don't reintroduce a per-peer method check; the only method
  refusal is the receiving `unsupportedDidMethod` (VTI-KEY-009).
- **A did:webs TEE VTA** (`[tee.kms.vta_did_webs]`, `vta-enclave` feature
  `webs`, S8): `tee_webs::maybe_generate_webs_vta_did` runs after
  `did_autogen` (which restores a stored identity and refuses a template
  beside it) and mints through `operations::did_webs::create_own_identity` —
  the one create setup's `create_webs` also calls, on first-boot authority
  (no claims; it refuses once the VTA has an identity, and no transport
  reaches it). It persists `tee:vta_did`; the webs row is the record; a boot
  that died before that adopts what it minted (`own_identity_in_progress`).
  Startup publishes it as above. The enclave proxy allowlists the host and
  domain from the same setting. Not overlay-settable.

### Mediator connection (readiness gate + reconnect)
- **What**: How the VTA establishes and *keeps* its outbound mediator DIDComm
  connection. One background supervisor (`MessagingConnect`) owns the whole
  lifecycle: gate → connect-with-retry → supervise session → reconnect.
- **Gate**: waits until the VTA's own DID **fully resolves over the network**
  before the first connect, because the mediator authenticates us by resolving
  that DID itself. Resolution through the configured resolver is the whole check
  — do **not** re-add an HTTP probe of the `did.jsonl` URL: a 200 doesn't imply
  resolvability, and it tests the VTA's own egress to the DID host, which is the
  wrong path (and unreachable) when egress is restricted to a resolver sidecar.
  Only `did:webvh` / `did:web` are gated; `did:key` skips.
- **Reconnect**: capped exponential backoff + full jitter, re-confirming
  self-resolution before every attempt. Covers both a failed initial connect
  (the mediator's own resolver negative-caching us, which clears on its own
  timer) and an established session whose inbound loop ended.
- **Invariants to preserve**: (1) nothing here may run on the startup path —
  `server::run` must reach its shutdown select for a signal to be honoured;
  (2) every `build_messaging` error path after `profile_add` must
  `graceful_shutdown` the ATM — there is no `Drop` impl, and an abandoned socket
  keeps auto-reconnecting while holding the mediator's one-socket-per-DID slot,
  so a retry loop without teardown leaks one duelling socket per attempt;
  (3) a session must last `MIN_HEALTHY_SESSION` before it resets the backoff,
  else a flapping mediator gets retried at full rate; (4) a rotation of the
  VTA's own keys ends the live session (`own_identity::replace_own_secrets` →
  `DIDCommBridge::end_session`, under `OWN_SECRETS_LOCK`, key-roles step 10d),
  and a connect never starts with an own key missing
  (`own_identity::session_secrets`) — never re-open a socket beside the old
  one, never keep a session a retired key authenticated. An ended session's
  copies stay dead too: every `TspTransport` taken from it refuses to send,
  the inbound handlers check its end signal before replying — a reply that
  finds it ended (the answer to the very request that replaced the keys) is
  held, unsealed, in `DIDCommBridge::held_replies` (bounded, ten-minute TTL)
  and sealed, signed and sent by the next session
  (`messaging::service::deliver_held_replies`), never on the old one — and its cached
  mediator token is invalidated, so nothing sends on the retired key's
  authorization (#3284 review); every teardown cancels the end signal, stops
  the ATM's authentication task and empties its copy of the own keys
  (`DIDCommBridge::tear_down_session`). A rotation of the VTA's own hosted
  `did:webvh` — or of a `did:scid` VTA's log, recognised by
  `rotate::is_own_log` (exactly the log its `ScidIdentity` names, never
  another log of the same SCID; the maps stay keyed by
  `own_identity::own_identity_key`), never a string compare, its live secrets
  swapped under the did:scid's ids (`own_identity::as_live_secrets`) —
  publishes first, signed by the key the served document lists,
  and swaps only once the host has it (`complete_own_rotation` finishes one
  left unconfirmed: at once in the rotation's own task, then from the
  background retry while it is pending (`own_rotation_pending`), on the next update of
  the DID, and at boot before the connect) — never sign the publish with the
  successor, which the host refuses (#3284 re-review, M1; third review, M2).
  While one is pending, the supervisor connects with the keys held only when
  the host answered `did/info` with the version before the rotation (S3); a
  host that refused the held key's proof ends the live session too (S5). A
  session's outbox loops are aborted at its teardown (`SessionTasks`, S4);
  the REST push drain is the process's (`push::spawn_rest_push_drain`, S6).
  The messaging SDK reads own keys where `own_secret` never sees it (unpack,
  authcrypt pack, mediator authentication), so every TDK given the shared
  resolver gets `own_identity::gated_sdk_resolver`, which answers nothing for
  a refused own key (#3298 review, M1), and whose task ending while a handle
  lives — a panic, a cancellation, or the SDK's `Terminate`, since nothing
  shuts `AppState.atm` down mid-life — is a `security_alert` (audited when
  built by `gated_sdk_resolver_audited`); `own_secret_census` fails on an
  ungated `with_secrets_resolver` or an unlisted `secrets_resolver().insert`,
  however rustfmt splits the chain across lines.
  **Changed own key ids** switch in process (VTI-KEY-125, VTI-KEY-147,
  VTI-KEY-150): the ids the VTA signs and decrypts under are one value,
  `AppState::own_keys` (`own_identity::LiveOwnKeys`), shared with the bridge's
  document signer, the audit checkpoint and the connect — never copy an id
  out of it into a field, and read one `snapshot()` per operation.
  `own_key_switch::switch_to_own_document` (after the host serves the new
  document: the own completion and the did:webs role rotation) loads the keys
  the stored document lists as boot does and `own_identity::switch_own_keys`
  installs them under `OWN_SECRETS_LOCK` — new secrets in, ids swapped whole,
  old material retired for good (`RETIRED_OWN_SECRETS`: `own_secret`, the
  gated SDK resolver and `sign_as_authentication` refuse it, so a copy a
  request in flight took fails cleanly), old ids out of every holder, session
  ended (once: the swap before it asks no end of its own, #3340 L2). The
  document is read with no fallback (`self_keys::self_keys_strict`) — after a
  raise `#key-0`/`#key-1` are the retired keys — so a failed switch takes
  out every key held under an id the document does not list (all of them
  when it cannot be read; withdrawn, retired only where a successful strict
  read proves the material unlisted), ends the session, and leaves the switch owed
  (`own_key_switch::switch_owed`): `/readyz` answers 503, a pending own
  rotation stays pending (`refuse_while_switch_owed`; its retry waits), and
  `retry_owed_switch` is the one retry owner, bounded. `switch_own_keys`
  refuses retired material, so no retry brings an old key back. Never clear
  `RETIRED_OWN_SECRETS`.
  **Raising the VTA's own identity** (`vta/dids/upgrade/1.3` or `1.5` only,
  VTI-KEY-147; `did_webvh::own_raise`): the raise marker
  (`webvh_store::mark_own_raised`) is written before anything is held and
  never removed — once set, boot refuses to start on an own document it
  cannot read strictly (`own_raise::refuse_boot_if_unreadable`) and
  `self_keys` serves no key rather than `#key-0`/`#key-1`. From the publish
  the raise is in flight (`own_identity::begin_own_raise`, a set of its own,
  never cleared by an own rotation's completion): `own_keys_refused` is true,
  the session is ended, `/readyz` is 503, and only the publish asks the host
  (`asking_the_host`). Every read of the host for it — the read-back
  included — is the public log at the DID's URL, unsigned, compared whole
  (`own_raise::read_host_log`); never a `did/info` signed by a level-1 key.
  It leaves flight through `own_raise::switch_in` (forced switch after the
  commit), or, for a withdrawn raise at boot, once a read shows the base. A
  held own raise is published again while the base is served, with capped
  backoff and a stop on a declared refusal, and never withdrawn
  automatically: only `vta key-roles plans discard`, on a recorded read of
  the host serving exactly the pre-raise log, withdraws it and lifts the
  level-1 marks (`key_role_reconcile::own_raise_withdrawable`); a withdrawn
  raise that lands is taken back into flight and switched in
  (`own_raise::settle_withdrawn`). The generic reconciler skips both
  (`is_held_own_raise`); never let another path commit or adopt an own raise
  without the switch. Not started while an own rotation is pending or a
  switch is owed; `vta/dids/keys/add` refuses the own identity but ML-KEM.
  A failed switch **withdraws** what it takes out
  (`own_identity::withdraw_own_secrets`, refused like retired material but
  installable again by a switch whose strict read lists it) and retires for
  good only what a successful strict read proves unlisted; the periodic pass
  (`own_key_switch::switch_if_listed_ids_changed`) changes nothing on a read
  error while no switch is owed.
  The startup queue recovery runs inside `supervise`, past the own-rotation
  gate, and never while the keys are refused (`startup_recovery_may_run`);
  the first connect attempt claims it whether or not it ran
  (`claim_startup_recovery`), so it never runs before a later reconnect and
  deletes live traffic.
- **Code**: `vta-service/src/messaging/readiness.rs`,
  `vta-service/src/server.rs` (`MessagingConnect`),
  `vta-service/src/messaging/service.rs` (`build_messaging`,
  `connect_transport`), `vta-config/src/lib.rs`
  (`MediatorReadinessConfig`).
- **Docs**: `docs/02-vta/mediator-connection.md`.

### Delivery receipts and waking a device through its mediator
- **What**: Delivery evidence for pushes across mediators (#2553) and a doorbell
  for a device the VTA holds no wake channel for (#2663, design C). Every
  messaging service (main session, collector, watch addresses, transient
  handshake; the VTC's; `vta-sdk`'s `DIDCommSession`) is built
  `MessagingService::with_receipts` with an `AtmReceiptPacker` for its own
  profile and a receipt policy (delivery 0.4 sends none without one), so a
  message that asks is receipted to its authenticated sender only when that
  sender has standing (VTI-TRN-061): `messaging::receipt_policy::VtaReceiptPolicy`
  (a live ACL entry by the sign-in rule, a membership or relationship credential
  in any context, or `[notifications] accept_from` — never `accept_any`), the
  VTC's `notifications::inbox::VtcReceiptPolicy` (VTI-NTF-034), the SDK
  session's peer alone. Each charges the operation budget (VTI-TRN-029): the
  credential lookup to the bound of senders without standing, the receipt to the
  sender's own share. The transient handshake installs none (it pings itself). The push engine (`vti_common::trust_task_push`) asks for a
  receipt on every DIDComm and TSP attempt under the attempt's outbox key
  (`request_receipt`, `tsp_envelope`; VTI-TRN-060). Cross-mediator TSP is scoped
  `Relayed` (`TspPushTransport::delivery_scope`). The confirmation sweep runs
  with the service's `receipt_reach()` (`vti_common::outbox_store::confirmation_loop`).
  Wake: `step_up::trigger_gateway_wake` uses the ACL `DeviceBinding` wake channel
  first; with none, `messaging::mediator_wake::request_wake` sends one
  `messaging/wake/request/0.1` to the recipient's mediator naming the first
  attempt's stored id (`trust_task_push::stored_message_id`).
- **Invariants to preserve**: never install a policy that answers `true` for
  every sender (VTI-TRN-061 forbids it), and never charge a receipt before
  standing is decided. A receipt settles an entry only from the party it
  was addressed to (the delivery layer's rule, VTI-TRN-062) — never settle one
  from a payload DID. A `Relayed` attempt to a recipient not in `ReceiptReach`
  finishes `unconfirmable` and is **not** escalated (VTI-TRN-042 as amended,
  VTI-TRN-064); one to a known receipt sender escalates as before; a `Local`
  one is confirmed by the status poll as before. Never re-ring a pending wake
  request (VTI-TRN-072): one per push, an id named once is never named again.
  The wake request is fire-and-forget (VTI-TRN-074): its `#response` is dropped
  as a reply no waiter claimed; an older mediator's `trust-task-error` is
  consumed quietly by the spine (`mediator_wake::note_refusal`) and the mediator
  is not asked again for an hour — never surface it as an error. `urgency` is
  constant, never chosen by task type (VTI-TRN-071).
- **Code**: `vti-common/src/{trust_task_push,outbox_store}.rs`,
  `vta-service/src/messaging/{mediator_wake,receipt_policy,service,collector,watch_addresses,transient_handshake}.rs`,
  `vta-service/src/trust_tasks/step_up.rs` (`trigger_gateway_wake`),
  `vtc-service/src/messaging.rs`, `vta-sdk/src/didcomm_session.rs`.
- **Docs**: `docs/02-vta/task-consent.md` (*Reaching the approver's device*),
  `docs/03-vtc/credential-delivery.md`,
  `docs/05-design-notes/mobile-agent-architecture.md` §4.8.

### Admin credential cold-start
- **What**: Bootstrap the first operator without a running VTA.
- **Flow**: PNM mints ephemeral `did:key` locally → operator runs
  `vta import-did --did <temp> --role admin` offline → VTA starts → PNM
  authenticates → on first authenticated call PNM **auto-rotates** to a
  fresh `did:key`, creates the new ACL entry, deletes the temp one.
- **cnm** onboards its personal VTA the same way (`cnm setup` /
  `cnm setup --name` → grant → `cnm setup continue [<name>] --vta-did`, which
  authenticates and rotates there and then). Two alternatives: borrow an
  existing `pnm` session on the same machine to grant cnm's *own* new key
  (read-only on pnm's profile; pnm's key is used in memory once, never
  stored), or the sealed bundle (digest-pinned, unchanged). Communities get an
  identity **each** (`cnm community add` → grant at the VTC →
  `cnm community continue`, which then rotates the granted key over
  `acl/swap-key/0.1`; `cnm community rotate` does it again later). An identity
  bound to a community VTA (`--vta-did`) or shared across communities
  (`--reuse-identity`, never implicit) is not rotated.
- **Code**: `pnm-cli/src/setup.rs`, `vta-service/src/main.rs` (`import-did`),
  `cnm-cli/src/{onboard,setup,pnm_profile}.rs`.
- **Docs**: `docs/02-vta/cold-start.md` §3–6, `docs/03-vtc/getting-started.md`
  ("Administering from `cnm`"), `docs/03-vtc/bootstrap-runbook.md`.

### Deferred VTA-DID setup (non-TEE)
- **What**: Mint the PNM admin `did:key` *before* the VTA exists, so
  Terraform / scripted provisioners can bake the admin DID into the
  VTA's `admin_did` field before booting it.
- **Flow**: `pnm setup --name <slug>` phase 1 emits the temp DID to
  stdout (interactive) or as JSON (non-interactive) and persists the
  ephemeral seed under `~/.config/{pnm,cnm}/pending-vtas/<slug>/` →
  operator pastes that DID into the VTA's `admin_did` and boots →
  `pnm setup continue <slug> --vta-did <did>` finishes the handshake
  using the same ephemeral key. Multiple concurrent pending VTAs are
  allowed (distinct slugs).
- **Code**: `pnm-cli/src/setup.rs` (phase 1 + `continue` subcommand).
- **Docs**: `docs/05-design-notes/pnm-setup-deferred-vta-did.md`.

### TEE Mode B bootstrap (attested first-boot)
- **What**: One-command admin onboarding against a fresh Nitro-Enclave VTA. The
  enclave **enrols the operator's claim DID**; it mints no key and returns none
  (#2066, VTI-CLT-001/002 — a node never holds a client's private key).
- **Entry point**: `pnm bootstrap claim-did create` **before the VTA exists**
  (the key is kept in the OS keyring under its DID), then `pnm bootstrap connect
  --vta-did <did> --claim-did <claim-did> --expect-pcr0 <hex>`; `--slug` only
  names the VTA locally (default: the VTA DID's tail). Without `--claim-did`,
  connect uses the key older pnm stored under the slug (`create --slug`).
  `--vta-did` and `--vta-url` are mutually exclusive and exactly one is
  required. The DID is resolved **locally** (SCID + signed log verified on the
  operator's machine, deliberately ignoring `PNM_RESOLVER_URL`), and bootstrap
  uses the `VTARest` endpoint that document advertises — never a URL guessed
  from the DID's host, and never a fallback on resolution failure. `--vta-url`
  is the explicit alternative when the log is not yet resolvable; it gives up
  identity pinning, and `pnm` learns the DID to sign from `GET
  /bootstrap/request` (safe to trust only because a pinned image refuses a
  claim naming a DID other than its own).
- **Transport**: REST `POST /bootstrap/request` (unauth, rate-limited), wire
  version 2 (`vta_sdk::tee_bootstrap`). Version 1 is refused with an upgrade
  hint — a clean break, no compatibility window.
- **Claimant**: only `tee.bootstrap_claim_did` — an Ed25519 `did:key` the
  operator minted (key in the OS keyring only) and delivered in the baked config
  or the tenant overlay — may claim; the claim names it as `clientDid`, names
  the target `vtaDid`, and carries `claimSignature` over
  `vti/bootstrap-claim/v2\0 ‖ pub ‖ nonce ‖ vtaDid` (verified before the lock).
  Unset admits nobody. The claimant and the VTA DID are checked **before** the
  carve-out, so a stranger or a claim for another VTA gets 403 whatever the
  carve-out's state. In a fleet build the parent delivers the claim DID, so it is
  in the attested config digest — a `403` at the real operator's `connect` is
  the substitution signal (VTI-CLT-016).
- **What is written**: an ACL entry for the claim DID itself — `Admin`,
  unrestricted, **no expiry**, a bootstrap entry with `claimBy` = now + 24h
  (VTI-CLT-014, VTI-ACL-059), written by the first-boot authority
  (`createdBy` `tee:mode-b`). The answer (`FirstBootAck`) is the
  attested acknowledgement: no key, no bundle.
- **Then**: `pnm` mints the long-term `did:key` locally, persists it staged
  under the claim (`bootstrap-handover:<claim DID>`, never the slug), and as the
  claim DID rotates the entry onto it with `acl/swap-key` (VTI-CLT-025 – 030),
  which clears `claimBy` and keeps everything else. It confirms by
  authenticating as the new key **and** reading its entry back — an admin entry
  `createdBy` the first-boot authority (or, from before the withdrawal, the
  claim DID) — then installs it as the slug's session and
  destroys the claim key (VTI-CLT-033 – 036). Only a resumed run reuses a staged key;
  a fresh acknowledgement always mints (VTI-CLT-036, the #3248 class). The short
  window is `claimBy`, **never `expiresAt`**: a rotation preserves expiry exactly
  (VTI-CLT-029), so an expiring bootstrap entry would leave the VTA's only admin
  expiring. Until claimed the entry writes for no other subject
  (`writerUnclaimed`, VTI-ACL-053). An interrupted run is resumed by re-running
  `connect` (410 + the slug already registered after a verified ack) before
  `claimBy`, when the entry lapses.
- **Trust anchor**: Nitro attestation quote committing to the client's
  Ed25519 pubkey + nonce + producer's Ed25519 pubkey via SHA-256 (unchanged),
  plus the claim signature's binding of the VTA DID. `--expect-pcr0` pins the
  enclave image and is the anchor this path requires; `--expect-pcr8` is
  an additional pin, never an anchor on its own — it measures the signing
  certificate, not the image.
- **Carve-out**: Single-use. `BOOTSTRAP_CARVEOUT_CLOSED_KEY` flips on
  first success; subsequent calls return 410. It closes server-side **before
  the acknowledgement is returned**, so every client-side pin must be
  syntax-checked before the POST — a malformed `--expect-pcr0/8` caught at
  `check_pcrs` is caught after the VTA's one and only first boot has been spent.
- **Code**: `vta-service/src/routes/bootstrap.rs`, `vta-sdk/src/tee_bootstrap.rs`,
  `vta-service/src/operations/acl.rs` (`swap_acl`, `rotate_claim_onto`),
  `pnm-cli/src/bootstrap.rs` (`run_connect`, `hand_over_claim`), `vta-tee/src/`.
- **Docs**: `docs/05-design-notes/sealed-bootstrap.md` (*Mode B since #2066*),
  `docs/02-vta/tee-architecture.md`.

### DIDComm challenge-response auth
- **What**: Session initiation for any authenticated call.
- **Endpoints**: `POST /auth/challenge` → challenge + session_id;
  `POST /auth/` → JWT access token (15m) + refresh token (24h);
  `POST /auth/refresh` → rotated access + refresh tokens.
- **Wire** (`POST /auth/` content-negotiates on the body shape; all paths
  converge on `vti_common::auth::handlers::handle_authenticate`):
  - **DI-signed Trust Task (canonical REST)** — a plain JSON
    `auth/authenticate/0.5` document (or `0.4` / `0.3`, still served under
    their own 4,096- and 2,048-character `principal` bounds; 0.4 admitted a
    post-quantum `did:key` — trust-tasks-tf #1552 — and 0.5 admits 8,192, a
    post-quantum `did:peer` — trust-tasks-tf #1648; `sessionKey` stays at
    4,096; each version is parsed by its own generated type,
    `trust_tasks::auth::AuthenticateRequest`; the SDK sends 0.5 and falls back
    to 0.4, then 0.3, on a 401 or unsupported answer) whose holder `eddsa-jcs-2022`
    Data-Integrity proof *is* the authentication. No DIDComm packing /
    mediator needed, so a REST-only VTA (no `atm`) can authenticate. The
    proof's `verificationMethod` DID is the proven signer; `did:key`
    resolution is local. This is what `vta-mobile-core::build_authenticate`
    emits. Verified by `routes/auth.rs::verify_authenticate_proof` (mirrors
    the `step_up.rs` did-signed gate, PR #177).
  - **DIDComm v2 envelope** (via mediator) — packed message; ATM unpack
    verifies the sender (`msg.from` is the proven signer). Still supported.
  - Freshness/replay is anchored by the single-use, TTL'd challenge bound to
    the session at `/auth/challenge`; the DI path passes `created_time: None`
    (no-op freshness check), the DIDComm path enforces a 60s window on the
    envelope's `created_time`.
  - **`POST /auth/refresh` content-negotiates the same way**: a plain
    `auth/refresh/0.2` Trust Task (canonical REST) **or** a DIDComm envelope.
    Refresh carries *no proof* — the opaque refresh token in the payload is the
    bearer credential (OAuth2 §10.4 rotation), so the Trust Task path passes
    `signer_did: None`. Together with the authenticate path above, the mobile
    engine runs its whole login→refresh loop over plain REST, no mediator.
  - **Refresh-token rotation + reuse detection**: every successful refresh
    mints a new refresh token and atomically spends the presented one, so a
    token works exactly once. Each rotation leaves a hashed tombstone
    (`rotated:{sha256}`), so a *replayed* token is distinguishable from one
    this node never issued. A replay is forgiven only as a lost-response retry
    (cause `Rotated`, session alive, inside `refresh_reuse_grace()` — default
    30s; raise to 60s if real clients retry later than their HTTP timeout
    allows — **and** the tombstoned
    successor still unspent), in which case the same pair is re-served without
    rotating. Otherwise it is reuse: the session is revoked (killing every
    descendant token) and `AuthAuditEvent::RefreshReuseDetected` fires at
    `error!` with `security_alert = true`. The caller sees the same 401 either
    way, so detection isn't an oracle. Tombstones are reaped on time only
    (`rotated_at + refresh_token_ttl`), never alongside their session —
    post-revocation replay is the case most worth catching.
  - **A fresh login retires the previous refresh token**: `/auth/refresh`
    authorises from the `refresh:{hash}` index alone and never consults
    `session.refresh_token`, so overwriting `session:{did}` on login did *not*
    retire the old token — it left a second live chain that, sharing no token
    with the first, never replayed and so was never detected. `handle_authenticate`
    now claim-and-deletes the prior token's index entry and leaves a
    `Superseded` tombstone. That cause is excluded from the grace window on
    purpose: a client that just logged in holds its new token, so honouring a
    replay there would hand the new token to a pre-login theft. Replaying a
    superseded token is **refused and audited
    (`AuthAuditEvent::RefreshSuperseded`, `warn!` +`security_alert`) but does
    *not* revoke** — unlike reuse, the retired token is already dead, and the
    usual cause is a second device still holding what it was issued before the
    user signed in elsewhere; revoking would sign out the client that is
    demonstrably current and the forced re-login would set the same trap again.
    Implements RFC 9700 §4.14.2.
  - **One live chain per session, by construction**: retiring at login is
    best-effort (a racing refresh can slip past it), so `/auth/refresh` also
    refuses any claimed token that is not the one its session *currently*
    issues — answered as `RefreshSuperseded`, same as above. Currency comes
    from a `refresh-current:{session_id}` record written only by
    `store_refresh_index` (i.e. login and rotation), **never** from
    `session.refresh_token`: the row is read-modify-written without atomicity
    (`resolve_did_session` on every DIDComm/TSP message, `touch_last_seen`,
    step-up's `update_session`), which can write an older token back into it.
    Don't gate anything on the row's `refresh_token`. The row is only a
    fallback for sessions issued before the record existed. Login writes its
    `Superseded` tombstone only when its claim wins, so it never relabels a
    `Rotated` tombstone a racing refresh just wrote (that would downgrade
    genuine reuse to a non-revoking alert).
  - **Orphan `refresh:` entries are swept**: the index has no TTL, so
    `cleanup_expired_sessions` drops entries whose session row is gone or
    whose token is not current (same record, same fallback) — hygiene, since
    refresh already refuses them.
  - **Trust-Task-wrapped responses (engine interop):** `/auth/challenge`,
    `/auth/`, and `/auth/refresh` all content-negotiate on *both* ends — when
    the request body is a Trust Task document, the response is a TT `#response`
    document (`doc.respond_with(...)`: issuer/recipient swapped, `#response`
    type, `threadId` = request id) instead of flat JSON. `/auth/challenge` also
    accepts a TT `auth/challenge/0.1` request (subject from `payload.subject`).
    So `vta-mobile-core`'s `build_*` / `parse_*` (which speak TT docs
    end-to-end) interoperate unmodified, while the SDK/CLI flat-JSON clients are
    unchanged (flat-in → flat-out). Payloads match the generated spec Response
    types exactly (challenge `{challenge,sessionId,expiresAt}`;
    authenticate/refresh `{tokens,session}`) — those `deny_unknown_fields`, so
    don't add extras like `teeAttestation`.
- **Claims**: `{ aud, sub, session_id, role, contexts, exp }`. Audience
  separates VTA from VTC — cross-audience tokens are rejected. The token's
  `role` / `contexts` are what the subject held at sign-in and authorize
  nothing: every bearer request takes them from the stored entry
  (`AuthState::current_authority` → `auth::backend::current_authority`, the
  rule sign-in uses — live, unexpired, device not disabled or wiped), so a
  revoke, narrowing, expiry or `device/disable` binds the next request
  (VTI-ACL-001, VTI-ACL-004). Never build `AuthClaims` from the token's claims.
  The intrinsic-sender path (`messaging::auth::auth_from_did`, DIDComm and TSP)
  reads the **same** rule, and so does a watch caller's standing
  (`room_key_watch::standing_of`): a disabled or wiped device is cut off every
  transport. There is no task a disabled device keeps — no answer tells a
  device its own state — so never add a per-task exception; such a sender falls
  to the zero-authority paths like any DID the ACL does not know.
- **Code**: `vta-service/src/routes/auth.rs`, `vti-common/src/auth/`.

### Context + context-admin bootstrap
- **What**: Application-scoped key hierarchy and role-scoped admin.
- **Endpoint**: `POST /contexts` (super-admin) + `POST /acl` for the admin
  grant. `cnm contexts bootstrap` does both in one call and emits the
  admin credential.
- **Derivation**: `m/26'/2'/<ctx_idx>'/<key_idx>'` — the context's BIP-32
  base path is allocated at creation and is immutable.
- **Bootstrap entries (`claimBy`)**: a setup/ephemeral admin is granted with a
  claim deadline, not a short expiry (`pnm acl create --claim-by 1h`,
  `pnm|cnm|vta contexts create --admin-claim-by 1h`; VTI-CLT-014,
  VTI-ACL-002/004). Carried as `ext["org.openvtc.claim-by"]` on the acl 0.3
  wire, set only by the writer at grant time, earlier than any `expiresAt`.
  Until its subject rotates it with `acl/swap-key` (which clears `claimBy` and
  keeps everything else, VTI-CLT-025 – 030) it writes for no other subject
  (`writerUnclaimed`, VTI-ACL-053) and lapses at `claimBy` — a removal, not a
  revocation (VTI-ACL-083). The one-time hand-off (VTI-ACL-054 – 058,
  VTI-CLT-017) is withdrawn: `--handoff` / `--admin-handoff` are hidden
  deprecated aliases (claim-by = the `--expires` value, no expiry), a grant
  asking for the marker or the rollover is refused, and stored markers are
  migrated at boot (`acl::migrate_handoff_entries`, audited
  `acl.handoff.migrated` / `acl.attestation_grant.unbound`).
- **Code**: `vta-service/src/trust_tasks/contexts.rs`,
  `vta-service/src/operations/contexts.rs`.

### Provision-integration (template-driven)
- **What**: The generic path to bootstrap any integration (mediator,
  webvh-host, app, etc.) via a DID template. **This is the canonical flow
  for anything that needs a DID + keys + optional admin credential.**
- **Consumer emits**: VP-framed `BootstrapRequest` signed by an ephemeral
  holder `did:key`. References a template name + variable bindings.
  Seed persisted at `~/.config/{pnm,cnm}/bootstrap-secrets/<bundle_id>.key`
  (0600 + Windows ACL hardening).
- **Producer returns**: HPKE-sealed `TemplateBootstrapPayload` (integration
  DID, private keys, `did.jsonl`, VC-issued admin authorization, VTA trust
  bundle) in armor with SHA-256 digest communicated out-of-band.
- **Transports** (every transport supports relayer ≠ holder):
  - **Offline file**: `vta bootstrap provision-request` / `provision-integration` / `open`.
  - **Online**: `pnm bootstrap provision-request` →
    `pnm bootstrap provision-integration`, which sends the signed
    `provision/integration/0.3` Trust Task over TSP, DIDComm or HTTPS
    (`/trust-tasks`) — `VtaClient::provision_integration` is one
    `dispatch_trust_task`. There is no REST route. Supports
    `--create-context` to create the target context inline when
    missing — same flag the offline `vta` CLI exposes. Wire
    field `createContext` on the request payload, paired
    with `contextCreated` on the response so operators
    see whether the flag actually did something. Super-admin
    only (`operations::contexts::create_context`'s auth gate).
    A caller without the Admin role is refused before the target
    context is looked up.
- **Auth model** (both transports — onion layers):
  - **Outer**: bearer token (REST) / authcrypt sender (DIDComm)
    authenticates the *relayer*. ACL-gated.
  - **Inner**: VP `DataIntegrityProof` authenticates the
    *holder*. The bundle is HPKE-sealed to the holder's X25519
    derivation.
  - Relayer and holder may legitimately differ — the air-gap
    onboarding flow relies on this. The relayer can't decrypt
    the bundle (no holder private key), and the VP signature
    can't be forged without the holder's key, so there's no
    privilege escalation. Use `e.p.msg.forbidden` for genuine
    permission failures (caller authenticated but not admin in
    the context); the standard `e.p.msg.unauthorized` code is
    reserved for actual auth failures so the CLI doesn't print
    a misleading "Token may be expired" hint.
- **did:webs integrations** (design note did-webs-in-the-vta §4, S7): the
  template var `DID_METHOD=webs` routes the mint to
  `operations::did_webs::create_did_webs` (level 1, class `service`, the
  template, `[dids] webs_service_dids`) through
  `provision_integration/webs.rs`, published at `WEBVH_SERVER` (required — no
  serverless mode). The bundle stays `TemplateBootstrap`: keys under their
  `<did>#<CESR key>` ids (the record ids, checked against the derived
  document), and `TemplateOutput::WebsKeriCesr` in place of a `did.jsonl` —
  emitted only for a did:webs, so webvh bundles are byte-identical and an old
  opener is refused it by name. Never add a provision wire member for the
  method; a spec change goes to dtgwg-trust-tasks-tf first. Tests inject the
  host through `WebsHostSource` (`provision_integration_with`).
- **At level 2/3 the caller signs the credential**: when the VTA's own DID has
  an `attestation` role, the `VtaAuthorizationCredential` is signed through
  `vta/dids/attest` as the caller, who must hold `sign-attestation` for the
  VTA's own identity (a super-admin, in practice); refused before minting,
  with the super-admin grant for a setup DID (`pnm acl delete <did>` then
  `pnm acl create --did <did> --role admin --claim-by 1h`, no
  `--contexts`) and `pnm acl update <did> --capabilities-all` in the error.
  The SDK's provision runners recognise that refusal and print the same fix
  (`vta_sdk::provision_client::grant`), and `vtc setup` reads the VTA's
  document first and prints the super-admin grant for a key-role VTA. Level 1
  is unchanged.
- **Key-role templates mint a level-2 integration** (services at level 2,
  slice 2): a `schemaVersion` 3 template goes through
  `did_webvh::key_roles::create_provisioned_identity` — the creation's own
  checks, preview, publish and commit — and seals
  `SealedPayloadV1::TemplateBootstrapKeyRoles` with the integration's
  `operational` and `messaging` keys only (VTI-VTA-033); its `attestation` and
  `update` keys are never read, let alone sealed. The plan is claimed without a
  step-up because the operator's out-of-band context grant counts as one
  (decision D5, VTI-KEY-180 SHOULD) — **only when the caller is the holder the
  signed request names**; a relayer is refused before the mint. That path is
  reachable only with a `ProvisioningGrant` from `ProvisioningGrant::for_holder`,
  whose field is private to `provision_integration` — never add a constructor
  elsewhere, and never widen it to a relayer. Authority stays a context admin.
  The creation is recorded (`dids_plans` ▸ `provision:<holder>\0<nonce>`)
  before its claim, so the same request resumes it and never mints twice
  (R2.1). The record holds the request's digest — a different request under
  the same id is `previewStale` on every branch, never handed the committed
  identity — and then the sealed answer for an hour, written by
  compare-and-set before the nonce is spent, so a lost response or a racing
  copy gets that same bundle; never re-seal a recorded answer, and never spend
  the nonce before the record. A spent nonce with no answer kept is refused
  before the mint; the sweep spends an expired answer's nonce before dropping
  it. An admin rollover (the claim rotation of the holder's bootstrap entry
  onto the minted admin, audited `acl.swap`, or the holder's retirement)
  happens only after the answer is recorded: checked before the seal
  (`acl::check_claim_rotation`), written from the `rollover:` row recorded
  with the answer (`provision_integration::rollover`,
  `acl::rotate_claim_onto`), settled by the resubmission or retried by the
  reconciler — never rotate a key-role holder before the record. The claim
  rotation keeps the entry's expiry and may only narrow it. The row names the
  bootstrap entry it was checked against (`rollover::ClaimBinding`) and
  rotates only that one; a lapsed bootstrap entry, or one that is no longer
  the entry checked, is terminal — alerted and audited once, the row dropped, never retried (#3388
  review, L2, L3). The creation's preview, record and claim run under a lock
  keyed per holder and context (`provision_lock_key`, the scope a creation
  plan supersedes within), never a process-wide one: the preview may wait on
  a hosting service (#3388 review, S1). A creation never resubmitted is settled by the reconciler past the
  lease and `CREATION_GRACE_SECS`: finished when committed here, kept and
  alerted when its host serves it, set aside only when self-published or on
  positive evidence of absence (no head **and** a 404 at both the host
  record's URL and the DID's own resolution URL, `webvh_host::did_log_url`
  (#3388 review, L1), two reads the
  grace apart, `judge_creation`) — never on an absent field, an error or a
  lapse alone; a creation whose publish was attempted is kept by the plan
  sweep until that evidence.
  `DID_METHOD=webs|scid` and `SCID_ALSO_KNOWN_AS=true` are refused before the
  mint. Level-1 templates take their old paths unchanged.
- **Agents sign nothing as the person**: a template of kind `ai-agent` (`ai-agent`,
  `ai-agent-peer`) gets its administrator entry written with the admin role less
  every `PERSONA_SIGNING_CAPABILITIES` member (`AdminGrant::WithoutPersonaSigning`,
  `vti_common::acl::without_persona_signing`). Never store the narrowed list empty:
  empty is the whole role. Every other kind keeps what its role implies.
- **Code**: `vta-service/src/operations/provision_integration/` (a module directory),
  `vta-sdk/src/provision_integration/{http,didcomm}.rs`,
  `vta-service/src/trust_tasks/provision_integration.rs` (the
  `provision/integration/0.3` Trust Task — the only way in; no REST route).
- **Docs**: `docs/02-vta/provision-integration.md`.

### Runtime service management
- **What**: Add, update, remove, or roll back the VTA's
  advertised transport services (REST + DIDComm) on a *running*
  VTA without rebuilding it, re-issuing admin credentials, or
  rotating verification keys. Generalises the earlier
  DIDComm-only protocol-management surface — both transports get
  the same `services {kind} {verb}` operations. Each mutation
  publishes a new WebVH LogEntry; `verificationMethod` stays
  byte-identical before and after.
- **Operator commands** (spec §5.1):
  - `pnm services list` — show currently-advertised services.
  - `pnm services rest {enable,update,disable,rollback}` — manage
    REST advertisement (the `VTARest` service, emitted as `#vta-rest`).
  - `pnm services didcomm {enable,update,disable,rollback}` —
    manage DIDComm mediator advertisement (the `DIDCommMessaging`
    service, emitted as `#vta-didcomm`).
  - `pnm services didcomm drain {list,cancel}` — inspect or cancel
    drain entries.
  - `pnm services report` — per-mediator inbound counts +
    per-sender last-seen mediator from the telemetry sink.
- **Brick-prevention** (§3.2): at least one transport must remain
  advertised at all times. Single source of truth in
  `protocol::invariant::would_violate_last_service`; no `--force`
  escape hatch. Disable / rollback paths consult it before any
  I/O.
- **Fail-forward rollback** (§3.5a): WebVH is append-only;
  rollback never rewinds the chain. Reads the per-kind snapshot
  store (`protocol::snapshot`, fjall keyspace
  `service_prev_config`) and dispatches into the equivalent
  forward op (e.g. `enable` rolls back via `disable`).
  Single-step per kind; REST and DIDComm rollback are independent.
- **Drain mechanics** (DIDComm only): mediator changes go through
  a fjall-persisted drain set with a 30-day TTL cap and a 24h
  default. In-flight messages from senders with stale DID-doc
  caches keep landing while the new mediator picks up traffic.
  State is restart-resilient — boot replays outstanding drain
  timers via `DrainSweeper`. REST has no drain semantics.
- **Service[] ordering** (§3.3): when multiple transports are
  advertised, the canonical order is **TSP > DIDComm > REST**
  (then WebAuthn). Encoded via array order, not DIDComm v2's
  `priority` key — DID-Core resolvers walking the array pick the
  highest-preference transport first. Enforced in
  `protocol::document::sort_services_canonical` at the end of
  every `with_*_service` patcher.
- **A did:webs VTA** (alpha): `preconditions::load_vta_doc_state` switches
  on the DID's method; `VtaDocBacking::Webs` carries the `WebsDidRecord`,
  whose document is derived from the stored key event stream. The patchers
  run unchanged, and `service_lifecycle::publish_patch` (which every family,
  DIDComm included, publishes through) designates the patched `service[]`
  as the whole designated service set (`protocol::webs_backing` →
  `update_did_webs`, host from the record's `server_id`, or
  `ServiceOpDeps::webs_host`), then reseeds the self-DID resolver entry.
  The version is the KEL's `<sn>:<said>`; `serverless` is always false.
  The resolver renders designations in designation order, so canonical
  order holds (creates and updates sort designations by type too); KERI's
  own endpoint services, which this VTA never writes, would render first.
  `#didcomm` (the did:webs convention) is shown to the patchers as
  `#vta-didcomm` and designated back as `#didcomm`. WebAuthn works as a
  plain service: passkey VMs live only on webvh DIDs the VTA manages. An
  identity not yet published at first boot is refused (`VtaDidNotPublished`).
- **Handshake**: `update`/`rollback`-into-update uses a *live*
  `DIDCommServiceProver` against the running service; first-enable
  spins up a transient `DIDCommService` just for the round-trip
  (`messaging::transient_handshake`).
- **Telemetry**: pluggable `vti_common::telemetry::TelemetrySink`
  trait; default impl is a ring buffer (`RingBufferTelemetry`).
  Forward operations carry an `OpContext::{Direct,Rollback}`
  parameter — rollback-dispatched ops emit
  `triggered_by: "rollback"` on their telemetry event.
- **Transport**: every operation is a `vta/services/*` Trust Task,
  over TSP, DIDComm or HTTPS (`/trust-tasks`) — `enable_didcomm`
  included, which a REST-only VTA receives over HTTPS. The SDK's
  typed methods (`vta_sdk::protocol`) map to them.
- **Code**: `vta-service/src/operations/protocol/{enable_rest,
  update_rest,disable_rest,rollback_rest,enable_didcomm,
  update_didcomm,disable_didcomm,rollback_didcomm,list,
  list_drain,snapshot,invariant,document}.rs`,
  `vta-service/src/messaging/{registry,drain_store,drain_sweeper,
  handshake,live_prover,transient_handshake}.rs`,
  `vta-service/src/trust_tasks/services.rs` (the `vta/services/*`
  Trust Tasks — the only surface; the REST routes are gone),
  `vta_sdk::protocol::{mod,services}`,
  `vta_cli_common::commands::services` (the `mediator`
  submodule was deleted in P5),
  `vta-service/src/services_cli.rs` (the offline
  `vta services …` surface — direct fjall access, no auth
  ceremony, not for TEE deployments).
- **Docs**: `docs/02-vta/runtime-service-management.md`
  (operator guide), `docs/05-design-notes/runtime-service-management.md`
  (spec). The earlier `didcomm-protocol-management.md` docs in
  both directories are superseded redirects.

### Sealed-transfer envelope format
- **Inner**: CBOR-serialized `SealedPayloadV1` enum variant.
- **Cipher**: HPKE base mode, X25519-HKDF-SHA256 + ChaCha20-Poly1305.
- **Framing**: OpenPGP-style ASCII armor with Bundle-Id, Chunk, Digest-Algo
  headers (bound to AAD) and CRC24 line checksum.
- **Producer assertion** (one of):
  - `DidSigned` — Ed25519 signature over
    `DID_SIGNED_DOMAIN_TAG || client_x25519_pub || bundle_id`. Default.
  - `Attested` — Nitro attestation quote. Verified via
    `vta_sdk::attestation::verify_nitro_assertion` (feature-gated).
  - `PinnedOnly` — OOB digest is the sole integrity anchor. Dev/test only.
- **Code**: `vta-sdk/src/sealed_transfer/` (bundle, hpke, armor, verify).

### Signing oracle
- **Where the signature comes from**: the bytes a JWS or an `eddsa-jcs-2022`
  proof or an SSHSIG signs, the opaque-signing framing, and the Ed25519 and
  P-256 signature itself are `vta-signing`'s — the same code a service that
  signs with its own keys uses — and `operations::sign_formats` is a thin facade
  over it plus the certificate reader, the CSR builders and the did:scid form.
  What stays in `operations::keys` is everything around a signature: the gates,
  key custody, the quota and the audit row, all in `sign_payload_recorded`.
  Never hand-roll Ed25519/P-256 signing in an operation; build the bytes with
  `vta_signing` (`prepare_*`), sign through `sign_payload_recorded`, and finish
  the artefact with `vta_signing` (`finish_*`). `sign_characterization_tests`
  pins the outputs for a fixed key.
- **What**: Remote signing without key export.
- **Endpoint**: `POST /keys/{key_id}/sign` — payload + algorithm
  (EdDSA or ES256). Key derived BIP-32 → signature → memory zeroized.
  Derivation goes through `key_custody::derive_record_key`, which refuses a
  record whose path is outside its context's base.
- **DIDComm**: `key-management/1.0/sign-request`.
- **SSHSIG**: `keys/sign-sshsig/0.1` (git commit signing, `did-git-sign`) —
  the VTA builds the PROTOCOL.sshsig signed data from a digest + namespace and
  signs it as `SigningDomain::ProtocolDefined`, so it is not a general oracle
  and is gated on its own `sign-sshsig` capability (`sign` also accepted).
  Never let it sign caller-supplied bytes; that would make the narrow grant
  equal to `sign`.
- **JWS and certificate requests** (the VTC's VTA-held verifier identities,
  `vtc oid4vp attach` → `vtc_service::vta_link`): `keys/sign-jws/0.1` (an OpenID4VP request
  object) and `keys/sign-csr/0.1` (a PKCS#10 request for an EUDI access
  certificate) — the VTA sets `alg` from the key, refuses `alg`/`crit`/`b64`/
  `jwk`/`jku`/`x5u`, checks an `x5c` certifies the named key, and builds the
  JWS signing input (RFC 8785) or the `CertificationRequestInfo` itself
  (`operations::sign_formats`), signed as `ProtocolDefined`. Gated on
  `sign-jws` / `sign-csr` **only**: `sign` is not accepted, because this VTA
  frames `keys/sign` payloads and the specs say such a custodian SHOULD NOT
  widen `sign` into either.
- **Documents** (`keys/sign-document/0.1` – `0.5`: credentials, a member's
  external directory card): an `eddsa-jcs-2022` proof — or, at 0.3, an
  `mldsa87-jcs-2024` one from an ML-DSA-87 key, and from 0.4 an
  `mldsa44-jcs-2024` / `mldsa65-jcs-2024` one from an ML-DSA-44 / -65 key; the
  key decides the suite, the version whether it may answer with it
  (`vta_signing::di::DocumentSuites`) —
  made **only as the DID the document names** (`issuer` / `controller`), with a key that DID's own document
  lists under the requested purpose. That document is never taken from the
  request — `did:key` / `did:peer` from the identifier, a `did:webvh` this VTA
  minted from its own log (`persona::own_document`), else resolved. The VTA
  builds the proof configuration and the hash data (`vta_signing::di`: 64
  bytes, 96 for `mldsa65-jcs-2024`, 128 for `mldsa87-jcs-2024`), signed as
  `ProtocolDefined`. Each suite fixes its `proofValue` base — base64url (`u`)
  for the two W3C suites, base58btc (`z`) otherwise — which 0.4's and 0.5's
  schemas do not check, so the base is held in `vta_signing::di` and a proof in the other
  base is refused (custodian, SDK producer and verifier alike). A signer
  DID longer than the version's response admits is `failedPrecondition` before
  anything is signed: 2,048 characters through 0.4 (an ML-DSA-65 or -87
  `did:key` exceeds it), 4,096 at 0.5 (which every `did:key` that signs fits),
  8,192 at 0.6 (a post-quantum `did:peer`, trust-tasks-tf #1648;
  `operations::keys::SIGNER_DID_MAX_CHARS{,_0_5,_THROUGH_0_4}`). Gated on `sign-document`
  **only**; never sign a document that names no signer, already has a proof or
  has an `expiresAt` that has passed, nor one whose type
  `operations::signing_classification` classifies `UserVerified`
  (`auth/step-up/approve-response`, `task-consent/decision`: item 7a, VTI-KEY-089)
  or `MemberOnly` — `WalletSignIn` (`auth/oob/{identify,grant}`,
  `auth/signing-key/authorize`) or `OwnDevice` (`auth/step-up/approver/attest`,
  `consent/decision`, `confirm/response`, `git-ns/right/ratify`,
  `hcp/entries/confirm`, `hcp/grants/elect`, `hcp/grants/vta-answer`) — by slug in any version, fragment
  or host, nor a registry type it does not classify (an unpinned slug).
  `keys/derive-and-sign-document`, `rooms/keys/act` and `rooms/keys/seal` apply
  the same refusal. In `vault/sign-trust-task` (`vault_gate`, inside
  `sign_envelope_with_uv`): a `UserVerified` type that does not decline needs
  item 7a in **every** version and purpose, the `assertionMethod` ones
  (approve-response 0.7, decision 0.2) included, so 0.1 and 0.2 refuse it; a
  `WalletSignIn` type goes to `oob_sign_in::authorize`; an `OwnDevice` type, a
  gated slug outside the registry's request type and an unclassified registry
  type are refused. One table, read by every door: a new approval type gets a
  row there, the registry's census fails on an approval-shaped pinned type
  without one, and `operations::signing_door_census` fails on a function that
  signs with a held key without being listed as a door that reads it (or as
  not one, with why).
- **ML-DSA-87 and `keys/_shared/0.3`**: only the `keys/*` versions over
  `keys/_shared/0.3` (`list/0.4`, `create/0.3`, `import/0.4`, `show/0.3`,
  `set-exportability/0.3`, `export-secret/0.3`, `sign/0.3`, `sign-jws/0.3`,
  `sign-document/0.3` – `0.5`; `trust_tasks::key_names::vocabulary`) name `mldsa87` or
  `ML-DSA-87`. An earlier version leaves such a key out of a list, answers it
  absent, refuses it `notFound` before exporting or changing it, and refuses to
  sign with it (`keyTypeUnsupported`) — never answer with what its response
  schema cannot carry. `vta/dids/create/1.2` and `vta/did-templates/*` before
  3.3 hold the same line for `mldsa87` in a layout.
- **ML-KEM-1024 and `keys/_shared/0.4`**: the same line one step on. Only
  `keys/list/0.5`, `create/0.4`, `import/0.5`, `show/0.4`,
  `set-exportability/0.4`, `export-secret/0.4`; `vta/dids/` `create/1.4`,
  `keys/list/1.2`, `keys/add/1.4`, `update/1.3`, `keys/rotate/1.3`,
  `keys/retire/1.3`, `keys/revoke/1.3`, `upgrade/1.3`; and
  `vta/did-templates/*` 3.4 name `mlkem1024`. An ML-KEM key
  only agrees keys: the `messaging` role and a second (non-`ka`) template
  key-agreement slot admit it, it never signs, and it is derived from the full
  64-byte seed under `ml-kem-1024-key-derivation`
  (`vta_keys::derive_ml_kem_1024_slot_key`). A DID advertises it to senders
  with `didcomm_service_post_quantum` (`accept` `didcomm/v2;env=pq-hybrid`).
  The VTA adds that profile itself **only to its own DID**
  (`did_webvh::pq_accept`, on `keys/add` and `update` entries): exactly when
  `[crypto] pq_hybrid_didcomm` is on (on by default; set it to `false` behind a
  mediator before 0.64, which refuses to forward an `ECDH-1PU+MLKEM1024`
  envelope to a local recipient),
  the document lists an ML-KEM-1024 key-agreement key and the VTA holds every
  such key (loaded at boot, `server::load_own_ml_kem_secrets`; installed when
  a `keys/add` applies; on a `vta/webvh/dids/update/1.4` entry or a rotation,
  when the own completion promotes the key — the same loader, never a second
  one, never a direct TDK insert). Never add it of the VTA's own accord to a
  DID whose DIDComm someone else receives, and never republish to add it
  (post-quantum design note §9.1.1). **The one exception**:
  `vta/webvh/dids/update/1.4` with an explicit `pqHybridDidcomm: true` on a
  DID that is not the VTA's own — a VTA-managed mediator, which receives with
  the ML-KEM-1024 key it fetches from the VTA (`vta/contexts/secrets`). Only
  the explicit flag, only with a held ML-KEM key and a `DIDCommMessaging` service,
  and audited as the caller vouching for the receivers
  (`did.webvh.pq_hybrid_vouched`); a mediator before 0.64 refuses
  `ECDH-1PU+MLKEM1024` forwards. On the own DID 1.4 does not override the
  rule: `true` while the setting is off is refused naming it. A key 1.4 mints
  is staged inert and promoted only once its entry is published.
- **No published sealing key**: no DID this VTA manages publishes a key that
  sealed transfers are made to. `external/credentials/issue/0.5` seals v3 to a
  fresh ML-KEM-1024 key its request names (`sealingKey`), checked first
  (length and the FIPS 203 modulus check, `sealingKeyInvalid`) — never add a
  DID method, template slot or `update/1.4` member for one. **VTI publishes
  no X-Wing key**: one derived from the X25519 key-agreement secret gave no
  post-quantum protection, so update/1.2 and 1.3 are no longer served (their
  URIs are kept only in `policy_gate` so stored approval rules still gate
  1.4), 1.4 refuses `xwingKeyAgreement: true` (`xwingKeyNotOffered`), `false`
  and every rotation remove X-Wing methods, and a listed one is
  `derivedXWingKey` or `sealingKeyNotHeld`.
  A retirement or revocation that removes its last ML-KEM key drops that
  `accept` entry in the same entry (`vta_key_roles::render::drop_pq_hybrid_accept`,
  CONVENTIONS 0.4 §14 item 8).
- **HTTP message signatures** (`keys/sign-http-message/0.1`): an RFC 9421
  signature from an Ed25519 or P-256 key; any other key is
  `keyTypeUnsupported`. The VTA checks every covered component, requires
  `@authority` or `@target-uri` (`originNotCovered`), writes `created`,
  `expires`, `alg` and `keyid` itself and builds the base with
  `vta_signing::http_sig`, signed as `ProtocolDefined`. Never accept a
  caller-built base or a caller-chosen `alg` or `created`: either makes the
  narrow grant a general oracle. Gated on `sign-http-message` **only**. The
  audit row names components, never their values.
- **Delegated identities**: `keys/derive-and-sign*` signs as a path without a
  key record. Super-admin only, confined to `m/26'/9'`, audited with a digest
  of what was signed.
- **Attestation artefacts** (`vta/dids/attest/0.1`, VTI-VTA-009, Appendix C.2):
  an `attestation` key signs only through `operations::did_attest` — resolve
  among the identities the caller reaches, authorize by `sign-attestation`,
  parse in the spec's order, sign with **every** active attestation key
  (`keys::sign_attestation_bytes`, `KeyUse::AttestationArtefact`) into one proof
  set, record (`issued_credentials` ▸ `attest:`, never the document) and audit
  `did.attest` before answering. `sign-attestation` comes from `administrator`
  within its act scope (the VTA's own identity: unrestricted only), or from a
  DID-qualified grant on an `initiator` or `application` entry
  (`AclEntry::attestation_grants`, VTI-ACL-111). Every grant names its writer
  by **entry** (`AclEntry::entry_id`, carried by rotation; a withdrawn hand-off
  rollover's successor had its `handoff_bounds` dropped at boot and its grants
  settled unbound, `acl.attestation_grant.unbound`), never by
  subject, and counts only while that entry is live and holds
  `sign-attestation` for the identity (`operations::attestation_grants`,
  VTI-ACL-112), re-checked at every use for every identity; a renewed expired
  entry takes a new id, so its old grants stay dead. A write of the grantee's
  entry by another party needs the capability for every grant it keeps, except
  a removal-only write and a revocation. Legacy grants are bound once at boot
  (`vti_common::acl::bind_attestation_grant_writers`), failing closed. At level 2/3, `credentials/issue` and provisioning's
  authorization credential go through it from their caller
  (`vta_keys::require_attestation_authority` refuses before anything is
  minted). The internal loaders refuse an `attestation` key
  (`key_custody::require_internally_loadable`), and
  `tests/it/attestation_door_census.rs` pins every other use of the VTA's
  attestation keys — never add a signer that loads one.
- **No row, no signature** (VTI-VTA-006): the success row of every signing
  door — `sign_payload_recorded` and `record_delegated_signature` — is written
  with `audit::record_with_detail_or_withhold` before the signature is
  returned; a refused write drops the signature and answers `503`. Never make
  either best effort again. Rows recording a refusal, and rows after a
  committed change (a revocation), stay best effort: failing those protects
  nobody.

### Cryptographic posture (`vta/dids/posture/set/1.0` + `1.1`, `create/1.5`)
- **What**: a key-role identity's posture — `classical`, `hybrid` or `pq`
  (`vta/dids/_shared/0.5` CONVENTIONS §21) — set as one log entry: the suite's
  keys minted, retired keys retired for good, the DIDComm `accept` lists
  rendered, pre-rotation on, and `cryptoPosture` declared **only** when the
  whole suite is published. `create/1.5`'s `posture` (absent: `[crypto]
  posture`, else classical) starts an identity in one. `pnm did-mgmt dids
  posture --did <did> classical|hybrid|pq` previews, then applies the
  previewed plan by its `previewId`.
  A level-1 identity is raised first with `pnm did-mgmt dids upgrade --did
  <did>` (`vta/dids/upgrade/1.3`, `previousKeys: keep` by default), which the
  `postureUnsupported` refusal names.
- **Invariants to preserve**: the plan is `vta_key_roles::posture::plan`, pure;
  the service never trusts a serialised `RoleKeyChange` (the own identity's
  apply recomputes it). The VTA's own DID moves in place only from
  `classical` to `hybrid` (additive: nothing retired, the running VTA's keys
  stay first in their roles, no session ends); once the entry applies it
  loads the new ML-KEM-1024 and post-quantum TSP secrets
  (`install_own_posture_keys`). Lowering it, `pq`, or `hybrid` while
  `[crypto]` withholds the hybrid profile is
  `vta/dids:ownIdentityPostureUnsupported`. The own ML-DSA-65
  (`authentication`) and `mlkem768x25519` (`keyAgreement`) keys load
  wherever the ML-KEM-1024 ones do — boot, the messaging session, a switch —
  through `server::load_own_pq_tsp_secrets` (`self_keys::pq_tsp_keys`);
  the messaging SDK signs and opens TSP with them only where the document
  lists them. did:webs, level 3 and a level-1 raise are `postureUnsupported`. A TSP service under hybrid/pq gets one
  `mlkem768x25519` `messaging` key (keys/_shared/0.5 §10), derived on its own
  path under its own label and never from the X25519 secret (§10.4), named in
  every TSP service's `encryptionKey`; going classical retires it and drops a
  member naming it. `vta/contexts/secrets` releases its 32-byte seed as
  `u`+base64url with `keyType: mlkem768x25519` (no private multicodec exists:
  never invent one), and leaves out a key-role identity's never-exportable
  `attestation`/`update` keys rather than failing the bundle; `pq` while the own identity does not reach the hybrid
  envelope is `ownIdentityClassical`. `[crypto] posture = "pq"` is available
  (`vti_common::config::PQ_POSTURE_AVAILABLE`, on since Trust Task proof sets
  landed): under it `posture/set` and `create/1.5` require the request to carry
  a proof set with an ML-DSA member that verifies, all or nothing
  (`trust_tasks::received::pq_protected`), else `pqRequired`. Every other task
  is unchanged, so a classical operator is never locked out: `pnm auth
  upgrade-pq` moves its session onto a post-quantum did:peer whose requests
  carry that proof set. Never require the ML-DSA proof on a task that would
  leave an operator no way back. The
  operational ML-DSA-65 key (`PLAN_OPERATIONAL_ML_DSA`, on) is minted under
  `authentication` for **TSP signing only** (VTI-KEY-223), so `hybrid`
  publishes the whole suite and declares `cryptoPosture`. Once the VTA's
  **own** DID lists an ML-DSA authentication key, every reply it signs is a
  proof set — the operational key's proof and that key's
  (`trust_tasks::own_reply_keys`, `sign_as_authentication_with`;
  `vta/contexts/secrets/2.0` Conformance item 10) — because a client of that
  DID refuses a reply without the ML-DSA proof; if that key cannot sign
  (not resident, retired) a success is withheld as `cannot_sign`, never sent
  with the classical proof alone. Which key that is is read with the own key
  ids (`OwnKeyIds::reply_pq`, `self_keys::reply_pq_key`) at boot, at a switch
  and by an in-place posture change as soon as it publishes, before its keys
  load (so successes are withheld until they do) — never per reply; a
  periodic or no-op refresh sets it only by compare-and-set against the ids
  it read first (`LiveOwnKeys::set_reply_pq_if_current`); the raise reads and
  sets it under `OWN_SECRETS_LOCK`. A switch records the own document's
  version when it loads its keys and, under that lock just before storing
  them (`own_identity::switch_own_keys_at`), reads it again: moved, the load
  is discarded and done again (up to `MAX_SWITCH_LOADS`, then the failure
  path, which withdraws every id the document does not list and ends the
  session); unchanged, the ids are stored with `reply_pq` from that read. A
  post-quantum key the document lists that cannot be loaded fails the switch
  (`server::load_own_pq_tsp_secrets_strict`), never left out as if unlisted;
  `switch_after_replace` ends an owed session on any failure. Both are
  intended fail-closed behaviour: a load error, also in a raise's activation
  window, fails the switch closed and it stays owed and is retried; and the
  strict load is all or nothing, so a listed key that cannot be loaded
  withholds successes rather than letting the switch retire anything. The
  reconciler's completion of an own posture change (only that) runs the same
  post-raise steps, and the periodic own-key pass holds a named ML-DSA key a
  holder lacks (`own_key_switch::hold_reply_pq_key`) — and an unreadable
  key-role document reads as `Unreadable` (successes withheld), never as
  classical. Only ML-DSA-65 is minted for and loaded into the own identity; a
  document listing only an ML-DSA-44 or -87 authentication key is
  `NotSignable`. A classical own DID still signs one proof.
  A request's ML-DSA proof is required only as above
  (`pq`), never elsewhere, and the published-algorithm rule (VTI-KEY-222,
  attestation only) is never applied to authentication proofs
  (`dids_posture_tests` holds this). Never change an existing attestation key's
  algorithm; a new one is mldsa44 unless `attestationKeyType` names a draft.
  `[crypto] posture` absent keeps today's behaviour (`pq_hybrid_didcomm`);
  `pq`, once available, derives `min_sealed_transfer_version = 3`, which an
  explicit value may only raise.
- **Code**: `vta-key-roles/src/posture.rs`,
  `vta-service/src/operations/did_webvh/key_roles_posture.rs`,
  `vta-service/src/trust_tasks/dids_posture.rs`,
  `vti-common/src/config.rs` (`CryptoPolicyConfig`),
  `vta_sdk::client::VtaClient::set_did_posture`,
  `vta-cli-common/src/commands/webvh.rs` (`cmd_did_posture`).

### Held-key guard (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233)
- **What**: the interim guard on every break-before-make key change of a DID
  whose keys a holder outside this VTA uses (`did_webvh::holder_guard`;
  design note `did-key-change-lifecycle.md`, *Interim guard*): a raise
  (`vta/dids/upgrade`), lowering a posture, `vta/dids/keys/retire` (by
  request), `vta/dids/keys/revoke`, `vta/webvh/dids/rotate-keys/1.0` and a
  `vta/webvh/dids/update` that drops or replaces a key. Run at the preview and
  again at the apply; never for the VTA's own identity, never for an
  `attestation` or `update` key (never exported), never for an apply resuming
  its own signed entry.
- **Held** = the `provisioned:` marker (collection), the
  `secrets_exported:` marker (`webvh`, written by `build_did_secrets_bundle`
  for every release), a `key.secret_export` audit row naming one of its keys
  (releases before the marker), or the configured mediator DID.
- **Invariants to preserve**: `heldElsewhere` is overridable only by an
  explicit acknowledgement — `ext["org.openvtc.holder-break"].acknowledge` on
  the versions before `vta/dids/_shared/0.6`, the typed
  `acknowledgeHolderBreak` on §22's (`upgrade/1.5`, `keys/retire/1.5`,
  `posture/set/1.1`, `vta/webvh/dids/update/1.5`, `rotate-keys/1.1`; each
  version reads only its own form, `holder_guard::acknowledged`) — audited
  (`did.keys.holder_break`) with `security_alert`. `wouldStrandTransport` (the
  mediator's DID) and `lastKeyOfRole` (a revocation leaving the role no other
  key of the type in force; a raise with `previousKeys: revoke`) have **no
  online override**; a revocation that leaves one is never blocked
  (VTI-KEY-182). Codes are `vta/dids:*` for `vta/dids/*` and `vta/webvh:*` for
  `vta/webvh/dids/*` (SPEC §8.5). §22's versions declare them: the refusal is
  the declared code with `details.holders` (`[{kind, evidence}]`) and
  `details.safeSequence` (§22.5); `upgrade/1.5`, which declares no
  `lastKeyOfRole`, answers a `previousKeys: revoke` raise `heldElsewhere`
  with no override. The earlier versions declare none, so there each refusal
  is the existing conflict with the code as its message's first word.
  `vta-cli-common::render` prints the fix for both. The SDK sends §22's
  versions and falls back to the earlier one, carrying an acknowledgement as
  the `ext` form (`VtaClient::dispatch_held_keys`). `notOwner` and
  `capabilityStranded`, also declared, are not emitted yet (baselined in
  `error_code_census`). The webvh guard runs only for a
  caller with standing over the DID, so a refusal never tells a stranger
  what holds it. The offline revoke/apply command the refusals name does not
  exist yet.
- **Code**: `vta-service/src/operations/did_webvh/holder_guard.rs`,
  `vta-sdk/src/client/dids.rs` (`dispatch_held_keys`),
  `key_roles_{upgrade,retire,revoke,posture}.rs`,
  `vta-service/src/trust_tasks/webvh.rs` (`refuse_held_key_change`),
  `vta-webvh/src/webvh_store.rs` (`mark_secrets_exported`),
  `vta-service/src/trust_tasks/dids_held_key_guard_tests.rs`.

### Approvals + task consent (DTTE)
- **What**: The single answer to "does this operation need an additional
  human decision?" One rule list keyed on **Trust Task type URI**, carried
  in the `ext` of one reserved row (`approvals`, priority 200) in the
  policy keyspace. `requires: reauth` → PDP `requireStepUp` →
  self-elevation. `requires: consent` → PDP `requireConsent` → the **DTTE**
  ceremony (Delegated Trust-Task Execution).
- **Retired, and refused rather than ignored**: `[auth.step_up]` floors and
  `[[policy.require_consent]]`. A config carrying either **fails to load**,
  with an error naming `pnm approvals require …`. Delegated step-up is
  deleted, not ported — consent binds to the payload digest instead of
  elevating a session. First boot after upgrade also deletes the stranded
  `config:require-consent` row.
- **Enablement**: rules are inert unless `policy.enforcement = true`
  (`vta-config`, default **false**, config + restart — the runtime
  config-patch registry carries only `vta_did` / `vta_name` /
  `public_url`). `[policy.approvals]` / `[policy.approver_sets]` are a
  **seed applied once**, then the stored row wins; `vta setup --from`
  cannot carry them (`WizardInputs` is `deny_unknown_fields`).
- **Runtime surface**: `pnm approvals {list,require,remove,approvers,
  explain}` and `pnm policy {list,show,upsert,delete}` — read-modify-write
  of the reserved row over `policy/get/0.1` + `policy/upsert/0.3`.
  **Trust-Task transport only**; the SDK's REST arm is unimplemented and
  no `/policies` axum route exists, so a REST client gets a 404.
- **Offline break-glass**: `vta approvals {list,remove,delete-all}` +
  `vta policy {list,delete}`. Deliberately **cannot create** a rule; daemon
  stopped; not available in TEE.
- **Ceremony**: `task-consent/request/0.1` (outbound push, VTA-signed),
  `task-consent/decision/0.2` (**the only dispatched one**, DI-signed by
  the approver), `task-consent/granted/0.1` (notice). Approver-set
  membership alone authorizes a decision — an ACL entry is **not** required
  (#907). Ceremony tasks are exempt from PDP re-gating
  (`trust_tasks/ceremony.rs`). Two digests: internal `payload_digest` keys
  storage, challenge-salted `wire_digest` is all the approver ever sees.
- **Code**: `vta-policy/src/{approvals,defaults,types}.rs`, `vti-common/src/task_consent/` (the node-neutral pending/grant store + digest, re-exported as `vta_policy::{consent,effects}`),
  `vta-service/src/trust_tasks/{policy_gate,task_consent,consent_request,
  ceremony,planner}.rs`, `vta-service/src/approvals_cli.rs`,
  `vta-sdk/src/approvals/`, `vta-cli-common/src/{commands/approvals,
  commands/policy,consent}.rs`, `vta-mobile-core/src/consent.rs`.
- **Docs**: `docs/02-vta/approvals.md` (the rules),
  `docs/02-vta/task-consent.md` (the ceremony),
  `docs/05-design-notes/approvals-convergence.md` (why one model).
- **VTC single-administrator mode** (VTI-APV-022): `[acl] single_admin_mode`,
  host-only (setup writes it; `config/patch`/import refuse it), waives a VTC
  consent **whether or not other administrators' entries exist** — the mode
  states every administrator is one person, under as many identifiers as they
  hold (dtgwg-vti-spec#55) — on the requester's operation-bound step-up,
  always `Critical`-audited and bannered; never make it patchable
  (`vtc-action-list.md` §8.5). A reduction of another administrator
  (VTI-APV-019) is not consented in the mode: it takes the unopposed path
  (gesture, notice, `Critical` row) and keeps its cooling-off. It also waives
  git separation of duties (rule 7) on the same terms (`git_ns::single_admin`):
  step-up bound to the signed document, `SingleAdminMode{selfGrantWaived}`
  written before the record or the operation is refused; the record is marked
  `singleAdmin` and counts for the invariants. And it lets an unrestricted
  administrator edit its own entry (VTI-ACL-052 item 3,
  `acl::single_admin::authorize_self_edit`, `SingleAdminMode{selfEditWaived}`),
  never leaving no unrestricted entry; any subject may change its own label
  alone (item 2, `VtcAclEntry::label_set_by_subject`).
- **The VTC differs: it parks, the VTA re-sends.** A consent-gated VTC
  operation is stored as an action and runs itself on the N-th approval — see
  *VTC administrator action list* below. The VTC has no rule list yet; its
  approval rules are fixed in code.

### External accounts (`external/*`)
- **What**: The VTA holds identities at clouds and third-party services; a
  bound integration (a VTC storing room files) gets only a short-lived,
  downscoped credential, sealed to it. Served models: `s3-static-presign`
  (presigned URLs; the secret never leaves the VTA) and `static-secret` with
  the `stripe-shared-payment-token` driver (a Stripe restricted key the
  payments subsystem uses itself; never brokered, nothing is issued).
- **Invariants to preserve**: management needs `external-accounts-manage` in the
  account's context (act scope); issuance checks, in the spec's order, at
  0.5 the request's `sealingKey` first (item 0, `sealingKeyInvalid`, before
  the binding) and an ML-DSA signer where the caller's document lists one under
  `authentication` (`permissionDenied`; resolution failure refuses), then the
  binding (the authenticated caller, never a payload DID — an unbound
  caller and an unknown account get the same `notFound`) → `external-auth-use`
  → account state → scope ⊆ ceiling → TTL → rate → (0.3 / 0.4) a key-agreement
  key to seal to, before the provider is contacted. 0.5 seals v3 to
  `sealingKey` alone.
  Scope values are validated identifiers, never interpolated caller strings.
  A credential leaves only inside `SealedPayloadV1::ExternalCredential`, and is
  never logged or audited. Secrets live wrapped in `external_secrets`
  (excluded from backup) and are never returned; `providerSetupRequired` holds
  issuance until a probe that is both `ok` and `complete`. The VTA needs no inbound surface for any
  model.
- **Code**: `vta-external/src/`, `vta-service/src/trust_tasks/external.rs`,
  `vta_sdk::client::external`, `vta-cli-common/src/commands/external.rs`
  (`pnm external …`).
- **Docs**: `docs/02-vta/external-accounts.md`,
  `docs/05-design-notes/vta-external-accounts.md`.

### Room revocation (`rooms/revocations/*`, `rooms/owner/revoke`)
- **What**: A room withdraws credentials it issued before they expire, effective at its
  host at once (trust-tasks-tf #804). The room's **revocation list** — signed by the
  room, cumulative, numbered — is made by the owner's VTA (it holds the room key) and
  delivered to every host serving the room; a host holds the latest one per room and
  refuses every presentation it withdraws.
- **Invariants to preserve**: the host checks the list inside `vti_rooms::authz::authorize`
  — every task, every version, the membership credential and every chain link (a
  `subject` entry matches subject **or issuer**, `validFrom < revokedAt`) — with the same
  opaque `permissionDenied` as any refusal; never a revocation-specific code or text.
  `authorize` holds the room's gate (`revocation::gate`) shared until the
  `AuthorizedAction` is dropped and accepting a list holds it exclusively, so keep the
  value alive until the operation commits and never authorize the same room twice in one
  request. Transfer steps that present nothing are held to the list through the
  credentials recorded at begin (`revocation_tasks::hold_transfer_step`). A list is
  accepted only room-signed (method under the room's DID), higher sequence, append-only;
  the deliverer is checked against the **held** list. Hosts read the list from the
  payload **as received** (a generated-type round trip rewrites its timestamps). The VTA
  keeps the list with the room key (`room_groups`, `room-revocations/<roomId>`), signs one
  list per sequence under `room_revocation::signing_lock`, through the gated oracle, and
  delivers it before answering `rooms/owner/register`. `group/remove/0.4` withdraws
  first, then advances; a private room is never withdrawn per member — 0.4 drops its
  leaf alone and answers `withdrawn: false` (trust-tasks-tf #975).
  `register/0.2` answers success once the host took the registration, with
  `revocation.status` `inForce` only when the host answered with the list's head; a
  `pending` list is retained (room, host, sequence, persona) **before** the delivery and
  redelivered by `trust_tasks::room_list_delivery`, the one retry owner — latest list,
  capped backoff + jitter, never a `refused` one. A pending removal's list refused on
  redelivery is settled by `group/remove/0.4` item 8 at **every** version and task
  (`HostCall::settle_refused_list`): only `listInvalid`/`entryNotPermitted`/
  `sequenceConflict` discard the list (and only while still held); the request is then
  refused and never goes on to its own work — `earlierRemovalRefused` at `remove/0.4`,
  `add/0.3` and `renew/0.2` (trust-tasks-tf #824) and at their #1552 successors
  `remove/0.5`, `add/0.4` and `renew/0.3` (the same handlers), the only versions served;
  its `details.member` is bounded as the asked version bounds it (2,048 / 4,096). A pending
  removal with no list (a private room's) is settled by item 8.3 alone. `AdvanceCodes`:
  every version stages `hostUnreachable`; `add/0.3`/`0.4` and `renew/0.2`/`0.3` give
  `hostRefused` `{code, reason}`, only `remove/0.4`/`0.5` gives it `{stage, code}`.
- **Code**: `vti-rooms/src/{revocation,revocation_tasks,authz}.rs`,
  `vti-rooms-dtg/src/lib.rs` (`verify_room_signed`, `credential_facts`),
  `vti-rooms-host/src/files.rs` (`handle_revocations`, the held transfer steps),
  `vta-service/src/operations/room_revocation.rs`,
  `vta-service/src/trust_tasks/{room_owner,room_owner_revoke,room_owner_group,room_list_delivery}.rs`,
  `vtc-service/src/rooms/departures.rs` (`remove_member`).
- **Docs**: `docs/02-vta/data-rooms.md` (§6), `docs/03-vtc/community-rooms.md`.

### Room retirement (`rooms/owner/retire/0.1`, VTI-VTA-021, VTI-KEY-064)
- **What**: the room's owner ends the room for good through the VTA holding its keys:
  the final revocation list (every live entry plus one `room` withdrawal) delivered to
  every host named, the room's `did:webvh` deactivated, collection / watches / group
  state ended, every room key destroyed. `pnm rooms retire <room> [--yes]`.
- **Invariants to preserve**: authority is the room's own chain — `credentialWrite`, the
  room scope, a key the caller may name and the owner persona's `admin` grant
  (`HostCall::as_owner`), exactly as `revoke` — **never** delete-identifier or
  context-admin authority over the room's DID (VTI-VTA-021), and nothing in
  `did_webvh::deactivation` checks who asks, so no other caller may reach it without
  deciding that itself. Order is the spec's: `noSigningKey`, `noAuthority`,
  `notDeactivatable` before anything is signed (a serverless log under pre-rotation is
  `notDeactivatable`: its deactivation is two entries and `logEntry` carries one). The
  named key must be the room's own (`room_retirement::key_belongs_to_room`: its public
  key that of a method under the room's DID that the room's held document — the log this
  VTA keeps, a `did:key` from the identifier — lists under `assertionMethod`, compared by
  key material, never id or name), else `noSigningKey`, checked again in `begin` before
  the first write — never mark, sign with or destroy a key on "the caller may name it"
  alone. `key_belongs_to_room` returns the matched method id; `begin` keeps it in the
  record (`verification_method`) and the final list's proof names exactly it
  (`revocation::sign_next_as` takes the method; `RoomKeySigner::with_method`; the released `sign_next` keeps its signature and names `#key-1`) — never the
  template's `#key-1` by assumption, or every host refuses the list while the room is
  deactivated and its keys destroyed. A record without it (kept before) is re-derived by
  `resume` while the key exists and kept; failing that the final list is refused, never
  signed under another method. `revoke` and `group/remove` name the matched method too
  (`revocation::list_method`), `#key-1` only for a room whose document is not held. The
  room's keys marked **retiring** as the first write (`room_retirement::begin`: one
  `keys` batch of `room_retiring:{did,key,ns,scid}:` marks — the room DID, so every
  `<room DID>#…` record whatever its name, the signing record, the DID's owner
  namespace, the log's SCID — never removed; a mark already held for another room refuses
  the whole batch, nothing written, answered `noSigningKey`, never overwritten), then the
  retirement record
  (`room_groups` ▸ `room-retired/<roomId>`, backed up, never removed), all **before**
  signing. A marked key is out of force at every door: `key_custody::key_out_of_force`
  (signing of every kind, export, key agreement, derivation; `sign_payload_bytes`
  reads it again after the signature is made and drops one a mark overtook) and
  `did_webvh::update::keys::derive_secret_for_handle` for the log (`key_refusal` reads
  the owner namespace from the storage id and from the record's `owner_handle`; it and
  `log_key_refusal` first ask `any_mark`, one bounded `scan_raw` of `room_retiring:`, so a
  key load pays the per-key mark reads only while some mark exists — a failed scan reads
  as yes). Inside
  `begin` and `resume`, the moment the marks are written (`mark_and_stop`, also after a
  failed batch whose room mark reads as held), collection for the room DID stops
  (`room_retirement::stop_collection`: identifier lock, `stop`, `kick`), before the record
  is kept or anything signed; the collector's `may_open` and `candidates` skip a DID
  marked retiring (`did_marked_retiring`, `keys` alone; in `candidates` an unreadable mark
  skips that DID with a `security_alert`, never failing the pass). A session already open
  holds the room's secrets in its own TDK resolver, which the marks do not gate; its
  `watch_key_force` sees them through `key_out_of_force` in the session fingerprint and
  cancels it within `KEY_FORCE_POLL` (1 s) even without the stop. Only a `RetirementPass` — private field, made only by the crate-private
  `room_retirement::{begin,resume}` (`begin` refuses an existing record; `resume` reads
  the kept record itself, never a caller-built one; the module is `pub(crate)`) —
  admits the room's keys, only for the future its `run` scopes (a task-local, never a
  spawned task): the final list and the deactivation. Never add a constructor, never
  run anything else under it, never clear the marks; then the final list signed under
  `room_revocation::signing_lock` and kept in the record before delivery; each delivery
  retained before it is attempted; the deactivating entry signed and kept before it is
  published; keys retired last. From the record's existence every other `rooms/owner/*`
  act is refused in `room_owner::require_owner_room_scope` (`refuse_retired_room`: the
  task's declared `noSigningKey`, else `permissionDenied`; a store error refuses) —
  never let a new owner task skip that gate. A repeat answers from the record (same
  `retiredAt`, list, head, deactivation; nothing signed) after re-checking the caller
  against the record's key name and trust context, and redelivers the kept list; a
  part-finished retirement resumes from the record and never signs a second final list
  or entry (`RetrySafe`). `room_list_delivery` is the one retry owner for the list's
  deliveries, a hosted deactivation's publish (`republish_due`) **and a part-finished
  retirement** (`resume_due`, at boot and every sweep — no repeat needed): the record
  keeps the request's `hosts` (`#[serde(default)]`; a record from before has none and
  waits for a repeat) and `handed_off` (hosts whose delivery is retained or settled),
  and both the request and the sweep run items 4 – 8 through one implementation,
  `room_owner_retire::carry_on`, under `room_retirement::lock` (the sweep takes
  `try_lock` and skips a busy room, `Resumed::Busy`) and the pass from `resume` — never
  copy those steps. The final list is signed with `signing_key_record`, the stored id,
  never `signing_key_id` (a name resolves against whoever asks: a later bare record of
  that name, or the caller's namespace the sweep lacks), and `method_of_record` is
  re-checked against the kept `verification_method` just before signing. The sweep signs
  as an admin of exactly the **stored key record's** own context (`key_authority`, as
  `acting_as` reads a persona's — never the record's `key_context` copy) and delivers as
  the record's `persona`; never widen either. One it cannot sign (`Resumed::Unsignable`)
  backs off with a `security_alert` warn and is never dropped; store hiccups are
  `Pending`, no alert; `rooms.owner.retire.resumed` is audited only on a pass that moved
  the record. A repeat delivers to its hosts plus every kept undelivered host
  (`with_undelivered`), answering for its own. A delivery whose `retain_delivery` fails
  is **not sent** (R2.1), and `carry_on` stops before item 6 (`Stopped::Undelivered`: the
  request answers `taskFailed` with the deliveries in `details`, the sweep `Pending`) —
  never send without a retained record, never deactivate before every kept host is
  handed off. A host past `MAX_HOSTS` — or one whose `keep` failed, so not durably kept —
  is not kept but is still attempted whenever its `retain_delivery` succeeds (that
  delivery is its own retry owner); if the retain fails it is not sent, is answered
  `unreachable` with a warning that nothing carries it on (repeat naming it), and never
  holds the retirement back — waiting for a host no one carries on would protect nothing.
  Such a host retained but not answered is redelivered by the sweeper after the
  deactivation, and that host may refuse it. A repeat of a complete record answers from
  the record (success, `unreachable` for such a host) and is audited as a repeat.
  `details.deliveries` of a stopped item 5 holds the request's hosts, then every other
  host delivered to whose outcome is `unreachable`. A deactivating entry that fails to
  sign after the record is `taskFailed` (recorded, list signed and retained for every
  host), never `notDeactivatable`, which says nothing was signed. Deactivation failures
  are typed (`did_webvh::deactivation::deactivate_classified` →
  `DeactivateFailure::{Store, Refused}`, classified at each `map_err`) — never classify by
  message: only true reads and writes (the key store, the seed store, a KMS: an
  `AppError::Internal` from derivation, `update::keys::derivation_failure`) are `Store` →
  `Pending`; deterministic key failures — a seed generation whose archive no longer
  decrypts (`vta_keys::seeds::UndecryptableSeedGeneration`, a key derivation error), a
  refused path, a public-key hash — are `Refused` → parked with `security_alert`. A failure
  inside `sign_next_as` cannot be told apart (the proof library wraps the oracle's error
  into a string), so it stays `Unsignable`. `Pending` escalates from `info` to `warn` after
  `PENDING_WARN_AFTER` (5) consecutive failures. Downgrade limit: `hosts` and
  `handed_off` are skipped when empty, but a record holding them does not read in a
  build before them (`deny_unknown_fields`). A final
  list that fails to sign after the record is `taskFailed` saying the retirement is
  recorded, never `noSigningKey`; every `noSigningKey` is one message, never saying
  a retirement exists. Keys: the signing key's record and every record under the
  room DID or in its owner namespace (`room_retirement::room_key_records`, the whole
  of `key:` read, no name pattern or cap) through `key_custody::delete_key_record`, every log handle's derivation path
  tombstoned (`key_custody::retire_derivation_path`) and superseded — the webvh record
  and log are kept (withdrawing them is an administrator's act). `reason` is never
  stored, logged or audited.
- **Code**: `vta-service/src/trust_tasks/room_owner_retire.rs` (+ `room_owner_retire_tests.rs`),
  `vta-service/src/operations/room_retirement.rs`,
  `vta-service/src/operations/did_webvh/update/deactivate.rs`,
  `vta-service/src/trust_tasks/{room_owner,room_list_delivery}.rs`,
  `vta_sdk::client::VtaClient::room_owner_retire`,
  `vta-cli-common/src/commands/rooms/owner.rs` (`cmd_rooms_owner_retire`).
- **Docs**: `docs/02-vta/data-rooms.md` (§10.7).

### Hidden-vetting PCS engine (`vta/pcs/*`)
- **What**: The VTA holds its principal's PCS keys and runs every member-side
  hidden-vetting operation — an applicant's application, attestation receipt
  and proof; a vetter's enrolment, token drip and attestation — so a client with
  no PCS implementation (a mobile wallet) can take part. The client carries the
  messages to the community and the other party; the VTA never talks to the
  community itself (yet). Design §13 C7.
- **Invariants to preserve**: **no `usk` is stored or returned** — each member
  key is re-derived on every use from a path allocated under its context's base
  (VTI-KEY-030), through `key_custody::derive_pcs_member_seed` (custody rules 3
  and 6), domain-separated from the Ed25519 node at that path. One vetter key
  per (context, community) for life; a second member DID is `memberMismatch`.
  No task returns a key, a class credential, an unspent token or blinding
  state; everything secret is wrapped under the seed-derived KEK in
  `pcs_engine` (backed up). `pcs-vetter` / `pcs-applicant` are never `sign` and
  `application` derives neither. Audit never pairs a vetter with an applicant
  identifier, tag or statement metadata. The community-side verifier
  (`vti_vetting_pcs::verifier`) is authoritative for the wire; a spec that
  disagrees with it is the one to fix (`idBinding` is hex, not multibase).
- **The member's events engine** (`vta/pcs/member/*`, VTI-EVT-212 – 215, 230;
  `operations::pcs_member`): one key per (context, community) whose seed comes through
  `key_custody::derive_pcs_events_seed` under its own domain (`vta/pcs/events-key/v1`, custody
  rule beside the vetting key's) — never the hidden-vetting key. Blinding state and class
  credentials wrapped in `pcs_engine`; an anonymous document signed by a one-time `did:key`
  dropped before the answer, a persona document through the oracle, never as the member's own
  DID. Audit names the community only — never the event, tag or persona. `attest/0.2` adds the
  anonymous board posts (VTI-EVT-253: `board{Propose,Note,Withdraw}`, the payload naming the
  board and never the event, `notAnonymous` off an anonymous roster); its `feedbackAnswer` is
  refused `operationInvalid` until built. 0.1 stays served, without board operations.
- **Code**: `vti-vetting-pcs/src/{vetter,applicant,snapshot,events}.rs`,
  `vta-service/src/operations/{pcs,pcs_member}.rs`, `vta-service/src/trust_tasks/pcs.rs`
  (+ `pcs_tests.rs`, the end-to-end run against `vtc::Vtc`),
  `vta-keys/src/custody.rs` (`authorize_pcs_derivation`),
  `vta_sdk::client::pcs`, `vta-mobile-core/src/pcs.rs`.
- **Docs**: `docs/02-vta/pcs-engine.md`.

### Witnessed party (`vta/witness/*/0.2`)
- **What**: The VTA is the participating party of a `witness/session/0.2` for its
  principal: `open` returns the `witness/session` document signed as the
  relationship DID, `present` verifies the witness's session answer and returns
  the signed `witness/session/submit/0.2` (relationship presentation, and under
  the member link the member presentation in its own `memberPresentation`), `accept`
  verifies the VWC and stores it with its evidence, and `list` (`vta/witness/list/0.1`)
  reads stored VWCs back with that evidence exactly as stored. **The client carries every
  document** from the relationship DID — the witness checks the transport-proven
  sender against `issuer`, and that DID's one mediator socket is the client's.
- **Invariants to preserve**: the VTA never contacts the witness and never signs
  as itself; keys come through `operations::persona::persona_key_for` (a
  `did:peer` relationship DID included) plus `keys::require_key_nameable`, and
  every signature is `ProtocolDefined` through the oracle — `witness-request`,
  never `sign`. Every handed-back document is checked against the session record
  (type, issuer = witness, recipient = relationship DID, thread, witness proof)
  before it is read — `VerifiedWitnessAnswer` / `VerifiedWitnessOutcome` are the
  only way in. `sessionUnknown` is one answer whatever the cause. The record
  (`witness_sessions`, not backed up, swept) holds no presentation or challenge;
  audit never names a member DID. Only 0.2 is served, and a session record is
  continued only by the version that opened it (a record whose session document
  is not `witness/session/0.2` is `sessionUnknown`); the `ext["org.openvtc.witness"]`
  carriage is retired, never read or written. `list` returns only active entries
  in contexts the caller may act in; an unknown or unreachable DID filter is an empty
  page, never an error; evidence comes from the vault entry's `witness:session` /
  `witness:outcome` tags, never rebuilt or re-signed.
- **Code**: `vta-service/src/operations/witness.rs`,
  `vta-service/src/trust_tasks/{witness,witness_tests}.rs`,
  `vta_sdk::client::witness`.
- **Docs**: `docs/02-vta/witness-party.md`, `docs/06-witness/README.md`.

### Vault archival lifecycle (archive / soft-delete / restore / purge)
- **What**: Full lifecycle for **both** VTA stores — the password
  vault (`vault:` keyspace, `vti_common::vault::VaultEntry`) and the
  credential store (`cred:` keyspace, `vta-service::vault::model::
  StoredCredential`). Adds archive (reversible hide), a **recoverable**
  soft `delete` (tombstone + grace window, default 30d via
  `VaultConfig.grace_days`), `restore` (undelete within grace),
  `purge` (irreversible), and `delete --force` (immediate hard delete).
  Archival state (`VaultStatus {Active,Archived,Deleted}`) is orthogonal
  to a credential's *validity* (`CredentialStatus`); non-Active entries
  drop out of list/query and are refused for use (release / proxy-login
  / sign / present).
- **Trust Tasks** (openvtc 0.1 extensions): password vault
  `vault/{archive,unarchive,restore,purge}/0.1` (`VaultWrite`);
  credential store `vault/credentials/{archive,unarchive,delete,restore,
  purge}/0.1` gated on the **new `CredentialWrite`** capability (removing
  a holder's credentials is higher-trust than receiving them).
  `vault/delete/0.1` body gained `force: bool`; response `graceUntil`
  is now a real deadline.
- **Sweeper**: `vault_sweeper::sweep_expired` (storage-thread interval,
  alongside acl/consent sweepers) hard-purges grace-expired tombstones in
  both stores; credential purge tears down the `idx:` secondary index via
  `vault::storage::delete`.
- **Audit**: every vault Trust Task (read or write, success or denied) is
  audited **once at the dispatch spine** (`vault.*` / `vault.cred.*`
  actions); the operator `reason` lands in the audit row's new `detail`
  field (`audit::record_with_detail`).
- **Brick-prevention**: `upsert` refuses to overwrite a non-Active entry
  (would wipe lifecycle state); `restore` re-checks the grace window
  before writing; non-Active entries conflate to `not_found` on the
  consumer use paths (enumeration resistance).
- **Code**: `vti-common/src/vault/mod.rs` (`VaultStatus`, lifecycle
  methods, `LifecycleError`), `vta-service/src/trust_tasks/{vault,
  cred_vault,mod}.rs`, `vta-vault/src/{model,status,query,
  present}.rs`, `vta-sweepers/src/vault_sweeper.rs`,
  `vta_sdk::client::vault`, `vta_cli_common::commands::{vault,cred_vault}`
  (`pnm vault {archive,unarchive,restore,purge}`, `delete --force`,
  `list --status`; `pnm cred-vault {receive,query,get,archive,unarchive,
  delete,restore,purge}` — the credential store's operator surface).

### Backup / restore
- **What**: Encrypted full-state dump + restore, portable between plain,
  hardened and TEE VTAs in any direction.
- **Surface**: the descriptor Trust Tasks (`vta/backup/*`), super-admin,
  over an end-to-end transport only. There is no inline REST route.
- **Export** walks `vta_keyspaces::BACKED_UP` and dumps every row (format
  `vta-backup-v2`) — no per-keyspace collector, so listing a keyspace *is*
  backing it up. Rows in `ENVIRONMENT_BOUND_ROWS` (`keys ▸ tee:*`,
  `hardened:*`, blinded persona indexes, daemon tokens) stay behind; the
  target re-creates its own. Internal keys are never carried (their records
  are, and the restore reports them lost). `every_backed_up_keyspace_
  survives_a_round_trip` holds all of it across the eight env pairings.
  External-account secrets are not carried either: the boot forgets each
  restored account's `secret` and sets `providerSetupRequired`
  (`vta_external::store::forget_secrets_after_restore`).
- **Import never writes the live store.** It *stages* the payload in
  `bootstrap` sealed under a key derived from the **restored** seed, commits
  that seed the target's way (`RestoreCommitter`: secret store, or one
  KMS-sealed row in an enclave), and re-execs. Each binary applies a pending
  restore (`restore::apply_pending_restore`) as soon as it knows its seed and
  storage key, before anything else reads the store. Do not apply a restore in
  place: the storage key is a function of the seed. See
  `docs/05-design-notes/backup-restore-portability.md`.
- **TEE**: the restore reserves the restored DID's anti-rollback counter at
  commit, closes the Mode-B carve-out, and the boot re-baselines the manifest at
  exactly the reserved version (`integrity::rebaseline_after_restore`) — a
  replayed stage is refused.
- **Crypto**: Argon2id KDF (≥15-char password — the minimum is
  `vta_sdk::protocols::backup_management::MIN_BACKUP_PASSWORD_LEN`, the single
  source of truth every export-side guard reads) + AES-256-GCM, v2 binding the
  envelope metadata as AAD.
- **Compatibility check**: a backup of a DID other than the running one is
  refused unless `replace_identity` (`--replace-identity`,
  `ext["org.openvtc"].replaceIdentity`) — disaster recovery onto a fresh VTA,
  which always has a DID of its own. VTI-VTA-051: provenance in
  `keys ▸ restore:provenance`, a `backup.restore.applied` audit row, and
  the `vta/restore/status/0.1` Trust Task (administrators only; `pnm health`
  shows it). The public `vta/health/details/0.1` never carries it.
- **Code**: `vta-backup/src/{ops/mod.rs,restore.rs}`,
  `vta-support/src/restore_stage.rs`, `vta-service/src/restore.rs`,
  `vta-tee/src/kms_bootstrap.rs` (`seal_restored_secrets`,
  `adopt_restored_secrets`).
- **Docs**: `docs/02-vta/backup-restore.md`.
- **VTC counterpart** (P3.9): same shape for the VTC — `POST
  /backup/{export,import}` (super-admin, preview/confirm), Argon2id +
  AES-256-GCM, `check_vtc_did_compatibility` (mismatch → 409). Backs up
  14 of 21 keyspaces (the community's social state, incl. `status_lists`)
  **plus the signing key bundle** so a restore reconstitutes signing, not
  just data; sessions/passkey/install/sync/registry/config are excluded.
  The `keyspaces::BACKED_UP`/`EXCLUDED_FROM_BACKUP` partition is pinned by
  a census test. Code: `vtc-service/src/backup.rs`,
  `vtc-service/src/routes/backup.rs`. Docs:
  `docs/03-vtc/backup-restore.md`, `docs/05-design-notes/vtc-backup-restore.md`.

### Promote a serverless DID to a server-managed one
- **What**: An operator who set up the VTA serverless (no webvh
  host configured at setup time) decides later they want their
  DID published to a host. This op pushes the existing local
  `did.jsonl` to the host and flips the local record's
  `server_id` from `"serverless"` to the registered server id —
  the DID identifier is unchanged, so every existing integration
  keeps working.
- **Refused if** the DID is already server-managed (re-pointing
  a hosted DID at a different host needs coordinated teardown on
  the old host and is out of scope for this op).
- **CLI**: `pnm did-mgmt dids register --did <did> --server <id>
  [--domain <name>]` (online, a Trust Task). `vta did-mgmt dids register …`
  (offline; daemon must be stopped, fjall lock; not available in TEE).
- **Code**: `vta-service/src/operations/did_webvh/register_server.rs`
  (`register_did_with_server`),
  `vta_sdk::client::VtaClient::register_did_with_server`.
- **Docs**: `docs/02-vta/runtime-service-management.md`
  (walkthrough section).

### Provision a DID into a specific hosting domain
- **What**: When the registered DID-hosting backplane serves
  several tenant domains, point a new (or being-promoted) DID at
  a specific one rather than the server's system default. Used
  by tenant-isolated multi-tenant deployments.
- **Wire**: Per-DID `domain: Option<String>` on every outbound
  webvh op (`request_uri`, `register_did_atomic`, `publish_did`,
  `delete_did`, `check_path`). The remote `did-hosting-control`
  resolves: explicit → caller's ACL default on the host →
  system default → reject with `did-management:unknownDomain`.
  Wire types `CreateDidWebvhBody/Request/Params` and
  `RegisterDidWithServerBody/Params` carry the field; v0.7
  callers and hosts that don't yet understand it serialise
  cleanly (`skip_serializing_if = "Option::is_none"`).
- **CLI**: `pnm did-mgmt dids create --domain <name>` and
  `pnm did-mgmt dids register --domain <name>`. Optional. Omit
  to use the server's resolution chain. Interactive TTY
  invocations targeting a multi-domain server *without*
  `--domain` get prompted to pick.
- **Discovery**: `pnm did-mgmt dids list-domains --server <id>`
  asks the server for `did-management/me/domains/0.1` (a Trust Task
  the VTA signs and sends) and prints the caller-scoped subset.
  Use this to find legitimate `--domain` values for the same
  server before the first create / register.
- **Code**: `vta-service/src/webvh_host.rs`,
  `vta-service/src/operations/did_webvh/{mod,servers,host,register_server}.rs`,
  `vta-service/src/operations/did_webvh/servers.rs::list_webvh_server_domains`,
  `vta_sdk::client::VtaClient::list_webvh_server_domains`,
  `pnm-cli/src/commands/webvh.rs` (interactive prompt +
  list-domains dispatch).
- **Docs**: `docs/02-vta/runtime-service-management.md`
  (walkthrough "provision into a specific hosting domain").

### DID template management
- **Offline**: `pnm did-templates init <kind>`, `validate`, `list-builtins`.
- **Online**: `pnm did-templates list/show/create/update/delete` → the
  `vta/did-templates/*` Trust Tasks (global, or context-scoped by the payload's
  `contextId`).
- **Built-ins** (`vta_sdk::did_templates::BUILTIN_NAMES`, shipped with
  the SDK, always available): `ai-agent`, `ai-agent-peer`,
  `ballot-box`, `did-host-didcomm`, `did-host-http`, `did-host-http-didcomm`,
  `did-host-http-tsp`, `did-host-tsp`, `didcomm-mediator`,
  `dtg-witness`, `push-gateway`, `room`, `room-host`, `swiyu-verifier`, `trust-registry`, `vta-admin`, `vtc-group`, `vtc-host`, `vtc-host-classical` (`vtc-host` less its post-quantum slot, derived at load: a did:webs VTC's template). The `did-host-*` names encode
  the DID-document **shape** (`http` = WebVHHosting, `didcomm` =
  DIDCommMessaging, `tsp` = TSPTransport), so a deployment role maps onto
  a shape: control = `did-host-http-didcomm`, hosting daemon =
  `did-host-http`, witness/watcher = `did-host-didcomm`. `pnm
  did-templates init` accepts those role words as aliases. The earlier
  `webvh-*` **and** `did-hosting-*` template names have been removed —
  a stale name now fails instead of resolving. (`did-hosting-*` remains
  valid as an *integration kind* and as a service/binary name; it is only
  retired as a template name.)
- **Code**: `vta-sdk/src/did_templates/`,
  `vta-service/src/trust_tasks/did_templates.rs`, `vta-service/src/operations/did_templates.rs`.
- **Docs**: `docs/02-vta/did-templates.md`.

### A room's own profile (`rooms/keys/profile/{read,write}`)
- **What**: a room's name / description / tags / emoji (`RoomProfile`), kept
  **inside the room** — one record per epoch at `profile_key(E)` (HKDF over the
  epoch's storage key, `vti_rooms::profile`; `room-profile` on `open`), sealed
  like any record, so the host cannot tell it from any other. The member's VTA
  finds, fetches, opens and judges it, and writes it, as the member's persona.
- **Invariants to preserve**: the **reader** decides who may name the room
  (`operations::room_profile::check_statement`): the statement's own chain
  must confer `curate` or `admin` on its `author`, valid at its `issuedAt`
  (`vti_rooms_dtg::profile`), and `issuedAt` must sit in `[updatedAt − 1h,
  updatedAt + 5m]` — a host stores it under `write`, so never treat "the host
  accepted it" as authority. A refused profile is ignored and **reported**
  (`rejected`), never shown. The walk takes the newest accepted, stops at a
  retraction (`cleared`). A write is refused `noAuthority` before the host
  without `write` + (`curate`|`admin`); version races re-seal, then
  `contended`. The owner's key holder reads the profile **before** every
  `group/{add,remove,renew}` and re-writes it after the host accepts — never
  failing, delaying or undoing the advance. `keys/read` does not open a profile
  location and `keys/browse` leaves it out. Never put a profile in a
  credential, a host record or `register`.
- **Code**: `vti-rooms/src/profile.rs`, `vti-rooms-dtg/src/profile.rs`,
  `vta-service/src/operations/room_profile.rs`,
  `vta-service/src/trust_tasks/room_profile.rs` (+ `_tests.rs`, against a real
  `room-host`), `vta_sdk::client::rooms` (`room_profile_*`),
  `pnm rooms profile {show,set,clear}`.
- **Docs**: `docs/02-vta/data-rooms.md` (*The room's own name*).

### Room records: provenance, retention and prune, the epoch floor
- **What**: a record says what kind of claim it is and when it lapses (`basis`,
  `confidence`, `evidence`, `validFor`, `validUntil` — inside the signed sealed body, or
  an open room's cleartext at `rooms/records/put/0.3`; trust-tasks-tf #865); a room
  states how long it keeps its records and an `admin` prunes what that makes eligible
  (`rooms/records/{prune,retention/set}`, `rooms/create/0.2`, `rooms/info/0.3`,
  `rooms/records/list/0.5`, `rooms/keys/browse/0.3`; #868); an epoch prune leaves an
  epoch floor that members' key holders apply (`rooms/epoch/{prune,chain}/0.2`,
  `rooms/keys/{chain,backfill}/0.2`; #869).
- **Invariants to preserve**: provenance is display and weighting, **never authority**,
  checked against the schema and kept as received; expiry is a reader's rule and no
  host acts on it. Both hosts run the same host-neutral code (`vti_rooms::record_tasks`):
  eligibility is decided from the retention in force and nothing else (absent or `{}`
  is nothing eligible; `noRetention` rather than `removed: 0`), a prune is `admin` only,
  takes the next version as its `lastPrune` mark (written before records go), keeps no
  removed record's key or content, and `headVersion` is the higher of the highest record
  and the mark — so every listing and read takes its head under the record-write lock a
  prune holds (`BlobHost::records_lock` / `read_snapshot`). The epoch floor is
  `beforeEpoch − 1`, raised by every prune version, never lowered; a host never stores or
  serves a rung at or below it. A member's VTA keeps the floor in its own
  `room-epoch-floor` row, discards rungs at or below it before answering, applies it in
  every chain walk (`SealedRoom::apply_epoch_floor`), and never takes such a rung back.
  **A floor rises only on the room's own decision** (`EpochFloorAuthority`,
  trust-tasks-tf #1477): the room admin's signed `rooms/epoch/prune` request, which a host
  keeps exactly as received (`vti_rooms::storage::keep_floor_authority`, written before
  the floor moves; `vti_rooms_host::dispatch_received` — both hosts pass the document as
  received) and serves as `epochFloorAuthority` on `rooms/epoch/chain/0.3`. The key holder
  raises its floor only through `room_group::verified_floor`: a prune of this room, its
  proof over the document as received made by its `issuer`, a chain from the room
  conferring `admin` on that issuer at its `issuedAt` (`vti_rooms_dtg::floor`), not
  withdrawn by a held revocation list, and its `beforeEpoch` below the room epoch the key
  holder holds (`floor_within_held_epoch`, the prune spec's `notAhead` rule: an
  admin-signed prune a host refused must not discard the keys read at now); the floor is
  `beforeEpoch − 1`. The embedded prune's `recipient` (the host) and its age are not
  checked — a floor only rises, so an older authority re-applies the room's decision. A bare
  `epochFloor` — `rooms/keys/chain/0.2`, a 0.2 host's reply, a number with no authority —
  raises nothing, from the member's client or from a host the caller named: nothing maps
  a room to its host. Chain, backfill and catch-up all fetch with
  `room_group::fetch_epoch_chain` (0.3, falling back to 0.2 at a host without it) and
  apply only a verified floor. Never reintroduce a cap or a bare-floor path.
  Hosts never prune on their own. **Newest first** (`rooms/records/list/0.7`,
  `rooms/keys/browse/0.5`; #1088): a cursor is bound to its order (`v<N>` / `n<N>`) and
  refused `invalidCursor` under the other; `sinceVersion` stays a lower bound; browse 0.5
  answers `nextCursor` exactly when `complete` is false, never compares a resumed listing,
  and answers `newestFirst` at a host without list/0.7 `hostRefused` — never oldest first.
  **Load older by version** (`rooms/records/list/0.8`, `rooms/keys/browse/0.6`; #1289):
  `beforeVersion` is an exclusive upper bound under either order, read as a seek on the
  version index (`vti_rooms::storage::list_records_bounded`); the cursor is bound to order
  **and** both bounds (`n<N>[s<S>][b<B>]`) — never relax that, a cursor read in another
  band skips records silently. Browse 0.6 answers `beforeVersion` at a host without
  list/0.8 `hostRefused`, never a listing without the bound. The page a list version reads
  and its response are chosen once, in `vti_rooms::record_tasks::{ListAt, list_page,
  list_response}`, for both hosts. `rooms/info/0.5`'s limits are each host's own
  (`HostLimits`): the VTC's `maxRecordDocumentBytes` is its size gate's limit for put.
- **Code**: `vti-rooms/src/{provenance,record_retention,record_tasks}.rs`,
  `vti-rooms/src/{storage,retention,sealed}.rs`, `room-host/src/{lib,files}.rs`,
  `vtc-service/src/rooms/{handlers,files}.rs`,
  `vta-service/src/operations/room_groups/open.rs` (`apply_epoch_floor`),
  `vta-service/src/trust_tasks/{room_group,room_catch_up}.rs`,
  `vtc_client::rooms` (`prune_records`, `set_record_retention`, `prune_epoch_v2`, …),
  `pnm rooms records {prune,retention}`, `pnm rooms prune`.
- **Docs**: `docs/02-vta/data-rooms.md` (§9, §10.4, §10.5).

### Post-quantum member DIDs in `rooms/*` (trust-tasks-tf #1552)
- **What**: every `rooms/keys/*` and `rooms/owner/*` task the VTA serves with a DID member
  has a version admitting 4,096 characters (`act/0.13`, `browse/0.7`, `label/0.2`,
  `list/0.4`, `profile/{read,write}/0.2`, `read/0.4`, `read-marker/set/0.2`, `watch/0.3`,
  `owner/group/{create/0.2,add/0.4,remove/0.5,renew/0.3}`, `owner/revoke/0.2`; sent:
  `changed/0.2`, `read-marker/moved/0.2`), served by its predecessor's handler, which reads
  the newest types.
- **Invariants to preserve**: the older version keeps 2,048: the spine's schema check holds
  its request, and what the VTA puts in a response itself is held by
  `trust_tasks::room_did_bound` — `act` refuses a longer principal before signing,
  `list/0.2`/`0.3` leave such an entry out, the notices go at 0.2 only when the DIDs do not
  fit 0.1. Never answer an older version with a DID its schema cannot carry. The SDK asks
  the newest first and the predecessor of a VTA without it (`dispatch_rooms_1552`).
- **Code**: `vta-service/src/trust_tasks/room_did_bound.rs`, the `room_*` handlers,
  `vta_sdk::client::rooms` (`before_1552`).

### Watching rooms for a client (`rooms/keys/watch/0.1` – `0.3`, `rooms/keys/changed/0.1` + `0.2`)
- **What**: a wallet with no member keys and no address asks its VTA to watch up to 64
  rooms at one host (trust-tasks-tf #1040). The VTA arms `rooms/watch/0.1` at the host per
  room as the member (presentation narrowed to `read`, member-signed, as `act/0.12`
  completes one) with a fresh `did:peer:2` address of its own (DIDComm at the VTA's
  mediator), receives the host's `rooms/changed` at that address over a connection of its
  own (`messaging::watch_addresses`), and passes one `rooms/keys/changed` on to the caller
  through `step_up::push_to_device_with(.., wake: false)`.
- **Invariants to preserve**: the record is exactly Recipient item 6's list — never a
  watermark, a signalled version or a signal time (`operations::room_key_watch`, keyspace
  `room_key_watches`, encrypted, not backed up, no derived `Debug` over its keys). The
  address is never the VTA's, member's or caller's DID and never reused, except a re-arm of
  an unfired watch, which keeps it. A signal is passed on only when the transport proved the
  watch's host, for the watch's room, while armed; the watch is forgotten **before** the
  pass-on is sent (one per arming). The pass-on carries `roomId`, `member`, `host`,
  `latestVersion` only, never the address, no doorbell, deadline = one attempt window (no
  re-send of an accepted push). A fresh address is armed at the host only once its
  connection is open (`connected_before_arming`, ≤ 15 s while the supervisor runs):
  mediator 0.52 refuses a forward to a DID with no account, and the address's first
  connection is what creates it. Removal: fired, cancelled, lapsed (≤ 30 days, ≤ host's
  `expiresAt`), caller lost standing, member's credentials gone (`room_key_watch::sweep`,
  every 30 s with the address supervisor). Own bounds 64/member, 64/caller, 256 total →
  `limitReached`; no mediator → `limitReached`. `act/0.12` relays `rooms/watch` without
  reading, checking or changing `address`, `sinceVersion` or `leaseSeconds` (Recipient
  item 6) — never add a recipient-side address check; Producer item 6 binds the client,
  and `pnm rooms watch --via-host` enforces it before sending.
- **Live watches** (`rooms/keys/watch/0.2`, `rooms/watch/0.2`, trust-tasks-tf #1087):
  `live: true` arms the host's watch live and passes on **every** signal — the record
  (`WatchRecord::live`) is kept after each, never compared with an earlier one. The
  address is kept across renewals (`held.live == live` and not lapsed); a switch
  one-shot ↔ live mints a new address, parks the old record under its own key
  (`WatchRecord::retiring`, still receiving), arms the new one, and only then cancels the
  old at the host and forgets it — a refusal puts the old record back. Never fall back to
  one-shot for the caller: the host's `liveNotPermitted` is `hostRefused`, and a refused
  renewal forgets the watch. `live` in the outcome only when the host answered it. Host
  side (`vti_rooms::watch`): live only where the room's signal delay is `none`, lease
  ≤ 120 s from each renewal, a renewal without `sinceVersion` keeps the watermark (the
  version last signalled), signals paced ≥ 1 s per watch by one timer that carries the
  latest version (no queue per change, no resends), and `end_live_watches` — called by
  both hosts' `rooms/signal-delay/set` on `randomised` — ends them silently; `fire` also
  drops any live watch it finds on a randomised room. `pnm rooms watch --live` renews every
  60 s and cancels on Ctrl-C.
- **The host's wait** before each `rooms/changed` is the room's **signal delay**
  (`vti_rooms::signal_delay`, trust-tasks-tf #1084): `randomised` (2–6 s; the default and
  what an absent field means) or `none`, read from the room record in `RoomWatches::fire`,
  never from a watch request. Set by `admin` (`rooms/signal-delay/set/0.1`, audited), at
  `rooms/create/0.3`, or through `rooms/owner/register/0.3`, which refuses `hostRefused`
  rather than register without it on a host lacking create 0.3.
- **Code**: `vta-service/src/operations/room_key_watch.rs`,
  `vta-service/src/trust_tasks/{room_key_watch,room_key_watch_tests,room_changed,room_act}.rs`,
  `vta-service/src/messaging/watch_addresses.rs`, `vta_sdk::client` (`room_watch`,
  `room_act_v0_12`, `room_changed_signal`), `pnm rooms watch [--via-host]`. End to end
  through a real mediator (address session, a signal queued before it opens, the pass-on
  to the wallet): `tests/e2e/tests/room_key_watch.rs`.
- **Docs**: `docs/02-vta/data-rooms.md` (*Watching instead of polling*).

### Room scope on an ACL entry (`ext["org.openvtc.rooms"]`)
- **What**: an entry may name the rooms its subject presents or acts in as the
  person (`AclEntry::presentation_rooms`). Set by `acl/grant/0.3` /
  `acl/update/0.3` `ext["org.openvtc.rooms"]` and `pnm acl rooms`.
- **Invariants to preserve**: absent = every room; `Some(∅)` = no room, never a
  wildcard — read through `AclEntry::may_present_in`, never by testing emptiness.
  The gate is `room_member::require_room_in_scope`, reading the **stored** entry,
  at every chokepoint that acts as a persona: `room_oracle::principals`,
  `room_member::{acting, acting_as, member_as}`, and every `rooms/owner/*` task
  (`invite`, `issue-membership`, `issue-authority`, `register`, `anchor`,
  `group/{create,add,remove,renew}`, `revoke`) through
  `room_owner::require_owner_room_scope`, right after parsing and before a key
  is named or used, a host contacted or anything stored — no owner task mints a
  room id, so `register` is gated by the room it names; `held_by_caller` leaves
  out-of-scope rooms unlisted, and the background passes use the yes-or-no
  `in_room_scope` (`room_key_watch::still_stands` ends such a watch; the read-marker
  `moved` fan-out skips the caller) rather than an error. A refusal is `AppError::Forbidden` →
  `permissionDenied`. Bounded by the granter's own list (VTI-ACL-053,
  `validate_within_caller`). A new path that resolves a persona for a room must
  go through one of these.
- **End times and the leaf cap**: a list item may be `{ "roomId", "until" }`
  (`AclEntry::presentation_room_until`, epoch seconds, keys always listed rooms);
  from `until` on the room is out of scope (`may_present_in_at`). The entry's
  `presentation_lifetime_secs` (`ext["org.openvtc.presentation-lifetime-secs"]`,
  60 ..= `PRESENTATION_LIFETIME`) caps every leaf. `room_oracle::present_as`
  sets the leaf's `validUntil` to the earliest of the three (`leaf_expiry`, read
  from the stored entry) and refuses a passed end; the `rooms.keys.present` audit
  detail records them. Both are bounded by the granter's own (VTI-ACL-053).
  Render a room as a plain string unless it has an end time, so entries without
  one read as before.
- **Code**: `vti-common/src/acl/mod.rs`, `vta-service/src/operations/{acl,acl_v0_3,room_member,room_oracle}.rs`,
  `vta-service/src/trust_tasks/{room_owner,room_owner_group,room_owner_revoke}.rs`,
  `vta_sdk::protocols::acl_management::entry::{rooms_from_ext, rooms_into_ext,
  presentation_lifetime_from_ext}`,
  `vta-cli-common/src/commands/acl.rs` (`cmd_acl_rooms`).
- **Docs**: `docs/02-vta/data-rooms.md` (§7, *Rooms*).

### A member's read marker (`rooms/keys/read-marker/*/0.1` + `0.2`, `rooms/keys/list/0.3` + `0.4`)
- **What**: the VTA keeps, per room and member, where the member has seen the conversation
  to (`version`, the host's `createdAt`), so every device agrees on unread (trust-tasks-tf
  #1086). `set` merges forward only (greater version, then later `createdAt` as an instant,
  absent earliest) unless `rewind`; `list/0.3` returns it under `includePersonal`; a move
  sends `moved` to the member's **other** clients watching the room as that member.
- **Invariants to preserve**: authorization as `rooms/keys/label` (acting as the member,
  one `notHeld` for both causes decided before the marker is read, a delegate
  `permissionDenied`). `createdAt` is stored and returned **as received** — read from the
  payload, never the generated type, which reparses it. One row beside the group state
  (`room_groups` `room-read-marker/…`), written only conditionally on the group being held,
  removed by `room_groups::forget` and nothing else; no history. **Never audited or logged**
  — no audit row for a set, the spine's receipt log skips it (`logs_receipt`), the replay
  record keeps no response and schema errors quote nothing (`carries_personal_state`),
  `ReadMarker` has no derived `Debug`; only the `room_read_markers_set_total` counter.
  `moved` goes only to watch callers other than the setter that still stand for the member
  (`room_key_watch::standing_of` + `acting_as`) when sent, carries room/member/marker only,
  is coalesced per (room, member) in `RoomKeyWatches` (in memory; the last setter is left
  out), pushed like `rooms/keys/changed` (one attempt window, no doorbell), never consumes
  the watch, and its send is never logged as delivered (R1.1).
- **Code**: `vta-service/src/operations/room_groups/personal.rs` (`ReadMarker`,
  `set_read_marker`), `vta-service/src/trust_tasks/{room_read_marker,room_read_marker_tests,room_label}.rs`,
  `vta-service/src/operations/room_key_watch.rs` (`schedule_moved`), `vta_sdk::client`
  (`room_read_marker_set`, `room_list_v0_3`, `room_read_marker_moved`),
  `pnm rooms keys mark-read`, `pnm rooms keys list`, `pnm rooms list` (unread count).
- **Docs**: `docs/02-vta/data-rooms.md` (*Where you have read to, on every device*).

### Held notifications (`notifications/*`, `vta/notifications/*/0.1`)
- **What**: The VTA as **recipient** of `notifications/notify/0.1` and `notifications/relay/0.1`
  (VTI-NTF-001 – 053): every layer verified, held by the stated acceptance policy in the
  trust context of the DID it was addressed to, and served to the principal's clients as
  `vta/notifications/{list,show,dismiss}/0.1` (`pnm notifications …`); a client hands over
  what it received for a persona DID with `vta/notifications/deposit/0.1`.
- **Invariants to preserve**: notify/relay are counterparty tasks (zero-authority claim for a
  sender the ACL does not know, `notifications::is_counterparty_task`); nothing is kept on the
  claim. `vta_sdk::notifications::verify_delivery` is the only way to a notification's members —
  each proof over the JSON as received (the spine's `received::document_as_received`), each
  forwarded layer addressed to its relayer, ≤ 4 relays, `relayable`; never re-apply a forwarded
  layer's acceptance window. The policy (`[notifications]`, `operations::notifications::
  standing_of`) counts the **delivering relayer, never the originator** (VTI-NTF-031). The
  receipt is the same whatever `receive` did — never branch the answer on `Disposition`
  (VTI-NTF-023). One record per (addressee, originator identity, `notificationId`); a higher
  revision replaces it and keeps `recordId` and a dismissal; equal or lower changes nothing.
  `show` returns the delivering document exactly as received. Reads take the caller's named
  context only; another context's record is `notificationUnknown`. Nothing here sends a
  message (VTI-NTF-053). Keyspace `notifications` is backed up; lapsed/withdrawn records are
  swept after `retain_lapsed_days`. Only documents addressed to the VTA's own DID arrive (the
  spine checks `recipient`); one addressed to a persona DID whose socket a client holds comes
  in by **`vta/notifications/deposit/0.1`** (VTI-NTF-054 – 056): standing in `contextId` first,
  then `notAddressedHere` unless `recipient` is a DID held in that context, then exactly the
  direct-delivery path — `verify_delivery`, then `trust_tasks::admit_carried_document` (the
  acceptance window, `expiresAt` and the same replay guard, at the hand-over) — anything failing
  is `documentInvalid`; `receive` counts the delivering party, never the depositing client;
  a repeat answers the same receipt. Never let the client's ACL entry stand in for the
  relationship, and never deposit a re-serialised document.
- **Code**: `vta-sdk/src/notifications.rs`, `vta-sdk/src/client/notifications.rs`,
  `vta-service/src/operations/notifications.rs`,
  `vta-service/src/trust_tasks/{notifications,notifications_tests}.rs`,
  `vta-cli-common/src/commands/notifications.rs`.
- **Docs**: `docs/02-vta/notifications.md`.

### Collection for the principal's identifiers (`vta/collection/*/0.1`)
- **What**: Who holds each persona DID's one mediator connection (VTI-NTF-080 – 098): the VTA,
  or one client under a **collection claim** (a lease), or nobody and why. `pnm collection
  claim|release|list|status|enable|disable`. Collection by default is a **stored setting of each
  trust context**, **on unless disabled there** (VTI-NTF-094), read with standing and changed with
  administrative authority over the context (`vta/collection/settings/{show,set}/0.1`, VTI-NTF-095 –
  096) — never inherited by descendants, never from config. The operator's only switch is the
  off-only `[collection] suspend` (VTI-NTF-098; tenant overlay can only engage it), read at boot and
  audited at the boot that engages or lifts it. Claims are served whatever the setting.
- **Invariants to preserve**: `settings/set` audits **before** applying (refuses if it cannot),
  writes the record, then — disabling — closes each of the context's sessions under its identifier's
  lock **before answering**; the collector's `may_open` re-reads the suspension and the context's
  setting under that same lock. Enabling clears the context's `conflict:` rows (VTI-NTF-085) and
  kicks; the same value is `changed: false` and touches nothing (not `changedBy`). Nothing enables a
  context whose setting disables it — never add an operator "enable" key or a run-time way to lift
  the suspension. The first boot of the release runs `backfill_provisioned` (audit rows of
  `key.secret_export` on `provision-integration`, or provisioning's key labels) before the collector
  opens anything, once (`backfill:provisioned`). A retired `collect_by_default` key is warned about
  and ignored, never refused. One session (TDK + ATM + one websocket) per collected DID —
  `CollectionControl::insert` refuses a second, and never the VTA's own DID. A grant writes the
  claim and closes the VTA's connection **under the identifier's lock** before it answers; the
  collector re-reads the claim under the same lock before opening one. Release by the claimant
  ends at once; by anyone else it only makes the claim unrenewable, and the VTA waits for the end
  plus `clock_skew_secs`. Candidates exclude the VTA's DID, every ACL subject, every
  `provisioned:` DID (written by provision-integration) and `[collection] exclude`. A collected
  notify/relay goes through exactly the deposit path (`bind_document_to_sender`,
  `verify_delivery`, `admit_carried_document`, `receive`) and is answered **as the persona**
  (persona issuer and proof) with the same receipt; everything else is `unsupportedType` as the
  persona — never dispatched to the spine, never naming the VTA. Budget: no standing → the
  unauthenticated bound; never per identifier. Conflicts: 5 short-lived connections in 15 min →
  stop, `conflict:` record, `collection.conflict` audit, cleared by a claim. Swap-key
  carries claims (`carry_claims`); context deletion purges them and the context's setting; sweeps
  drop claims on DIDs no longer collectable. Keyspace `collection` is backed up (settings included).
  An identifier is resolved before its keys are loaded (each load is a `key.internal_use` row); one
  that does not resolve loads nothing, and after `UNRESOLVED_PARK_AFTER` failures in a row is
  parked (`PARKED_RETRY_DELAY`, one warning with the delete command); a held session is closed
  after `HELD_CLOSE_AFTER` failures in a row (#3179). A pass where nothing resolved is
  `Failure::Outage`: backed off, counted apart towards `OUTAGE_PARK_AFTER`, never resetting the plain count. Never delete an identifier for not
  resolving.
- **Code**: `vta-service/src/operations/collection.rs` (+ `_tests.rs`),
  `vta-service/src/messaging/collector.rs`, `vta-service/src/trust_tasks/collection.rs`
  (+ `_tests.rs`), `vta_sdk::client` (`collection_*`), `vta-cli-common/src/commands/collection.rs`.
- **Docs**: `docs/02-vta/collection.md`.

### The member's calendar (`vta/calendar/*/0.1`)
- **What**: the principal's calendar across every trust context (VTI-CAL-001 – 071): `mine`
  entries read from each community with `vtc/events/mine/list/0.3` as the context's membership
  identifier, `notified` entries from held `event` notifications; per-context settings (sync,
  default reminders, quiet hours); per-event alerts; reminders fired as a content-free device
  wake; private iCalendar feeds on `GET /calendar/feeds/{token}`; receipts (a community's
  signed reply about a registration, deposited by the client as received); `export`;
  `busy/share`. `pnm calendar …`.
- **Invariants to preserve**: everything is per context; a listing answers only for contexts
  the caller has standing in and never says another context holds anything — a named context
  without standing is dropped silently, not refused (VTI-CAL-002); a single-context task is
  `permissionDenied` first. Reading is off until a context turns it on, and a context whose
  setting is off is never read. The community read is persona-signed and goes over HTTPS only
  (`Outbound::send`, `ReplyTrust::SignedByRecipient`), acting as an admin of exactly that
  context (`acting_as`). One sweeper (`operations::calendar::sweep_loop`, selected against
  shutdown) owns both retries: reminders each minute, reads each fifteen; never add a retry
  loop around either. A reminder fires once per offset per event `sequence`, never in quiet
  hours, and leaves only a wake (`trust_tasks::wake_devices_in_context`) — no event, community
  or principal reaches a push service or mediator (VTI-CAL-043). A feed's token is 256 bits,
  returned once, kept only as its SHA-256 digest, **never logged**; unknown, revoked and expired
  tokens get the same bare 404; every read updates `lastFetchedAt`/`fetchCount`; a feed covers
  a context only while its creator's ACL entry keeps standing there (VTI-CAL-055); content is
  titles and times only (no identifier, access details or receipts), UIDs salted per feed. The
  feed route is a `REST_EXCEPTIONS` row on its own limiter (`Limiter::CalendarFeed`). A receipt
  is the document **as received** (the spine's `received::document_as_received`), refused
  unless it is a registration/invitation reply, addressed to a persona the VTA holds in the
  context, and proven by its issuer; kept once per document digest. Audit by reference only,
  never a title or receipt content (VTI-CAL-071). Context deletion purges the keyspace's rows
  and takes the context out of every feed.
- **The personal agenda** (`operations::agenda`, `trust_tasks/calendar_agenda.rs`,
  VTI-CAL-080 – 084): sessions of events the principal is `going` to, held **only** here — never
  send the agenda, or a session nobody asked a seat for, to a community. The VTA asks a
  community only `vtc/events/sessions/show` (to add and to refresh after each sync pass) and,
  where the principal asked, `sessions/seats/{reserve,release}`, signed as the membership
  identifier (`agenda::ask`, the same send as `poll_answering::ask`). A community's refusal is
  `communityRefused` with its code in `details.code`, and nothing is kept. Seats are audited by
  the session's reference, the agenda never. An item is a `vta/calendar/list` 0.4 `session`
  entry (`Listed::only_in_0_4`), reminded of as its event is before the session's start, never
  counted as busy beyond its event nor overlapping it. Tests stand a community in with
  `agenda::test_seam` (cfg(test) only), which records the identity each task was signed as.
  `add` reads and reserves as the identity the calendar holds the event under
  (`Entry::identifier`), never the membership by default.
- **A persona's registrations** (VTI-CAL-011, 015, VTI-EVT-233): `pcs_member::attest` notes a
  `personaRegister`'s persona (`calendar::note_persona`, `pread:<ctx>\0<community>\0<persona>`);
  `sync_personas` reads each as that persona alone, at pass 7 of 15 (never the membership's pass),
  one persona per community per pass, and forgets one the community refuses. `hold_read` is the
  one writer of read entries for both identities and never lets a read take over an entry another
  identity holds. Never read two identities in one request or one pass.
- **Reminder order** (VTI-CAL-041): the principal's alert for the event, else the event's
  `suggestedReminderMinutes` (on the `EventRef` the community answered), else the context
  default. A `titlesAndPlaces` feed carries the `EventRef`'s `placeSummary` as `LOCATION`.
- **Busy times** (VTI-CAL-060, 061, VTI-BKG-040): `supply_busy` sends each standing share's
  page `vtc/booking/busy/put/0.1`, signed as the membership identifier held there — the
  principal's `going` / `maybe` / `pending` events from every community but the page's own,
  through `busy_intervals` (merged, quarter hours, clipped to the last quarter hour within
  ninety days — never rounded past it, or the page refuses it). A withdrawn share is sent one
  empty supply (`last_shared_at` then cleared). Called after each sync pass (the retry owner)
  and, spawned, after `busy/share`.
- **Find-a-time** (VTI-CAL-062 – 066, `operations::poll_answering`): `polls/settings/set`
  records the per-community choice (`pollans:<ctx>\0<community>`; off until chosen, `syncOff`
  without sync, `contextUnknown` for an `alsoCount` context without standing). `settle`, after
  each sync pass (the retry owner) and spawned after the choice is turned on, learns of a poll
  **only** from a held `schedulingPoll` notification addressed to the membership identifier —
  never by listing — reads it with `vtc/events/polls/show/0.2` and answers with
  `polls/answer/0.2`, `answeredBy: agent`, both signed as that identifier. `answers_for` is the
  VTI-CAL-064 rule (going / hosted → `no`; maybe / pending / waitlisted → `ifNeedBe`); only the
  answer per time ever leaves the VTA (VTI-CAL-066). A poll is given up for good
  (`pollrun:…` `stopped`) on `myAnswersBy: member`, `memberAnswered`, a closed poll or
  `notFound` — never answer over the member.
- **Code**: `vta-service/src/operations/calendar.rs`, `vta-service/src/operations/poll_answering.rs`,
  `vta-service/src/trust_tasks/{calendar,calendar_tests}.rs`,
  `vta-service/src/routes/calendar_feed.rs`, `vta_sdk::client` (`calendar_*`),
  `vta-cli-common/src/commands/calendar.rs`.
- **Docs**: `docs/02-vta/calendar.md`.

### Calendar connectors (`vta/calendar/connectors/*`)
- **What**: calendars at Google, Microsoft or a CalDAV server the VTA writes the principal's
  events into and reads busy time from, or a private iCal address read for busy time alone
  (`icsBusy`) (VTI-CAL-100 – 132): `providers/list`, `create`, `authorize/complete`, `list`,
  `show`, `update`, `remove`. `create`/`list`/`show`/`update`/`remove` served at 0.3, 0.2 and 0.1
  (the browser extension's; `to_wire_v1` hides `icsBusy` and maps `awaitingUser` and the new
  faults); `providers/list` at 0.2 and 0.1.
  `remove/0.1` refuses an `icsBusy` connector as `notFound`, as `show/0.1` does — it is removed
  only at `remove/0.2`, which also closes an open device authorization (VTI-CAL-116, 122).
  `pnm calendar connect` (guided) and `pnm calendar connectors …`.
- **One connector, several contexts** (VTI-CAL-127 – 131): every written context in `coverage`
  gets a calendar of its own (`Connector::calendars`, `ContextCalendar` — the provider's id kept,
  never answered; `to_wire_v3` answers name and state). The sweeper alone makes and deletes them
  (`reconcile` → `drop_calendar` / `ensure_calendar` / rename → per-context writes); `update`
  reconciles under the lock so its answer shows `creating`/`removing`, never touching the
  provider. Written rows are per context (`cconnc:<id>\0<ctx>\0<uid>`); a connector from before
  has its single `calendar` adopted by its home context and its `cconnw:` rows moved
  (`adopt_legacy`) — `reconcile` waits while one is unadopted. Found again by a per-context
  marker (`context_marker`: Google description, a Graph extended property
  `GRAPH_MARKER_PROPERTY`; CalDAV `caldav_slug(id, ctx)`). Losing standing stops writing and
  `busy_counted` at once (it checks `standing`). A context without standing is
  `permissionDenied` at 0.3 (`Refusal::CoverageNoStanding`), `coverageInvalid` before. VTI-CAL-131
  is not on the wire: `pnm` (and the plugin) say it before a context is added.
- **Why not offered** (VTI-CAL-132): `providers/list/0.2` answers `reason` and `notOffered[]`
  (`NotOfferedReason`), from the config and the built-in table alone; `pnm calendar connect
  --help-operator` turns each into the operator's fix (`calendar_connector_help`).
- **Ways in** (VTI-CAL-119 – 125): `providers/list` answers only what can be completed — never a
  device code for Google; a Microsoft device code only for a client with `device_code = true`
  (Entra "Allow public client flows"). The VTA polls the token endpoint itself (`poll_device`,
  from `watch_device` and the sweeper, under `pass_lock`, never sooner than `next_poll_at`); the
  user code is answered once and never stored (create/update 0.2 and 0.3 are in `BEARER_RESPONSES`); the
  device code is wrapped at `cconn-device:<id>`. A refused or lapsed **renewal** restores the
  earlier state and keeps the earlier grant (VTI-CAL-122). An `icsBusy` address arrives only as
  `SealedPayloadV1::CalendarIcsAddress`, is kept as the credential, never answered or audited,
  and is read by `ics_pass` (`ics.rs`: times only, a bounded RRULE subset).
- **Invariants**: the connection lives in the VTA. Never answer, log, audit or export a
  credential, a code, a PKCE verifier or the provider account's name or address (VTI-CAL-106) —
  `Connector::to_wire` omits them and audit names the connector only. Credentials are wrapped
  under the imported-secret KEK in `external_secrets` (**excluded from backups**; a restored
  connector goes `reauthorizationRequired`), keyed `cconn:<id>` / `cconn-auth:<id>`; access
  tokens are memory-only. A CalDAV password arrives only as `SealedPayloadV1::CalendarCredential`
  naming its endpoint and account. PKCE S256, `state` ≥ 256 bits kept as its digest, single use,
  10 minutes; the client relays the code, the VTA never receives a redirect. Every provider
  fetch is the foreign-fetch client (`vta_sdk::http`), no redirects — never
  `reqwest::Client::new()`. Writes only into a calendar the VTA created, only times (+ title in
  `titles` mode); UIDs per connector. One pass per connector at a time (`pass_lock`): the
  sweeper and a task's kick must not both delete a calendar. A CalDAV 403 is not a refused
  password (iCloud answers it to `free-busy-query`); only 401 is.
- **Retry owner**: `calendar::sweep_loop` → `calendar_connectors::settle_all`, every minute;
  backoff to 6 h, `Retry-After` honoured.
- **Remote first** (VTI-CAL-108): each context's calendar is found again, never made
  twice — CalDAV by its fixed address (`vti-<id>-<ctx digest>`, recorded before MKCALENDAR, a
  `405` taken as made), Google by `context_marker` in its description, Microsoft by it in an
  extended property. A CalDAV `create` records the connector `provisioning` (hidden
  from every read) before making the calendar; a failed or interrupted creation is undone by
  the sweeper (calendar deleted, record forgotten) — keep that order. Microsoft names events
  itself: the id it answers is kept on the written row and a create carries the entry's UID
  as `transactionId`; its refresh tokens rotate, and the new one replaces the kept one at
  every refresh. Microsoft has no per-grant revocation; removal only erases.
- **Code**: `vta-service/src/operations/calendar_connectors/{mod,provider}.rs`,
  `vta-service/src/trust_tasks/{calendar_connectors,calendar_connectors_tests}.rs`,
  `vta-config` (`CalendarConnectorsConfig`), `vta-sdk/src/sealed_transfer/calendar.rs`,
  `vta-cli-common/src/commands/{calendar_connect,calendar_connectors,calendar_connector_help}.rs`.
- **Docs**: `docs/02-vta/calendar.md` (operator OAuth registration, egress allowlist).

### Events hosted by a person (`vta/events/*/0.1`)
- **What**: events the VTA holds for its principal outside any community, under one of the
  principal's persona identifiers (the host), VTI-PEV-001 – 043: `create`, `update`,
  `publish`, `cancel`, `delete`, `list`, `show`, `invitations/{send,revoke}` and
  `registrations/{list,decide}`, sent by the principal's client; and the invitees' own
  `invitee/{show,register,withdraw,access/show,mine/list}`, which reach the VTA only through its
  collection for the host (`collection::answer_invitee`, VTI-NTF-087's exception).
- **Invariants to preserve**: an event is held in its host's trust context and the host must
  be an identifier this VTA holds there (`notifications::held_context_of`, `hostUnknown`); every
  client task needs standing in that context, and an event held where the caller has none is
  answered as the task's declared `notFound` — never `permissionDenied`, which would confirm it
  (VTI-PEV-001); a listing never carries `access`. Roster is `visible` | `hidden` only
  (VTI-PEV-002) and fixed at publication; `sequence` rises on a published event's time, access
  or kind changing and on cancellation. Writes take `hosted_events::lock` — never hold it across
  `hosted_invitations::settle`, which takes it. **Invitations**: only to contacts of the host
  (VTI-PEV-010), recorded before sending (VTI-PEV-011); `settle` is the only sender (each change,
  and the calendar sweeper each minute), marks a revision sent only when the first hop accepted
  it, signs as the host's `authentication` key and sends as the host
  (`operations::send_as`, VTI-TRN-023/024). **Invitees**: accepted only from the identifier an
  active invitation names (withdraw: the registrant), everything else `notFound`
  (VTI-PEV-020/040); charged to the budget for senders without standing (VTI-PEV-021); answered
  signed as the host; never shown another registrant's identifier or answers (VTI-PEV-024/041).
  Audit by reference only (VTI-PEV-043). Records live in the `calendar` keyspace (`pev:` /
  `pevid:` / `pevinv:` / `pevreg:`), purged with the context by `calendar::purge_context`.
  **The invitee's side** (`vta/events/invited/{list,show,respond}`, VTI-PEV-032 – 036,
  `operations::invited_events`): invitations are the held `event` notifications that open with
  `vta/events/invitee/show`; `list` sends nothing; `show`/`respond` sign and send as the invited
  identifier through `send_as::send_as_and_wait`, with the caller's own authority (standing in
  the context, VTI-PEV-033). `respond` keeps the signed document under the request's
  `idempotencyKey` (else its `id`) before sending and the reply beside it, so a retry resends the
  same document or answers from the reply — never a second document (VTI-PEV-034). The host's
  reply is kept by `calendar::deposit_host_receipt`, which `vta/calendar` deposit does not
  reach; a host refusal is `hostRefused` with the host's code in `details`.
- **Code**: `vta-service/src/operations/{hosted_events,hosted_invitations,invited_events,send_as}.rs`,
  `vta-service/src/trust_tasks/{hosted_events,hosted_invitations,invited_events}{,_tests}.rs`,
  `vta-service/src/trust_tasks/collection.rs` (`answer_invitee`).
- **Docs**: `docs/02-vta/hosted-events.md`.

### Finding a time with contacts (`vta/findtime/*/0.1`)
- **What**: a scheduling poll a person holds (VTI-PEV-050 – 063). The host's client makes,
  reads, closes and deletes requests (`create`, `show`, `list`, `close`, `delete`); invitees'
  `invitee/{show,answer}` reach the host's VTA only through its collection for the host persona
  (`collection::answer_invitee`, VTI-NTF-087's exception); the invitee's own client lists, reads
  and answers what its VTA holds (`invited/{list,show,answer}`) and chooses per host whether the
  VTA answers from the calendar (`settings/{set,show}`).
- **Invariants to preserve**: the voters setting is fixed when made; invitees are contacts of
  the host only (VTI-PEV-051, as VTI-PEV-010), ≤ 64, never the host; each `findTime` notice is
  recorded before it is sent and `findtime::settle` is the only sender (each change, and the
  calendar sweeper each minute), signed and sent as the host; closing withdraws every notice and
  takes no further answer; a chosen time makes a **draft** through `hosted_events::draft_from`
  and invites nobody (VTI-PEV-056). An invitee operation is answered only for an invitee the
  request names (everything else `notFound`), charged to the without-standing budget. The host
  never sees who gave an answer; an invitee sees others' answers only under `visible`, by
  display name, never an identifier; an agent's answer after the invitee's is
  `inviteeAnswered`. Answers go 30 days after closing, counts kept (VTI-PEV-057). The agent
  learns of a request only from a held `findTime` notification, reads and answers it as the
  invited identifier (`invited_events::{invitee_doc, exchange}`), one word per time from
  `poll_answering::answers_for`, and stops for good on the principal's answer, a close or
  `notFound` (`Run`). `invited/answer` keeps the signed document under the request key before
  sending. Audit by reference only. Records live in the `calendar` keyspace (`ftreq:` /
  `ftset:` / `ftrun:` / `ftout:`), purged with the context.
- **Code**: `vta-service/src/operations/findtime.rs`,
  `vta-service/src/trust_tasks/findtime{,_tests}.rs`, `collection.rs` (`answer_invitee`),
  `vta-cli-common/src/commands/findtime.rs`, `vta-sdk/src/client/findtime.rs`.
- **Docs**: `docs/02-vta/hosted-events.md` (*Finding a time with contacts*).

### HCP provider (`hcp/*/0.1`, feature `hcp`)
- **What**: The VTA as Human Context Protocol Provider and Authorization
  Service (docs/05-design-notes/hcp.md). The provider is `vta-hcp`
  (`AppState.hcp`, `VtaHcp`: A3's `request`, A4's `entries`/`query`,
  A5's `revoke`/`notify`, A6's `audit`/`disclosures`, A7's `directives`,
  H1's `entry_ops`/`own_grant`/`shares`, `export`, `import`, `entry_governance`, `grant_list` and `rules` modules, configured
  by `[hcp]`; nothing is answered from `StubHcp`'s fixtures); `trust_tasks/hcp.rs` is the
  spine's half: it authenticates, the provider decides. Forty-nine task versions are served
  behind the feature (`grants/request`, `entries/{query,create}`,
  `grants/revoke`, `audit/read`, `disclosures/summary`, `directives/set`,
  H1's `entries/{get,revise,withdraw}`, `grants/{read-own,relinquish}`,
  `shares/report`, `export`, `import` and `rules/{set,list,remove}`, pulled
  forward from V2, and
  `entries/{get,revise,withdraw}/0.2` beside their superseded 0.1, and
  `entries/get/0.3` beside its superseded 0.1 and 0.2, and HCP 324c4ee's
  `entries/create/0.2`, `entries/{revise,withdraw}/0.3` and `import/0.2`
  beside their superseded predecessors, and the Management
  Client's `entries/{hard-delete,confirm,set-categories,restrict-purposes}`,
  `grants/list` and `directives/{list,remove}`, pulled forward from V2, and
  the chunked `export/initiate`, `import/{initiate,finalize}` and
  `transfer/{get-chunk,put-chunk,end}`, trust-tasks-tf #1486);
  **chunked transfers** (`trust_tasks/hcp_transfer.rs`, `hcp::transfer`) reuse
  `vti_common::backup_transfer::chunked` unchanged over the `hcp_transfers`
  keyspace (never backed up) and `<data_dir>/hcp-transfers`: `export/initiate`
  stages exactly `vta_hcp::export::export_document`'s bytes, `finalize` runs
  exactly the provider's `import` and stages its response; a transfer answers
  only the VID that opened it (`notFound` to everyone else, whatever the
  cause), and is ended (`terminalState`) once that VID is no longer the
  Management Client or the token that opened it has expired — the binding keeps
  the token's expiry, never the token or its hash (`hcp_token_census`); a hard
  delete ends every transfer whose bytes name the entry
  (`transfer::end_transfers_holding`), and `get-chunk` is `Secret` so no chunk
  sits in the duplicate-execution record; swept from `operations::hcp::sweep_holds`;
  `grants/list` answers the agent's own token with its own grant alone
  (question 19), so the agent is admitted to it beside its other tasks;
  `directives/{set,list,remove}`, `export`, `rules/*` and the four entry governance tasks are
  governance like `grants/revoke` (none is on the agent's zero-authority hook,
  and each is refused at the ACL from it); a hard delete stays made (HCP 5.4.2):
  the restore carries every `erased:` marker id across its wipe in
  `bootstrap` (`operations::hcp::carry_erased_across_restore`) and erases the
  restored copies before the store is read (`erase_entries_after_restore`), and
  the delete strips every stored `hcp/*` response that could disclose the entry
  from the duplicate-execution record (`hcp::forget_disclosures_of`, the record
  kept so nothing runs twice; `hcp/export` included, erasure winning over its
  answer-the-original rule), and
  every query result carries the directives that apply to its client (HCP
  6.4); H1's six come from the agent under its token (`Demand::read` for get,
  `Demand::write_any` for revise and withdraw, `Demand::grant_only` for the
  rest), admitted like `entries/query`; `grants/relinquish` is on
  `UNCONDITIONED_URIS` beside `grants/revoke`, but the agent has no standing,
  so the budget for senders without standing still bounds it (hcp.md §12);
  `grants/revoked` is
  sent, never served, and its acknowledgement (`#response`) is dispatched to
  `notice_answered` rather than dropped as a reply nobody waits on.
  **C9** adds `grants/request/0.2` (one hold with 0.1, `RequestVersion` picks
  the response), `grants/elect/0.1` (governance, the Management Client) and
  `grants/renew/0.1` (the agent, admitted beside `grants/request`; no token,
  so the provider checks the proven issuer against the grant). A held
  persistent request's consent request carries
  `payload.ext["vnd.trusttasks.hcp-carriage"].electBy`
  (`consent_request::mint_signed_requests`' `ext`). `renew`'s and both
  `request` versions' responses carry a token: never recorded
  (`response_carries_token`), re-delivered copies reach the handler again.
  Elect refusals carry `details` (`HcpError::refusal_details`,
  `helpers::reject_declared_with_details`).
  **Question 74 / 76 / 82** (trust-tasks-tf #1501, #1505): `management-client/{get,set}/0.1`
  (`handle_management_client_{get,set}`: get for any admin, set for an admin
  unrestricted in scope, both with the issuer proven and the sender; the rules
  are `vta_hcp::management_client::set`'s), `grants/request/0.3` (refuses a
  first submission with no Management Client as
  `managementClientNotConfigured` — `refuse_unaskable`; 0.1/0.2 keep
  `unavailable`; a hold awaiting election names `electBy` in the hint) and
  `disclosures/summary/0.2` (per-grant `notice`; 0.1 is 0.2 with it
  stripped, `summary_0_1`). Per #1505 the Management Client is a list of keys
  (`hcp::enrolled`): any listed key governs, fetches and answers the HCP
  consent; the request goes to the primary (`hcp::management_client`). The push engine's `attempt_settled` reaches
  `hcp::notice_settled`. `get`'s `reachable` reads `state.tsp_reach`.
- **Invariants to preserve**: the agent client holds **no ACL entry** and is
  admitted only through `hcp::is_context_client_task` (grants/request,
  entries/query, the notice acknowledgement), after the ACL refused it, on a
  zero-authority claim — never `PUBLIC_URIS`. It may also ask `trust-task-discovery/0.4` (`hcp::is_context_client_discovery`), which tells a caller the ACL does not know only `hcp::stranger_may_invoke` — never widen that to every served task. Keyring's tasks (governance and a
  tokenless `entries/create`) need an unrestricted admin (`is_super_admin`,
  through `act_scope()`) and then `ManagementAuthority::from_listed_key`
  against the resolved Management Client list (`hcp::enrolled`; a held request
  is put to its primary: config, else the stored keys still candidates, else
  the sole unrestricted admin) — never any other unrestricted
  admin, never a pick among several, and nobody while none resolves;
  a governance task carrying a Context Client's `accessToken` is
  `permissionDenied`. A **Management Client token** (`vta_hcp::management`,
  hcp.md §4.4) is honoured through `hcp::management_by_token` only — the admin
  role, then the holder bound to the sender and proven issuer and still a
  listed key — on governance, `entries/create` and
  `entries/{get,revise,withdraw}` by `entryId`; it is looked up before the
  Management Client is resolved, so a Context Client's request never lists the
  ACL. No task issues one yet: never invent a wire member for it. Keyring
  reaches `entries/{get,revise,withdraw}` instead through 0.2 with no
  `accessToken` (question 56, `hcp::tokenless_management`): the same gate as a
  governance task, by `entryId` only; with a token, 0.2 is handled as 0.1. `entries/get/0.3` (question 60) lets the
  tokenless read omit `purpose` — recorded on `context.read` when stated, never
  checked; with a token it is still required (`malformedRequest`, never
  `permissionDenied`) and 0.3 is then 0.1. HCP 324c4ee's writes
  (`entries/create/0.2`, `entries/{revise,withdraw}/0.3`) require `purpose`:
  checked against a client's grant (`Demand::write_for`/`write_any_for`),
  recorded and never checked for the Management Client (question 70). Their
  answer may be the completion-only result (HCP 5.6), and a duplicate whose
  recorded response discloses an entry is answered by it at or after that
  `useUntil` (question 71, `hcp::completion_on_replay`, consulted in the
  `Acceptance::Duplicate` arm before a recorded response is replayed). `hcp/*` over
  REST is `permissionDenied` (`UnboundTransport`). A token-carrying request runs
  `verify_grant` before the provider. An `HcpError` reaches the wire only
  through `HcpError::refusal`: a declared code with its declared `retryable`
  (`helpers::reject_declared_as_declared`), a standard code through the
  standard path. The spine records its own refusals through `vta_hcp::events`
  (the governance reads, which have no HCP 8.1 event, as `task.refused`); the
  provider records its own — never both. **Context sources**
  (`hcp/context-sources/{set,get}/0.1`, trust-tasks-tf #1503, #1504;
  `hcp::handle_context_sources_{set,get}`): set only by the Management Client
  in effect (`governance`, proof alone), get by it or any proven admin in any
  scope; the checks are `vta_hcp::context_sources::check_sources`, in the
  spec's order; a changed setting writes a `context_sources.set` audit row
  first, failing closed, then one `ctxsrc:setting` row; nothing is deleted when
  a context leaves. `get` always reports the provider exclusions
  (`PROVIDER_EXCLUDED_PREFIXES`, `credential/`). `operations::hcp::context_items`
  is the classified, writer-attributed view of the source contexts.
  **The one store** (`operations::hcp_one_store`, design
  `hcp-memory-one-store.md` §9 phase 2): `HcpState::stores` carries
  `OneStore` as its `EntryBackend`, so every entry read and write is a memory
  item of the source with a sidecar (`hcpmeta:`/`hcpver:`/`hcpkey:`/`hcpid:`/
  `hcperased:` in `memory`), written in one batch under the `memory_locks`
  namespace lock `vta/memory` takes; `trust_tasks::memory`'s `put_item` /
  `delete_item` send **every** write through `memory_put_with` /
  `memory_delete`, which decide under that lock whether the item is or
  becomes an entry (a new HCP version; a delete withdraws; an item an older
  release wrote past its sidecar is withdrawn, never left stuck). The
  person's narrowing binds `vta/memory` reads (design §6, §10 item 21):
  get/list withhold value, size and writer of a narrowed entry's item for a
  purpose it does not permit (`OneStore::withheld`, purpose mapped through
  `[[hcp.purposes]]` by `dtg_purpose`, unstated or unmapped withheld),
  `list/0.1` leaves it out, a conflict does not carry it — never add a
  memory read that skips `narrowed_away`. A create with no
  source is `permissionDenied`; content that is neither text nor a VC
  Evidence content credential, or over 64 KiB, is `malformedRequest`, refused
  before the audit row. A credential is the item's value as verified (compact
  JSON; design §10 item 12), the sidecar's `form` marks it, and a read puts it
  back in its evidence item; the store holds none it did not verify. A
  `vta/memory` put on such an item is `permissionDenied` for everyone (never
  let a memory write keep the issuer-attested mark over unverified content);
  a delete withdraws it. A write through
  `vta/memory` by anyone but a Management Client key in effect
  (`hcp::memory_writer`, failing closed) is `EntryAuthorRecord::Memory`:
  never returned by `HcpStores::{entry, entries, entry_version(s)}`, only by
  the `*_managed` reads, and marked `record.metadata.hiddenFromContextClients`
  on the Management Client's get. Items already in a source become entries,
  category frozen, at `hcp::materialize_sources` (each changed set, and at
  boot inside `hcp::boot_one_store`, awaited before anything is served,
  after `OneStore::finish_erasures` completes half-done hard deletes). The
  hard-delete marker records the item address (`ErasedMarker`); the restore
  carries it and empties that item at or below its version before the store
  is read (`erase_addresses`). `entry_for_update` (the Management Client's
  change path) reaches entries out of the setting or drifted; no Context
  Client read does. Entries in `hcp_entries` move into the source at the same
  points (`OneStore::migrate_legacy`, phase 3: idempotent, a `hcpmig:` marker
  per entry, `hcp_entries` never written, `hcpdone:migration` once nothing is left);
  one that cannot move is still served from there. Writes to an
  `hcp_entries` copy and the migration serialise on `LEGACY_LOCK`, taken
  before a source's namespace lock — never the other order. Every path
  that reads entries opens the stores with `operations::hcp::one_store_stores`
  (the restore's erase passes included). **The per-client entry cap**
  (`[hcp] max_entries_per_client`, design §10 item 23): a Context Client's
  live entries in a context are an `hcpcnt:` row, read, audited and
  incremented with the create under the namespace lock
  (`OneStore::insert_client_entry`); every write that makes a client-created
  entry live or not changes it in the same batch (`stage_liveness`, keyed by
  the creator, version 1's author), and boot rebuilds every row from the
  heads (`OneStore::recount`, in `hcp::boot_one_store`) — never add a write
  that changes an entry's status or erases it without `stage_liveness`. **No token is retained**: the
  grants/request response is never in the duplicate-execution record
  (`hcp::response_carries_token` → `records_response`), a re-delivered copy
  reaches the handler again and gets a new token for the same grant
  (`reissued_on_redelivery`), `retry_safety` never keys it, and no schema-error
  log quotes a token-carrying payload (`hcp::carries_token`) —
  `hcp_token_census` holds all of it. The export, which holds no token, *is* recorded: its spec answers a redelivery with the original response, so never exclude it (`the_export_is_kept_for_its_redelivery`). `vta_call` refuses `hcp/*` whatever its
  flags (`vti_mcp_common::guard::never_bridged`). **The hold (A3)**: a held
  `grants/request` answers `trust-task-next-step` (`helpers::next_step_response`,
  `continuation: resubmit`, `hint.retryAfter`), never an error; a newly held
  one raises a bound `task-consent/request` first (`hcp::raise_consent`,
  `remote_approval`'s pattern: `store_bound_pending`, approver set
  `hcp::HCP_APPROVER_SET`, the approver the `[hcp] management_client` or the
  one unrestricted admin, else `unavailable`), keyed by (`threadId`, `issuer`,
  payload digest), with `parentThreadId` = the held `threadId` and the six §5.1
  effects. `grant.issued` names that thread (`requestThreadId`), so Keyring matches an approval to its grant. `hcp::consent_status` consumes the single-use consent grant (so two
  racing resubmissions get one grant); the decision handler hands the decision
  to the provider (`hcp::consent_decided` → `record_decision`, which registers
  the client) — never answer a hold from the policy gate's
  `auth:consent_required`. **Revocation (A5)**: `grants/revoke` is on the
  code-level `trust_tasks::UNCONDITIONED_URIS` (census
  `hcp_decision_8_unconditioned_census`): the operation budget never charges
  it to a client with standing and the policy gate never evaluates it — never
  make either a setting, and never exempt a caller without standing. A revoke
  that owes a notice pushes one signed `hcp/grants/revoked` (`threadId` =
  `noticeId`) through `messaging::push::push_trust_task_until_answered`: the
  push engine repeats it as a fresh document per attempt until
  `PushReissuer::still_owed` (`hcp::notice_still_owed`) says the provider no
  longer owes it, or 24 hours pass; never a second retry loop. Delivered means
  acknowledged: the `#response` from the notice VID (`handle_notice_answer`), or
  a non-retryable `trust-task-error` on the notice thread abandons it
  (`hcp::notice_error`, ahead of the spine's "terminal, not answered" drop); a
  mediator hand-off or a receipt settles nothing. `push::sweep` runs
  `hcp::requeue_notices` — a notice still owed that no unsettled push carries
  (its first attempt was never queued) is pushed again through the same engine,
  never by a loop of its own — then `hcp::expire_notices` to record the 24-hour
  abandonment. **Holds** are forgotten only by `operations::hcp::sweep_loop`
  (every minute, `vta_hcp::request::sweep_ended_holds`), with their `consent:`
  rows, once `remembered_until` has passed — never by the request path; the
  same loop forgets the token hashes of ended grants
  (`vta_hcp::check::sweep_ended_tokens`) and applies due Management Client
  removals (`apply_due_removals` → `vta_hcp::management_client::apply_due`,
  #1506: logged on failure, never ending the sweep), holding every pending removal while `[hcp] management_client` names
  the Management Client and giving each a fresh removal delay once it no
  longer does (#1511). Each removal event (`set`, the sweep, `enrolled`'s
  `drop_stale_with_events`) is told to the person's keys and the target by
  `operations::hcp::notify_removal_events` (`hcp/management-client/removal-notice`,
  pushed until answered, best effort: logged and audited
  `management_client.notice`, never undoing the change; the push sweep
  re-queues one no push carries, `requeue_removal_notices`); the acknowledgement
  and refusal route through `hcp::is_notice_answer` / `notice_error`, and
  `notice_still_owed` stops a delivery its `mcnotice:` row no longer owes. A per-request check's refusal is
  recorded through `hcp::refuse_token` (`vta_hcp::check::denied_event`), so a
  wrong-VID row names the leaked token's grant; the answer never does.
  **The approval is spent only by an issued grant**: `consent_status` takes
  the single-use consent grant and hands it back to `handle_grants_request`,
  which stores it again if the provider fails to issue; never consume it
  anywhere else — the one other taker is a fetched request's push, below,
  which follows the same take-and-put-back rule.
  **One-scan start** (`trust_tasks/hcp_fetch.rs`, `hcp::fetch`; the suite's
  questions 77–78): `grants/fetch-request/0.1` is served only to the
  Management Client in effect, over TSP/DIDComm (REST refused). Leg B goes to
  the site through `operations::outbound::Outbound` (never a new HTTP client),
  bounded by `fetch::FETCH_BOUND`; the answer and the request inside it are
  verified over the document as received (`proven_by`: a key that cannot be
  retrieved is `notFetched`, a bad proof `invalidRequest`), then held exactly
  as a `grants/request` from the site, with a `fetched:` row in `hcp_holds`
  (`vta_hcp::model::FetchedRequest`). The approval (`consent_decided` →
  `fetch::decided`) collects the grant as a resubmission would and pushes
  `grants/issued/0.1` through `push_trust_task_until_answered`: the row moves
  to `Pushing` by compare-and-set first (one approval, one push); each retry
  re-mints a token for the same grant (`fetch::reissue` from
  `sign_new_attempt`); `PushReissuer::redact_settled` (`fetch::redact`) strips
  the token from the finished push record; `push::sweep` runs
  `fetch::deliver_due` for a push never queued (after `NOTICE_REQUEUE_AFTER`).
  The site's `#response` (`fetch::handle_issued_answer`) or a non-retryable
  error (`fetch::error`) ends it. Never serve leg B: this VTA is not a site.
- **Tests**: the spine's in `trust_tasks/hcp_tests.rs`; the V0 demo end to end
  (A9) in `tests/it/hcp_demo.rs` — Keyring (the admin DID) over DIDComm through
  `MockVta`'s embedded mediator, the agent (a `did:webvh`) over TSP — with its
  normalised transcript `tests/it/hcp_demo.transcript.golden.txt`
  (`HCP_DEMO_BLESS=1` rewrites it). Run both with `cargo test -p vta-service
  --features hcp,vta-test-support/transport-harness --lib --test it -- hcp`
  (in CI, part of the one nextest invocation in *Feature combos
  (mediator-backed VTA)*).
- **Code**: `vta-service/src/trust_tasks/{hcp,hcp_tests,hcp_fetch,hcp_fetch_tests,hcp_transfer,hcp_transfer_tests}.rs`,
  `vta-service/src/messaging/auth.rs`, `vta-service/src/operations/hcp.rs`,
  `vta-hcp/`, `vta_sdk::trust_tasks::HCP_URIS`, `vta_sdk::retry_safety`.
- **Docs**: `docs/05-design-notes/hcp.md`, `docs/05-design-notes/hcp-tasks.md`.

### Agent payments (`payments/*/0.1`, feature `payments`)
- **What**: The VTA holds payment instruments, their limits and the mandates
  an owner gives an agent, and pays a seller on the agent's behalf; the agent
  never holds a credential. The subsystem is `vta-payments`
  (`AppState.payments`, configured by `[payments]`); `trust_tasks/payments.rs`
  is the spine's half: it authenticates and describes the caller, the
  subsystem decides. Twenty-nine draft tasks (and one notice the VTA sends,
  `instruments/frozen`), pinned in `vti-specs-payments`
  under a provisional authority (`trust-tasks.affinidi.com`), are served
  behind the feature.
- **Invariants to preserve**: the seven `payment-*` capabilities are
  **additive** — never add one to a role's derived set; a handler reads them
  from the stored ACL entry (`caller_has_capability`). Never decide anything
  about money, ownership or audit in the handler: every rule is in
  `vta_payments::service`. A declared code is sent only where the task's
  specification declares it (`payments::refuse` looks it up in
  `vti_specs::schema_index`); anything else is `internalError`. No card
  number reaches this VTA: no schema has a member for one and the guard in
  `vta-payments` refuses what reads as one. Every outbound fetch is
  `operations::payments::ForeignFetch` (the foreign-fetch profile) — never
  `reqwest::Client::new()`. `[payments] simulated` is development only and
  says so at boot. The Stripe rail's restricted key is the secret of an
  external account (`static-secret`, driver `stripe-shared-payment-token`)
  named by `[payments.stripe]`, read at each use by
  `operations::payments::StripeAccountRail` — never put the key in config,
  never cache it past a change of the account's secret, and answer
  "unavailable" (never a refusal) while the account cannot supply one.
  `[payments.stripe] test_mode` (default off) and the key's mode must agree,
  and the seller's challenge is read in that mode: never let a test key run
  a VTA set for live mode, or the reverse.
  The Link rail (`[payments.link]`, `operations::payments::LinkAccountRail`)
  reads its OAuth client secret the same way (driver
  `stripe-link-oauth-client`) and keeps each owner's grant in
  `payments_link_grants` (never backed up). Link's answer to the owner comes
  back as the owner's `payments/instruments/authorize`, never a REST route:
  never keep, log or audit the code, and never let a state answer for
  another instrument or owner. A path that deletes a DID records it with
  `operations::payments::owner_deleted`; `link_loop` ends its links at the
  provider and tries again until they are, so never drop a grant locally that
  the provider has not ended.
  A payment left waiting is put to the instrument's owner alone
  (`trust_tasks/payments/approval.rs`): one bound `task-consent/request`
  with the `payment.authorize` effect, built from what the VTA fetched from
  the seller. The owner's decision is applied only as the owner's own
  `mandates/create` (closed) or `cancel`, so never add a path that approves
  a payment without going through `vta_payments::service` as the owner, never
  let an approver set or a role stand in for the owner, and spend the
  consent grant before acting on it. A card's approval rules
  (`vta_payments::limits::ApprovalPolicy`, absent = always) say when the
  decision must prove the owner was verified on their device;
  `approval::check_proof` runs in the decision handler **before** the
  approval is recorded, verifies whatever proof is carried (a passkey, the
  device's enrolled UV key, a VTA-checked PIN) and refuses
  `evidenceRequired` / `evidenceInvalid` leaving the payment waiting. This is
  the only place the decision handler accepts `evidence`: never widen that to
  other approver sets, and never treat a carried proof as optional to verify.
  An unfreeze the card's rules want proven goes through the same ceremony
  (`approval::ask_unfreeze`, effect `payment.instrument.unfreeze`, bound to
  the owner and to that freeze): `check_proof` refuses its approval without
  a proof, and `unfreeze_decided` is the only caller that passes
  `proven = true`.
  A change to a community instrument that needs more administrators
  (`ServiceError::NeedsApprovals`) is held and put to the others
  (`approval::ask_administrators`, set `ADMINISTRATORS_SET`): the decision
  handler takes that set's members from `approval::administrators_now`, the
  context's administrators at that moment, never from config. Only
  `approval::Quorum` sets `Caller::co_approvals`, from a consent grant it
  took for exactly this request and counted against who governs now; a
  change not made hands the grant back. Never count the requester.
  A waiting payment on a community instrument is put to every administrator
  in one request (`raise_to_administrators`, `min_approvals` =
  `paymentApprovals`); `consent_decided` applies it as the deciding
  administrator, seeing the card through that administrator's live entry,
  with the other approvers who still administer it as `co_approvals`.
  `freeze` is the one change to an instrument that is not its owner's: whoever
  may see it and holds `PaymentInstrumentManage` or `PaymentRequest` may stop
  it, and only the owner unfreezes. Keep it that way round: a freeze may only
  ever reduce what can be spent. It and the other stops
  (`vta_payments::service::actions::STOPS`: `cancel`, `mandates/revoke`,
  `instruments/suspend`, `credentials/revoke`) proceed without their audit
  row (they fail towards stopped), and a freeze asks the rails to revoke
  unused credentials; never copy either to a task that can start spending. A freeze the request placed is told to the owner with
  one signed `payments/instruments/frozen` (`approval::notify_frozen`),
  pushed like any document to a device, after the instrument is stopped:
  never make the freeze wait for it, and never send one for a freeze sent
  again while one stands. `handle_pay` puts a payment to its owner
  only when the answer's `next` is `awaitingApproval`, never on the payment's
  state: one waiting on a stopped card answers `tryLater` and must not
  prompt.
  `transactions/export` takes records out of the VTA: it needs
  `PaymentHistoryExport` (reading history is not enough) and writes its audit
  row before it answers.
  `credentials/revoke` ends a payment only on the rail's word
  (`vta_payments::engine::revoke_credential`): a usable credential is
  revoked and the hold released; a charged one is never revoked and its hold
  never released; with no credential at the rail yet the payment is only put
  in doubt. Never release a hold in the handler or on the owner's say-so.
  Retention (`retention/set`) removes one thing, a receipt's document, in
  `operations::payments::sweep_loop` (every six hours, the one retry owner):
  never a payment, an amount, a state or a time, which the limits and the
  reference's single use are counted from, and never the receipt of a payment
  its owner has flagged.
  A key rotation carries payments state the way it carries collection claims:
  `operations::payments::carry_identity` at both sites in `trust_tasks/acl.rs`
  (swap-key and the hand-off rollover). A new path that moves an entry to a
  successor DID must call it, or the successor owns no card.
  A seller named by its DID is paid over `payments/seller/*`
  (`vta_payments::trust_task_checkout`, chosen by `ByTarget`), carried by
  `operations::payments::seller_loop`: signed as the VTA, sent
  `Outbound::end_to_end_only` (never the HTTPS binding: `pay` carries a token)
  with `send_once`, the reply read only when signed by the seller on the
  request's thread. A request that may have gone out and got no answer is
  `NoAnswer`, which the adapter reads after `pay` as `Unknown`: never send
  such a request again from here, and never retry it in the loop.
  Each request is bounded by `SELLER_ASK_TIMEOUT` (10 s, well under a
  client's timeout, since a payment makes up to four while the agent waits);
  past it the answer is lost, the same `NoAnswer`. An answer whose proof does
  not verify never reaches the waiter. Through a real mediator:
  `tests/it/payments_seller_tsp.rs` (`--features
  payments,vta-test-support/transport-harness`).
  Deletions bind at the payment: `operations::payments::VtaDirectory` answers
  from the contexts and the access list, so no deletion path calls into
  payments, and none needs to.
- **Code**: `vta-service/src/operations/payments.rs`,
  `vta-service/src/trust_tasks/{payments,payments_tests}.rs`, `vta-payments/`,
  `vti-specs-payments/`.
- **Docs**: `docs/05-design-notes/payments.md`,
  `docs/05-design-notes/payments-tasks.md`.
