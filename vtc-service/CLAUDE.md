# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Rust workspace for **Verifiable Trust Communities (VTC)**. A VTC manages a community of Verifiable Trust Agents. Unlike the VTA (which manages keys), the VTC handles community management, ACL, audit, policy (Rego), credentials, status lists, trust-registry sync, cross-community recognition, member relationships, endorsements, the public website, and the admin SPA. Part of the [First Person Network](https://www.firstperson.network/white-paper) project.

## Workspace Structure

`vtc-service` sits inside the wider workspace at the repo root. Key sibling crates:

- **vti-passkey** (`../vti-passkey/`) — The passkey ceremonies and storage shared with the VTA, over our own relying party (`vti_webauthn::rp`, aws-lc-rs; no OpenSSL).
- **vti-common** (`../vti-common/`) — Shared library: auth (JWT), ACL, store (local fjall + vsock), audit envelope/chain/writer + HMAC key store (the VTC event vocabulary is `vtc-audit`), error types, config, pagination cursors.
- **vta-sdk** (`../vta-sdk/`) — Shared SDK: types, VTA HTTP client, DIDComm protocol surfaces, `sealed_transfer`, provision-integration.
- **vta-service** (`../vta-service/`) — VTA library + local/dev binary (key management, did:webvh, mediator).
- **vtc-service** (this crate) — VTC binary service. Community management, policy, audit, public website, admin SPA.

`vti-common` is the canonical home for cross-crate types; VTC-specific business logic lives here.

## Key Differences from VTA

- **VTC isn't the key authority.** The VTA mints the integration DID + signing keys; the VTC stores the bundle in `secrets`. Every credential it issues goes through `credentials::Issuer` (`sign_held` for an identity the VTA holds), chosen by the DID's own declared key assurance level: level 1 signs locally (cached-locally pattern, bytes unchanged); level 2 or 3 asks the VTA through `vta/dids/attest` (VTI-KEY-080, 110, 111) and never falls back to the local operational key. `tests/it/issuer_census.rs` fails on a site that bypasses it. The level only goes up: the highest read per DID is recorded (`community` keyspace, `key_assurance_floor:`) and never undercut by a later read; a raise calls `IssuanceContext::refresh`. Status lists are signed on change, bound to the issuer's DID, level and attestation keys, and served as stored without signing or waiting (`status_list::publish`); never hold the status-list lock across a signature — reserve the slot (`status_list::reserve`), sign outside, and on failure `status_list::settle_unissued` — release only a definitive refusal, keep (never reuse, bit set, counted in `keptSlots`, alerted) a slot the VTA may have signed for (`Issuer::vta_signatures`, `AttestFailure::may_have_signed`); on success call `status_list::confirm_issued` only after the slot's owner is stored — a reservation left unsettled is kept by the boot sweep (`status_list::pending`) unless a record in `SlotOwners` names it (member, invitation, endorsement / vetter-grant row, a registration's `ticket_slot`, group or event-identity authority): a new caller of `reserve` adds its record there. A ticket's slot is reserved and recorded on its registration before signing and reused by every attempt (set its bit once no longer owed, and clear the record only after the flip lands; a recorded slot whose bit is already set is given up, never reused; it never passes to another registration — `series/split` gives a moved one's up and revokes its held ticket first); the boot sweep counts a stored ticket's slot too; the events sweeper records as revoked (and reissues, if owed) a held ticket whose bit is set though its record says live, healing any flip-then-write crash; only a ticket in the slot still recorded is stored (`tickets::keep`). Only `HolderError::NoAnswer` (the transport gave no answer) ends a sweep pass; a ticket's own failure backs off alone. Floors are recorded only for the community's own DID and did:webvh / did:webs / did:scid (`issuer::floor_recordable`, never did:web), seeded at setup and merged up on restore. No BIP-32 here.
- **Audience-isolated JWTs.** `aud = "VTC"`; cross-audience tokens are rejected.
- **Default port** 8200 (VTA uses 8100).
- **Twenty-odd keyspaces**, not the original two: `acl`, `sessions`, `members`, `community`, `policies`, `active_policies`, `audit`, `audit_key`, `install`, `passkey`, `status_lists`, `relationships`, `relationships_by_did`, `endorsement_types`, `endorsements`, `join_requests`, `sync_queue`, `sync_cursor`, `registry_records`, `config`, plus the website filesystem. The full live list is the keyspace fields on `AppState` in `src/server.rs`.
- **VTC never targets TEE.** Permanent non-goal (only the VTA runs in Nitro Enclave).

## Source layout (high-level)

```
src/
├── acl/                ACL storage, role types, capabilities, consent;
│                       `ops` (the `acl/*` operations)
├── admin_actions/      The administrator action list (parked consent, cooling off)
├── admin_events/       The console's live channel (`vtc/admin/events/*`)
├── audit_*.rs          audit index/checkpoints, `audit_ops` (`audit/{list,verify}`);
│                       the vocabulary is `vtc-audit`
├── auth/               session, extractors; `admin_passkeys` (`auth/passkey/*`)
├── backup/             Encrypted export / import; `ops`
├── badges/, boards/, elections/, notifications/
│                       Member badges, community boards, elections (feature
│                       `voting`), notifications
├── ceremony/           Decision pipeline (facts → verify → decide → effect/audit);
│                       `assemble` (one Facts builder for every purpose) +
│                       `orchestrate` (role-change + leave spines) + `listing`
├── community/          CommunityProfile storage; `ops` (profile, branding, theme,
│                       logo, requested attributes, join discovery, runtime config,
│                       the community's own DID log)
├── credentials/        LocalSigner + VMC/VAC/status-list builders; `exchange/`
│                       (OID4VCI issuer + OID4VP/SD-JWT/DI/bbs verifier, split into
│                       issue/verify/pending/jwt) + `vm_resolver` (the single shared
│                       DID-VM → key resolver + `check_issuer_binding`)
├── directory/, groups/ The member directory and community groups
├── endorsement_types/  Operator-registered endorsement-type registry; `ops`
├── endorsements/       Community statement (VSC), vetter-grant and IDVC rows +
│                       status-list flip; `ops`
├── git_ns/             Git namespaces (`git-ns/*`)
├── install/            Install-token state machine + claim secret; `ops` (claim,
│                       admin bootstrap, admin invites)
├── join/               Join-request lifecycle + `orchestrate` (submit spine:
│                       holder-binding → decide → auto-admit → admit audit);
│                       `ops` (decide, manifest, present, read, status),
│                       `invitations` (VIC issue/list/revoke/deliver)
├── members/            Member storage + lifecycle helpers; `ops` (read, update,
│                       remove, renew, rotate, personhood, credentials, …)
├── member_portal/      The member portal's sign-in and sessions
├── policy/             regorus engine, default policy bundle, evaluators; `ops`
├── recognition/        Foreign role-VAC verification (Phase 3 cross-community);
│                       `recognise` (TRQP), `admin` (the recognition check)
├── registry/           Trust-registry client + syncer + audit-log tail; `admin`
├── relationships/      VRC publish/revoke; `ops`
├── rooms/              Data rooms (host) and community-owned rooms
├── routes/             The HTTP surface, and only it: the Trust Task door
│                       (`POST /v1/trust-tasks`), the declared REST exceptions
│                       (`REST_EXCEPTIONS`: auth refresh/sign-out, credential
│                       exchange, OID4VP), the WebAuthn ceremonies, health, the
│                       public reads (profile, DID QR, status lists, DID logs),
│                       the member portal and the console's static assets
├── routing/            Security headers, CSRF, body cap, governor middleware
├── schemas/            The community schema store; `ops`
├── setup/              `vtc setup` wizard: `wizard.rs` (interactive) +
│                       `from_toml.rs` (`setup --from <toml>`, phase 2) +
│                       `phase1.rs` (`setup --setup-key-out`, mint the
│                       ephemeral key for headless two-phase bring-up).
│                       wizard + from_toml build one `WizardPlan` and share
│                       the `apply` effect driver.
├── status_list/        Bitstring status list allocator + storage + serve route
├── store/              Re-export of vti-common's keyspace abstractions
├── trust_tasks/        The dispatch spine: `routing` (one `AsyncDispatcher` every
│                       family registers on, keyed on its generated payload
│                       type) and a `*_tasks.rs` handler file per family
├── vetting/            Vetting, vetters, hidden vetting (`vetting-pcs`); `ops`
├── website/            Public website handler, bundle + deploy, default site; `ops`
└── wire.rs             Generated payload members read as this crate's types
```

**Where code goes.** A Trust Task's handler (authority, payload parse, refusal
codes) is a `register`ed handler in `trust_tasks/<family>_tasks.rs`; the
operation it runs lives in its domain module (`members::ops`, `policy::ops`, …)
and takes the **generated** `vti_specs` payload — never a struct of its own
parsed beside it (`trust_tasks::payload_type_census`). A member the generated
type folds (absent vs empty) is read from the received JSON with
`wire::sent`. `routes/` gets a new route only as a declared REST exception.

Before splitting a module out of this crate, read
[`docs/05-design-notes/vtc-service-decomposition.md`](../docs/05-design-notes/vtc-service-decomposition.md):
the step order (keyspace leaf, per-subsystem store structs, then the few
extractable subsystems) and where the program deliberately stops.

The admin SPA lives at `admin-ui/` (React + TS + Vite, baked into the binary at compile time by `build.rs` + `include_dir!`). The fallback public landing page lives at `website-default/` (plain HTML / CSS / JS, no build step).

## Operator docs

The reader-facing operator guides live under `/docs/03-vtc/`. Start there before touching code:

- `getting-started.md` — first-install walkthrough.
- `architecture.md` — keyspace + module map.
- `policy.md` — Rego authoring + activation discipline.
- `audit.md` — envelope shape, HMAC actor hashing, rotation.
- `cross-community.md` — Phase 3 recognition + trust-registry sync.
- `website-and-admin.md` — public website + admin SPA deployment.
- `admin-ui-plugins.md` — third-party plugin loader contract.

The Phase 0-5 spec is at `/docs/05-design-notes/vtc-mvp.md` — pinned decisions in §3, security invariants in §14. Section status notes flag which phase shipped each component.

## Build Commands

```bash
# Build entire workspace
cargo build

# Check compilation (faster, no codegen)
cargo check

# Run the service
cargo run --package vtc-service

# Skip the admin-UI npm build during cargo invocations (faster dev loop)
VTC_SKIP_ADMIN_UI_BUILD=1 cargo build -p vtc-service

# Run all tests
cargo test

# Run tests for a single crate
cargo test --package vtc-service

# Run a single test by name
cargo test test_name

# Lint
cargo clippy

# Format
cargo fmt
cargo fmt --check   # check only
```

### `build.rs` must only write under `OUT_DIR`

This crate is the workspace's only npm-in-build crate, and it has
already paid for breaking that rule once. Until #1243, `build.rs`
wrote two things into the source tree, and together they made
`cargo build -p vtc-service` **never** a no-op — every build, test,
clippy run and rust-analyzer check-on-save recompiled the crate from
scratch:

- `npm install` rewrote `admin-ui/package-lock.json`. Same bytes, new
  mtime — so `git status` stayed clean and nothing looked wrong — but
  the lockfile is one of the script's own `cargo:rerun-if-changed`
  inputs, so the script was dirty the instant it finished and re-ran
  on every build.
- `npm run build` regenerated `admin-ui/dist`, and `include_dir!`
  expands to one `include_bytes!` per file, making all 78 of them
  compile inputs of the lib. Each re-run refreshed their mtimes and
  forced a full recompile.

So: `npm install` goes through `run_npm_preserving_lockfile`, which
restores the lockfile's mtime when npm left the content identical —
that is the fix that closes the loop — and vite's `--outDir` points
at `$OUT_DIR` so the bundle isn't in the source tree at all. The
second is the Cargo rule rather than the bug fix, but it pays for
itself: `admin-ui/README.md` tells developers to run `npm run build`
by hand, which used to refresh 78 compile inputs and rebuild the
crate.

What does *not* work, in case it looks tempting: keeping the baked
files' mtimes stable across a re-run so the lib survives it. Cargo
rebuilds a build script's dependents whenever the script re-runs,
regardless of whether its output changed (measured, not assumed).
Not re-running the script is the only lever.

Before adding anything to `build.rs`, ask what it writes and where.
Guarded by `vtc-service/tests/it/no_rebuild.rs` and the "vtc-service
rebuild is a no-op" CI step — a cold-cache CI run never builds the
same tree twice, so nothing else would catch a regression here.

## Rust Configuration

- **Edition**: 2024
- **Minimum Rust version**: 1.95.0
- **Resolver**: 3
- **License**: Apache-2.0

## Integration flows

Moved here from the workspace `CLAUDE.md`, which keeps an index of every
flow. Each entry: what it does, the invariants to preserve, code, docs.
When adding a flow, add it here and a line to the root index.

### VTC first-boot setup (VTA-provisioned)
- **What**: Stands up a VTC by provisioning its DID + keys from a running
  VTA via a DID template (`vtc-key-roles` at level 2, the default;
  `vtc-host` at level 1; `vtc-host-classical` for a did:webs), then writing
  `config.toml`, the `did.jsonl`, the sealed key bundle, and a one-shot admin
  install URL. The VTC is **not** the key authority — the VTA mints; the VTC
  caches.
- **Key assurance level** (services slice 4, VTI-KEY-070 onward; D3: new
  communities only): `WizardInputs::key_assurance`, level 2 unless opted out
  (`key_assurance_level = 1` / `--key-assurance 1` / the wizard's prompt,
  `key_assurance_answer`, scripted with `Answer::Label`). `level_refusals` is
  the one list of what stands in the way of level 2 — did:webs (stays level 1,
  its default), no `[messaging]` (`VtaLink` rides the mediator), `did_method =
  scid` / `scid_also_known_as` (the VTA refuses them for key roles), and no
  TSP / DIDComm shared with the VTA's DID document (`messaging_leg`: `VtaLink`
  has no REST arm) — used by both front-ends and again in `provision_ask`.
  Before provisioning, level 2 asks the VTA with the setup key whether it
  serves `vta/dids/attest/0.1` (`probe_attest`, over `leg_order`: the
  operator's `provision_transport`, else the community's own leg first, then
  TSP > DIDComm > REST; bounded): the wizard explains and asks whether to go
  on at level 1 (default no); `--from` refuses (`require_attest`) naming the
  opt-out — **never a silent level 1**. `persist_then_grant` saves everything
  **first** (until then the minted keys exist only in memory: R2.1), then
  writes the community's entry as the rolled-over admin DID (D6,
  `write_attestation_grant`: `initiator` in `vta_context`, room capabilities,
  `attestation_grants = [vtc_did]`, VTI-ACL-111), each connection bounded
  by `CONNECT_TIMEOUT` and the request by `REQUEST_TIMEOUT` through
  `bounded_request`, which shuts the client down on every path (a dropped
  messaging client keeps reconnecting and fights the next one for the DID);
  a failure is not fatal and prints
  `rooms::vta_access::community_entry_command`. Both summaries say the grant
  dies with its writer's entry (VTI-ACL-112, `grant_writer_note`); a level-1
  delivery for a level-2 ask is warned (wizard) or fails after saving
  (`--from`, `level_shortfall`). A delivered level-2
  bundle gets `VtcKeyBundle::generate_derivation_root` (OS random) before it is
  stored, so nothing derives from the operational key (VTI-KEY-079, 114).
  **What breaks it:** deriving the level from the inputs instead of the
  delivered bundle (`provisioned_level_of`), regenerating a root a bundle
  already stores, or moving any remote call between the provision and
  `persist_provisioned`.
- **Entry point**: `vtc setup` (interactive) or, for headless bring-up, a
  **two-phase** flow mirroring mediator / did-hosting:
  1. `vtc setup --setup-key-out <path> [--context <id>]` — mint + persist
     an ephemeral `did:key` (0600) and print the `pnm contexts create …
     --admin-did` grant command. Reuses the shared SDK helper
     `vta_sdk::provision_client::driver::run_phase1_init`.
  2. *(out of band)* an operator / CI step holding VTA admin runs that
     grant — VTC deliberately never holds a VTA admin credential (no
     self-grant), same as mediator / did-hosting.
  3. `vtc setup --from <toml>` — load the now-authorised key
     (`setup_key_file`) and provision end-to-end (no TTY).
- **A did:webs VTC** (VTI-KEY-001, level 1): `identity_method = "webs"` (TOML)
  or the interactive method prompt. Provisions `vtc-host-classical` (`vtc-host`
  less the `pq-signing` slot CONVENTIONS §9.2 refuses) with `DID_METHOD=webs`
  at `[webvh] server_id` (required — no serverless did:webs); writes no
  `did.jsonl` and checks the bundle carries the `keri.cesr` stream and a
  did:webs DID. The bundle keeps the document's own key ids; a bundle without
  key roles whose ids are not `#key-0`/`#key-1` answers `key_role_ids` with
  them, so `LocalSigner`, DIDComm and `vtc status` sign as the document says.
  Service changes are the VTA's (`pnm webs update` / `vta/webs/dids/update`).
  `apply` = `run_provision_quietly` + `persist_provisioned` (testable with a
  VTA's reply); `provision_ask` builds what is sent.
- **Taking over a rotated did:webs key** (`vtc keys request` / `refresh`,
  `keys_cli.rs`, `setup/refresh.rs`): `pnm webs rotate` replaces the key and
  its id, so the stored bundle goes stale; boot then refuses
  (`stale_signing_key`, VTI-KEY-042) unless the host is unreachable (warns).
  The VTC keeps no VTA credential, so the keys come by the sealed hand-off
  `vtc oid4vp` uses: `request` writes a `BootstrapRequest` (seed + nonce at
  `<data_dir>/keys/refresh.request-key`, 0600), `pnm keys bundle <context>
  --recipient` seals `vta/contexts/secrets` output to it, `refresh --bundle
  --digest` opens it (digest pinned), resolves the DID afresh, and
  `successor_bundle` keeps each key only if the document publishes it under
  that id for its role. **What breaks it:** dropping the derivation root
  (`carry_derivation_root_to` — the first signing key stays the root, or the
  store becomes unreadable), or trusting the bundle's ids over the resolved
  document's. Level-1 only; a key-role bundle is refused.
- **Secrets**: `[secrets] backend = "vault"|"k8s"|"aws"|"gcp"|"azure"|`
  `"keyring"|"config"|"plaintext"` selects the store explicitly (validated,
  fail-closed); omit for legacy implicit resolution. All backends except
  TEE-KMS (a permanent VTC non-goal) are supported. Factory:
  `vtc-service/src/keys/seed_store/mod.rs::create_secret_store`. The
  interactive wizard's question (`setup/secrets_prompt.rs`) is built on the
  host probe and menu `vta setup` uses (`vti_secrets::setup`): never a
  cleartext backend (the explicit `backend = "plaintext"|"config"` in a
  `--from` file is the VTC's only way to one — don't add an interactive
  opt-in), the keyring only where reachable, otherwise an encrypted file.
- **First administrators**: the install claim writes the first
  `community-admin` (the passkey install `vtc/install/claim/passkey/*/0.1`,
  whose administrator DID is the passkey's own Ed25519 or P-256 `did:key`,
  proven by an assertion before any authority; or wallet claim 0.3 binding the
  plugin's approver as step-up factor). Setup and `vtc admin invite` without
  `--did` mint passkey invitations (token names no DID; the authority is
  recorded on the row, `install::InvitedAuthority`, and `finish` writes the
  entry when the community already has an administrator); `--did` mints a
  wallet one, whose entry (written at mint, create 0.2 item 3) expires with the
  invitation until claim/finish 0.3 makes it permanent, and goes with a revoke
  (`install::InviteGrant`, #2660). The console and `vtc/admin/invites/create/0.2` mint either kind
  (`did` absent = passkey); a passkey invitation always takes the gesture and
  consent an unrestricted grant takes, since nobody authorises it at the
  claim. `co_admin_did` adds a second;
  `--single-admin` writes `[acl] single_admin_mode` (see *VTC administrator
  action list*).
- **Code**: `vtc-service/src/setup/{wizard,from_toml,phase1}.rs` (both
  front-ends build one `WizardPlan` → shared `apply`),
  `vtc-service/src/main.rs` (`setup` subcommand),
  `vtc-service/src/config.rs` (`SecretBackend`).
- **Docs**: `docs/03-vtc/non-interactive-setup.md`,
  `docs/03-vtc/getting-started.md`,
  `docs/03-vtc/examples/vtc-setup.example.toml`.

### VTC link to its VTA: health (`vta_link::health`)
- **What**: Whether the community's VTA answers, for a community whose
  credentials it signs (slice 5, decision D2). `VtaLinkHealth` on `AppState`
  is fed by every `VtaLink::exchange` outcome and by a prober (`spawn_prober`:
  `trust-task-discovery/0.3`, also confirming `vta/dids/attest/0.1`; 5 s
  doubling to 60 s while down or refusing, 5 min while healthy). States
  `unknown` / `reachable` / `unreachable` / `refusing`. Reported in
  diagnostics (`ext.org.openvtc.vtaLink`), the action list's
  `ext["org.openvtc"].vtaLink` (`critical` at level ≥ 2, or when the level
  cannot be read) and the console dashboard, with the prober's own state.
- **Invariants to preserve**: the total deadline (VTI-TRN-050) is the
  exchange's own — `PeerTasks::exchange_by` holds selection, signing **and
  the send** to it and gives the reply wait what is left, so once the frame is
  out its timeout path (waiter abandoned, D4 TSP reset — local, may finish a
  moment past the deadline) always runs; never wrap an exchange in an outer
  timer of the same length (`the_vta_link_ends_an_unanswered_exchange_through_the_inner_path`
  fails if one comes back). A waiter is abandoned on drop
  (`PendingReplies::register_guarded`). Only a refusal of authority to
  `vta/dids/attest` or the probe is `refusing`; another task's refusal is an
  answer. A refusal ends only on evidence (an accepted attestation; for a
  refused probe, discovery listing attest), never by decay, and is reported
  only on fresh evidence (`refused_at`, a refusal within `DECAY`): an answer
  is not evidence, so it decays to `unknown`, raising no recovery. Never latched
  (R6.2, VTI-TRN-052/053): a reading decays to `unknown` after `DECAY`. The
  prober retries **no work** — on a fresh recovery it only wakes the owners
  (`Publication::wake`, which keeps the backoff; `community_events::kick`,
  `groups::bindings::kick`), each still the one retry owner of its own work;
  hooks run outside the lock and a panicking one is contained. One
  `security_alert` per transition of the **reported** state (freshness
  included, `state_of`) — never of the raw reading, or a decayed refusal
  alerts `refusing` with no code and a fresh one after decay stays silent;
  `recovered` only on evidence; none for a good first reading. A send cut
  off at the deadline returns at once, without the D4 reset. Readiness is
  unchanged.
- **Code**: `vtc-service/src/vta_link/health.rs` (+ `health_tests.rs`),
  `vtc-service/src/vta_link.rs`, `vtc-service/src/routes/health.rs`,
  `vtc-service/src/admin_actions/mod.rs`, `admin-ui/src/plugins/dashboard.tsx`;
  `MockVta::{suspend_messaging, resume_messaging}` (vta-test-support) makes a
  VTA go quiet for tests.
- **Docs**: `docs/03-vtc/credentials.md` (*Watching the link to the VTA*).

### VTC community-owned rooms (`vtc/rooms/community/*`, `vtc/rooms/offers/*`)
- **What**: Data rooms the community itself owns (design §8.4). The VTC is the
  owner (`ownerDid` = its DID) and host; **its own VTA is the key holder**,
  reached over `vta_link` (TSP > DIDComm, never inbound): it mints the room's
  DID from the `room` template, founds the group with the community as its only
  member, issues and vaults the community's own VMC + `admin` VAC, and later
  issues members' VIC/VMC/VAC (`rooms/owner/*` + `vault/credentials/receive`,
  unchanged VTA tasks, signed as the VTC's DID, which is a persona the VTA
  holds in `[rooms.community] context`). Members are offered admission and
  pull it (`offers/list`, `offers/accept` with a KeyPackage → Welcome), and read
  where each admission stands with `vtc/rooms/memberships/list` — the one record
  every surface (portal, `pnm`, OpenVTC) shows, beside the VTA's `rooms/keys/list`.
  Never give a surface its own record of acceptance: every step of accepting
  answers a repeat with its first answer (`key-package/0.2` returns the held
  KeyPackage, the kept Welcome, `alreadyJoined`) so any surface finishes another's.
- **Invariants to preserve**: the VTC holds no room key or group secret, and
  never falls back to one (`noKeyHolder`). Remote first: a create stores the
  room only after mint + group + credentials; an admission is recorded only
  after `group/add` answered; a removal only after `group/remove`. The owner's
  record (`community_rooms` keyspace, backed up) is **never read on the host
  path** (I5). `vtc.rooms.manage` (not `vtc.rooms.admin`) gates the admin
  tasks; changes take the requester's bound step-up and do not park. Offers
  answer only the proven signer, and only an active member. Never log or audit
  a Welcome, a KeyPackage or a credential. Absent `[rooms.community]` = off.
  Serverless room identities are served at `/room-dids/<id>/did.jsonl`.
- **Renewal** (`rooms::community_renewal`, create item 6's SHOULD): a sweeper
  reissues the community's own VMC + `admin` VAC within `[rooms.community]
  authority_renew_within_days` (default 30, ≤ half the life) and stores each
  **under the vault handle it replaces** — never add one beside the other. Handles
  are recorded at create (`authority-renewal:<room>`), else found by
  `vault/credentials/query` + `get` (needs `vault-read`), choosing among several
  by the VTA's own rule (`room_oracle::current`: latest `validFrom` in force; a
  tie is refused with the vault ids, to archive one). Remote first: the
  owner's record's `ownerAuthorityValidUntil` is written last; the sweeper is
  the only retry owner (capped backoff + jitter); failures are `warn`ed,
  audited at the start of a run, and shown in `get`/`list`'s
  `ext["org.openvtc"].authorityRenewal`. No "renew now" task exists.
- **The room's profile** (create 0.4 / update 0.3, `rooms::community_profile`): the label
  and description — never the tags — go only to the community's own VTA in
  `rooms/keys/profile/write`, as the community, and into the room sealed; never the host
  record, a credential or `register`. A write that did not land is `pending`, never a failed
  request; the profile sweeper is its one retry owner and always writes the room as it is
  then. Needs `room-open` on the community's VTA entry.
- **The signal delay** (create 0.5 / update 0.4 / get 0.5): the one owner's term that lives
  in the **host** record (`vti_rooms::Room::signal_delay`, which the watcher reads at fire
  time), since the community is both admin and host — never a second copy in the owner's
  record. Update writes the host record first and puts it back if the owner's record then
  fails (together or not at all); a delay-only change is a `detailsUpdated` change with no
  profile write. `SIGNAL_DELAY_POLICY` is `Either`, so `signalDelayNotPermitted` is baselined.
- **Record members** (create 0.6 / update 0.5 / get 0.6): the profile's `recordMembers`
  (replies and reactions) an administrator sets — kept on `room-profile:<room>` as
  *requested* until a profile write carries it, then as *written*; a request that set them
  replaces the read-back's, otherwise the read-back's are carried over. `get/0.6` answers
  only the written set, never a pending request's; a request arriving while a write is in
  flight keeps the room pending. Never refuse an unknown value. The console's box starts
  ticked on create and sends the set on edit only when it changed.
- **Archive and remove** (`vtc/rooms/community/{archive,unarchive}/0.1`, `remove/0.2` and
  `removal/cancel/0.2` (0.1 still served); `rooms::community_lifecycle`): the **owner's** lifecycle, stored on
  `OwnedRoom.status` — `active → archived(readOnly|noAccess) → removalScheduled → purging →
  removed` — beside the host's, which stays computed and never set. `readOnly` freezes the
  host record (`vti_rooms::Room::frozen_at`: every task but a read refused, the owner's
  Admin acts excepted); `noAccess` and every removal **reset** the room (one `room`
  withdrawal, the only one a private room's host applies), then re-issue the community's
  own credentials **after** the reset's second (`validFrom < revokedAt` is withdrawn) —
  admitted members become `suspended`, open offers withdrawn. A reset is recorded as a
  `Pending` change **before** it is asked for and finished by the lifecycle worker (the
  one retry owner, also for purges and for restoring suspended members by renewal);
  never reset twice once the host accepted one. Removal only from archived; the purge
  first has the VTA **retire** the room as its owner (`rooms/owner/retire/0.1`,
  VTI-VTA-021, through `vta_link` like `revoke_at_host` — never `vta/webvh/dids/delete`,
  never `VtaClient`) — **before** host rows go and while the served DID log is still
  served, so the VTA resolves the room and this community takes the final list as its
  host (#3179) — then deletes host rows, every blob (incl. moved copies), assignment and
  bindings, and keeps a tombstone (`hosted_snapshot`, members' records without
  credentials). **The served log is never deleted** (VTI-KEY-064): a serverless answer's
  `deactivation.logEntry` is appended to it (`CommunityRooms::append_did_log`) **only once
  verified** — `did_log_install::check` over the served log plus the entry (proofs, chain,
  DID, byte prefix), exactly one entry added, `deactivated: true` — else nothing is written
  and the retirement stays pending as the community's own refusal `deactivationUnverified`
  (never append an unverified line); the entry already the last line, byte for byte, is
  appended (a repeat after a lost answer is answered from the VTA's record with the same
  entry), and it stays served deactivated. A serverless room's `published` is true only once
  the entry is the served log's last line; a room with no log kept is retired serving
  nothing (`published: false`). A hosted one records `published` only (the VTA republishes
  by itself). The community is a room's only host (no mirrors), so `hosts` names it alone. `retiredAt`, the final head
  and the versionId go on `OwnerStatus::room_retired`. `remove/0.1` items 7–8 (stop
  serving, delete the DID) are superseded by VTI-KEY-064 and trust-tasks-tf #1639. The
  retirement never holds the purge: a refusal or no answer is
  `OwnerStatus::did_retirement_pending`, retried by the lifecycle worker (its one retry
  owner: 5 min doubling with jitter to 24 h, 24 h after a refusal). **No fallback**: a VTA
  answering `unsupportedType` / `unsupportedVersion` is a refusal like any other (the item
  says to upgrade the VTA) — never delete the DID instead. A refusal, or a day unanswered,
  raises one `rooms.didRetirement.review` queue item per room (`Act::RoomDidRetirementReview`,
  serde name stored — never rename; `vtc.rooms.manage`) whose fix is chosen by the code
  (`retirement_fix`: `noAuthority` = the community's authority over the room lapsed,
  renewal must be live; `noSigningKey`; `notDeactivatable`; unsupported) plus the owner's
  manual `pnm rooms retire` (`retirement_command`), refreshed on the open item whenever the
  instructions, command or code change (`queues::refresh_room_did_item`: digest and slots
  made again, deciders asked again); approve retries now, decline writes the
  done marker (never re-raised), a background success closes it (audited `roomRetired`,
  the note naming the versionId, never the `reason`; older chains carry `didRetired`), and
  `queues::reconcile` raises a missing one. Rooms removed earlier with a `not retired`
  note are backfilled by the worker. The
  0.3 / 0.1 reads stay served: purged rooms hidden, `suspended` read as `admitted`.
  **Renewal keeps the community's authority in force through the purge** until the room is
  retired, whatever the VTA refused with — the worker retries every refusal, and each retry
  needs the authority (`retirement_needs_authority`): `forget_room_state` never deletes
  `authority-renewal:<room>`, the sweeper forgets it.
- **The stated minimum** (`remove/0.2`, VTI-APV-025; `rooms::community_removal`): every
  removal carries a `RemovalRecord` (`Pending`/`OwnerStatus.removal`, wire
  `RemovalSchedule`) fixed at its **first** request — a reschedule keeps it, never restarts
  the minimum. The settings (`removal-settings` in `community_rooms`, backed up; seeded from
  `[rooms.community] removal_minimum_grace_days` (default 7, 0 allowed) and
  `removal_grace_days`) are data, not runtime config: `removal/settings/update/0.1` raises
  at once on a bound step-up; a lowering is `Act::LowerRoomRemovalMinimum` (threshold one),
  waived only in single-administrator mode, else `pendingMinimum` after the old minimum when
  nobody else holds `vtc.rooms.manage`; applied on `load`. Below the minimum is
  `Act::ExpediteRoomRemoval` through `gesture_then_one_agreement`: approvers are other
  **holders** of `vtc.rooms.manage` (`threshold_one`, not approve scope); park → scheduled
  at the minimum, `expediteActionId` + `requestedPurgeAt` recorded, the approved re-run
  `bring_forward`s (audited `removalExpedited`); single-administrator mode waives it on the
  bound step-up (`Critical`, whether or not other entries exist — the existing
  `gesture_then_consent_for` semantics); nobody to agree → `graceBelowMinimum`. `remove/0.1`
  is held to the minimum and refuses an expedite (`permissionDenied`, naming 0.2). Every
  removal scheduled, moved or cancelled raises an acknowledge item
  (`Act::RoomRemovalNotice`, kind `rooms.community.removal`, `admin_actions::removal_notices`)
  for the other holders — **holders**, like the threshold-one acts (`may_decide`), never
  approve scope — an expedite held at the minimum included; a revision invalidates the last,
  and `settle_purging` closes the notice and any open expedite when the purge begins; a
  cancel closes them. An expedited purge begun at once raises an unrecorded notice saying so.
  Any holder of `vtc.rooms.manage` cancels. Never move a scheduled removal from a settings
  change. Judged outside the locks, so: the worker begins a purge only if, under the room
  lock, it is still the removal it read and still due (`purge_due`); a removal whose room
  moved is `Refusal::Moved`, re-judged once, then `taskFailed`/`conflict` — never
  `wrongState`, whose details cannot name a removable state; `community_removal::write`
  refuses (`Conflict`) a minimum that moved since it was judged. A grant (waiver or
  agreement) is spent inside `schedule` / `bring_forward` / `write`, under the lock after
  the re-check and before the write — never before the call. An expedite is credited to
  its own requester (the approved action's, or the signer), never `removal.requested_by`,
  which a reschedule keeps as the first requester: audit actor, notice exclusion and text.
  An approved expedite runs only while the removal's `expediteActionId` is that action
  (`bring_forward` re-checks under the lock) — the state pin alone cannot tell two
  expedites of one removal apart. In single-administrator mode a superseded action is
  closed only after the write that supersedes it lands; a held expedite closes the one it
  replaces before recording itself, which fails closed (a lost record leaves no live
  expedite). A later reschedule that is not expedited keeps a waiting expedite standing
  (a decision: the agreement is the consent; cancel to withdraw it).
- **Code**: `vtc-service/src/rooms/{community,community_profile,community_lifecycle,community_removal}.rs`,
  `vtc-service/src/trust_tasks/community_room_tasks.rs`,
  `cnm-cli/src/rooms.rs` (`cnm rooms …`).
- **Docs**: `docs/03-vtc/community-rooms.md`.

### VTC room file migration (`vtc/rooms/storage/migrate`)
- **What**: Moves a hosted room's existing blobs onto the storage config it is
  assigned to (`data-rooms-files.md` §7.3; 0.2 served beside 0.1, each answered
  at its own version, one engine; `vtc/rooms/get/0.3` reports the migration through
  `vtc/_shared/0.1/room-migration`): copy, read back and verify against
  every chunk digest and the whole-blob digest of the committed manifest, switch,
  and the old copy deleted by collection after the orphan grace window. No key.
  `vtc.rooms.admin`, parked as `Act::ChangeStorage`; VTC-only (`room-host` has
  one config).
- **Invariants to preserve**: the switch is **one `Batch`** in `room_blobs` (entry,
  `moved:` row for the old copy, counters, plan row, record), applied only while
  the entry is byte-for-byte what it was when the copy began — never a sequence of
  writes. The target's bytes are reserved at start and converted per switch; the
  old copy counts against its config (so a `draining` config does not retire)
  until collected, never less (§6.1). Before writing a copy, a pending `moved:` row
  of the same blob on the target is reclaimed under the lock, so collection never
  deletes what a switch is about to name. The runner (`rooms::migration`) is the
  **one retry owner** (migrate/0.2 item 10): capped backoff + full jitter, `paused`
  only after `MIGRATION_MAX_ATTEMPTS` in a row (never earlier; `capacity` never,
  since the bytes are reserved at approval), then it tries again by itself at
  `nextAttemptAt` (`PAUSED_RETRY_SECS`, jittered, `resume_due`). Its pre-step check
  of the target (not `active` → `destination`, no usable store → `credential`) is
  a failed attempt like any other. A paused migration always carries `pausedCause`
  and a `lastError` scrubbed of URL queries, tokens, the room id/prefix/hash and the
  blob ref. Re-issuing the task — at either version — answers a `queued`, `running`
  or `paused` migration with itself, resuming a paused one at once, **without**
  parking, keeping its `toConfig` and `reason` (a request's rate is adopted), and
  audits the resumption with its requester. A copy that does not verify is
  `failed`, never retried. `toConfig` is fixed at approval and kept through a
  reassignment (item 9). Orphans are never planned or counted; one orphaned or
  collected while a migration is open is dropped at once by
  `drop_from_migration` — plan row + reservation before its switch, `mdone:` row
  (done and total counts) after — and `skip` adjusts only while the plan row
  exists, so nothing is counted twice. **Queueing is per target config**
  (item 13): a migration to a config with another `running`/`paused`/`queued` one
  is `queued` (bytes reserved at approval, nothing copied) and `promote_queued`
  starts it in approval order (`seq`) once those finish; 0.1 reports `queued` as
  `running`. A restore pauses a running one (`pause_after_restore`, cause
  `destination`, no `nextAttemptAt`), and the blob in flight is re-verified. A
  target retired under a move leaves it paused and retrying forever — the
  specification has no way out yet; don't invent one here.
- **Code**: `vti-rooms/src/blobs/migrate.rs`, `vtc-service/src/rooms/migration.rs`,
  `vtc-service/src/trust_tasks/storage_tasks.rs` (`handle_migrate`),
  `admin-ui/src/plugins/rooms/RoomDetail.tsx` (`MoveExistingFiles`).
- **Docs**: `docs/02-vta/data-rooms.md` (*Moving a room's files*).

### VTC member directory (`vtc/directory/*`)
- **What**: The community's field schema (`fields/*`), each member's card
  (`card/{show,update,assert}`), and browse/search/show (`entries/*`, plus the
  lookup by DID, `query/0.1` and `0.2`, which also answers the member's
  `entryId` — only where the answer is given at all, so only to a caller
  already shown the member), every read a **projection** for its caller; pictures
  (`images/{upload,get}`), external cards (`card/{publish,public}`),
  administrators' notes (`notes/*`), the export, and credential-sourced fields
  (`card/present`). Groups are their own family (*VTC community groups*);
  introductions are a later phase (design §14).
- **Invariants to preserve**: a value leaves only where the member's own
  visibility, the field's ceiling **and** the `directory` policy all admit the
  viewer — intersected, and the policy can only narrow (`directory::project`,
  VTI-DIR-020/021). Withheld means absent; nothing visible is the same
  `notFound` as no such entry (VTI-DIR-110). A viewer's stars, lists and notes
  are never stored here (VTI-DIR-001). Administrators' notes
  (`directory::notes`, `vtc.directory.notes`) are the opposite case: kept here,
  never in a card or any projection, append-only (a redaction is a later note),
  and released to their member only by `notes/export` behind a bound step-up at
  Critical (VTI-DIR-030 – 033). A verified value (`directory::present`,
  `card/present`) is written only from a presentation whose holder is the member
  (their DID, or an SD-JWT key their DID lists and the key-binding `kid` names),
  bound by the presentation's signed `nonce` = the request `id` and `domain` =
  the community DID; only the named claims are kept, never the presentation, a
  lapsed one is hidden by `Subject::from_records` and withdrawn by the sweeper,
  and a refusal's reason is logged, never answered. A picture is stored only as the
  community's own re-encoding (`directory::images::reencode` — never a byte as
  sent, never metadata), goes only on its uploader's card, and is read only
  through the projection (`images/get`), never by digest alone. An external card
  is the member's signed JSContact card, stored and served exactly as received
  (`directory::external`); the community never composes or signs one, publishes
  only one that is exactly the member's public values in the fixed mapping,
  and **never serves a stale one**: every serving path calls
  `external::served`, which reconciles first, and a withdrawal stops serving
  before the registry pointer goes. Departure withdraws it before anything
  else (VTI-DIR-120). Entries are keyed by a random `entryId`,
  never a DID; a rotation moves only the `entry:<did>` index (VTI-DIR-050/122).
  A member writes only `member`-sourced values, an administrator only
  `admin`-sourced ones, and derived ones (`role`, `joinedAt`, `did`,
  `personhood`) are read from the ACL and member records, never stored
  (VTI-DIR-011/013). A card update older than the one in force is
  `superseded` (VTI-DIR-012). A field widening parks as
  `Act::ChangeDirectoryPrivacy` for the other holders of `vtc.directory.admin`
  (VTI-DIR-024); `directoryWrite` policy refuses values and is never asked about
  a change that only narrows. Search never matches a DID for a member, cursors
  are bound to caller and question, facet counts below *k* are never exact
  (VTI-DIR-044/112/113). Every write is audited by reference, never a value.
- **Code**: `vtc-service/src/directory/` (`fields`, `cards`, `values`,
  `project`, `read`, `write_policy`, `images`, `external`, `sweep`),
  `vtc-service/src/trust_tasks/directory_tasks.rs`,
  `vtc-service/policies/default/{directory,directory_write}.rego`.
- **The portal's key**: a member sign-in (`auth/oob/prove/0.3` or `0.6`) offers
  `signingScope: ["vtc/directory"]`; `redeem` records a delegation for `K_b`
  (`member_portal::delegation`), and the member directory tasks read a
  document `K_b` signs as the member's while that session is live
  (`Writer::Delegated`: never `public`, never external). Never let a
  delegation outlive its session, keep it alive, or cover `auth`, `acl`,
  `consent`, `task-consent` or `confirm`.
- **Docs**: `docs/03-vtc/member-directory.md`,
  `docs/05-design-notes/vtc-member-directory.md`.

### VTC community groups (`vtc/groups/*`)
- **What**: The community's groups, each with its own `did:webvh` that the
  community's VTA mints from the `vtc-group` template and holds, and a community →
  group DTG `AuthorityCredential` (`issue-membership`) the VTA signs **as the
  community** through `keys/sign-document` (`vta/dids/attest` at level 2,
  `credentials::issuer::sign_held`), with a slot in the community's
  revocation list and an expiry. Served: `create`, `update`, `delete`, `list`,
  `show`, `members/{add,remove,list}`, `join`, `leave`, `requests/{list,decide}`
  `managers/{add,remove}` for **static** and **dynamic** groups, and
  `bindings/{add,remove,list}` for **room**, **grants** and **role** bindings.
- **Dynamic groups** (`groups::dynamic`, VTI-DIR-011/103): members are
  whoever the rule admits over verified facts (role, `admin`/`credential`
  fields — re-checked against the schema at every evaluation — personhood,
  join date), less **opt-outs** (`gopt:<groupId>:<entryId>`, written by
  `leave`, withdrawn by `join`, never overridden). The sweeper is the one
  recompute owner (5-minute tick, kicked by `admin_events::notify` on
  `Members`/`Directory` and by create/update/join): admits with source `rule`,
  credential first, and ends rule-sourced memberships the rule no longer
  admits. `members/add|remove` refuse `dynamicGroup`; a dynamic group stores
  `closed`, answers no `joinPolicy`, and never carries authority
  (`groupNotEligible`, and `authority::rows_for` skips it).
- **Room bindings** (`groups::bindings`): a manager holding `vtc.rooms.manage`
  binds a community room, after the bound gesture `members/add` takes (never
  parked). The reconciler is the one owner of every effect: it offers each
  active group member admission through the normal offer path (recorded only
  after the VTA answered), keeps `MemberRecord::sources` (`gb_…` ids, plus
  `direct` for an administrator's admission), owes a `LeftGroup` removal
  through `rooms::departures` when no source is left — never removing a direct
  admission — and renews bound admissions into `offers/list/0.4` `renewals`
  (membership + authority, never an invitation; the renewed `validUntil` becomes
  the admission's own).
- **Group grants** (`acl::group_grant`, `groups::authority`, VTI-DIR-100 – 105):
  what a `grants`/`role` binding confers is written onto each member's entry as
  `groupGrants` rows (one per capability × binding, naming the group), and
  every gate still asks `VtcAclEntry::can`. A row counts only inside the
  member's role ceiling and while it may act — **at read time**, so a role
  change that brings one into force is a conferral `newly_conferred` sees
  (`VtcAclEntry::conferring` counts rows) — and confers nothing to approve.
  `authority::provision` is the one writer (git-ns write lock; `acl/*` writes
  keep the rows as stored); it writes only what the binding's delegator holds
  **not through a group**, nothing for a group that is not `closed`, keeps a
  suspended member's rows, and is run by the binding reconciler each pass. The
  tasks gate every change (VTI-DIR-104): binding an authority-conferring
  capability and adding a member are `Act::GroupAuthority` (subject
  `group:<id>` or the member), removing a member is `settle_reduction_as(
  Act::ReduceGroupAuthority)` (cooling-off included), removing the binding or
  deleting the group is one group-wide `Act::ReduceGroupAuthority` whose
  approvers exclude every group member (unopposed: gesture + `Critical` per
  member, no cooling-off). Their requester is the group's manager, so
  `requester_still_authorized` asks `vtc.groups.manage`, not an admin role.
  Nothing is recorded while parked; the approval re-runs the handler.
- **Where identities are published** (`did_hosting`): the runtime key
  `dids.webvh_server` (`local` or a VTA hosting-server id; `config/patch`,
  import, the Groups page) is read live at every group and community-room
  mint and overrides each kind's `webvh_server`; unset, those apply. It never
  moves an identity already minted, and is not consent-gated.
- **Renewal** (`groups::renewal`, create item 5's MUST): a sweeper renews a
  group's authority within `[groups] authority_renew_within_days` (default
  `max(30, credential_valid_days)`, ≤ half the life) **in the slot it already
  holds** (deletion's one bit revokes every authority it was issued), and each
  active member's credential within a third of its life, offered with the
  current authority. Remote first; the sweeper is the only retry owner
  (`grenew:` schedules, capped backoff + jitter); no "renew now" task.
- **Invariants to preserve**: the VTC holds no group key and never falls back to
  one (`noKeyHolder`). Remote first: a group is stored only after its DID and its
  authority exist; a served log is published before anything verifies against
  the DID and withdrawn when a later step fails. Who manages a group is
  `vtc.groups.manage` on the live ACL entry — unqualified for every group and
  creating, or a resource grant `group:<groupId>` — never the group's record. A
  group the caller may not see is `notFound` on every task, like one that does
  not exist; `memberCount` only where `showMembers` admits the caller,
  `managers`/`credentialAuthorityValidUntil` only to managers. A dynamic rule
  reads only verified facts (role, `admin`/`credential` fields, personhood, join
  date), never a `member`-sourced field. The group's DID document carries no name
  or description. The `groups` policy only refuses. Audit by reference. A
  member's group credential is a DTG `MembershipCredential` the VTA signs **as
  the group** (`keys/sign-document`, the group's own key; `vta/dids/attest` at
  level 2, via `credentials::issuer::sign_held`), issued and offered
  **before** the membership is recorded, with no status list (expiry is the
  revocation). The directory's `groups` audience counts only groups both belong
  to whose member list the viewer may see (`groups::audience_groups`). Departure
  ends every membership and withdraws pending requests (`groups::on_departure`,
  before the card's own departure). Nobody decides their own request. A
  manager's appointment is a resource grant written under the git-ns write lock
  (so `acl/*` writes keep it); a granter who departs or no longer covers it
  sends it to an `acl.grants.review` item (`groupGrants`), withdrawn on decline
  or at the deadline (`groups::managers::sweep`). The grant/review/withdraw machinery is
  `acl::appointment`, shared with board facilitators; keep both kinds on it.
- **Code**: `vtc-service/src/groups/` (`mod`, `identity`, `policy`),
  `vtc-service/src/trust_tasks/group_tasks.rs`,
  `vtc-service/policies/default/groups.rego`, `vta-sdk/templates/vtc-group.json`.
- **Docs**: `docs/03-vtc/groups.md`.

### VTC administrator action list (`vtc/admin/actions/*`)
- **What**: Second-party consent at the VTC. An operation that needs other
  administrators' agreement — an authority-conferring grant or admin invite
  (VTI-APV-018), a reduction of another administrator (APV-019), lowering the
  consent threshold (APV-020), authority policy (VTI-VTC-022), a custom role
  define/delete, a restore's commit, any change to the trusted-witness list
  (VTI-CMP-090), to a join criterion (`vtc/schemas/accepts/{register,delete}`,
  kind `join.criteria.change`; hidden vetting's `vtc/vetting/hidden/{publish,withdraw}`,
  kind `join.criteria.hiddenVetting`) or to the personhood policy (kind
  `policy.recognition.change`; VTI-APV-023) — is **parked** after the requester's
  operation-bound step-up (202 + `trust-task-next-step` naming the action) and
  **runs itself on the N-th approval**, every check re-run against the
  community as it is then (APV-017). The same list holds `coolingOff` items (a
  reduction nobody but requester and subject could approve; lands after
  `acl.removal_cooling_off`, cancellable by the requester only) and
  `acknowledge` items (each offline ACL write, VTI-VTC-023, record type
  `vtc/operator/offline-write/0.2`).
- **Invariants to preserve**: an approval is a `task-consent/decision` signed
  by the approver's **own DID** (wallet or `cnm`), never a console key;
  `webauthn` / `approverSigned` evidence rides beside it, never instead. The
  requester never approves, nor the subject of a reduction. One decline closes
  an action. Execution is crash-safe (`executing` + effect record, reconciled
  by the minute sweeper). **Single-administrator mode** (VTI-APV-022, `[acl]
  single_admin_mode`) is host-only (setup writes it; `config/patch` / import
  refuse it), waives a consent only when the approver set is **empty**, on the
  requester's bound step-up, always `Critical`-audited and bannered; it never
  skips a reduction's cooling-off. Never widen it to a non-empty set or make
  it patchable.
- **Code**: `vtc-service/src/admin_actions/`,
  `vtc-service/src/acl/{admin_consent,single_admin}.rs`,
  `vtc-service/src/trust_tasks/action_tasks.rs`, `cnm-cli/src/actions.rs`.
- **Docs**: `docs/03-vtc/admin-access.md` §2–3,
  `docs/05-design-notes/vtc-action-list.md`.

### VTC member portal (`/members`, `/v1/member/*`)
- **What**: Where a community's members sign in — a separate application from
  the console, enforced by the daemon, not by what the page shows. Sign-in is
  the **trigger-link key grant** (`auth/oob/*` on `/v1/trust-tasks`,
  `trust_tasks::oob_tasks` + `member_portal::oob`: the browser's
  non-extractable `K_b` opens a request, a wallet claims it with a throwaway
  `K_a`, proves membership and the on-screen number, and returns a grant
  signed by the member's DID naming `K_b`; only `K_b` redeems it), a portal
  passkey, or — **deprecated** (contract C7) — SIOPv2 issued by the member's
  VTA (wallet `walletProfile` + `proxyLogin`, against
  `<origin>/v1/member/wallet`). Never the extension's self-issued `login()`,
  which presents its own `did:key`. For `auth/oob`: the ACL string check comes
  before any DID resolution; every state change is a compare-and-set under one
  process lock; a failed step from the lock holder declines the request; step
  1 and 2 responses are signed for `assertionMethod` in the attested exchange
  (`claim/0.2`, `prove/0.3`, `respond/0.3`, level 1 only) and for
  `authentication` by the key the community lists there in the operational
  exchange (`claim/0.4`, `prove/0.6`, `respond/0.4` or `0.5`, every level); at key
  assurance level 2 or 3 the attested exchange is refused as
  `unsupportedVersion` before anything changes (VTI-KEY-087) — never sign a
  sign-in reply through the VTA, and never serve the attested exchange at
  level 2; `identify` is verified for `authentication`, `grant` 0.3 / 0.4 for
  `assertionMethod` and `grant` 0.5 for `authentication` — from an approver at
  key level 2 or 3 only under its `operational` key (VTI-KEY-089, 234) — and
  `respond` takes only the grant version its `prove` offered towards. A key
  acting for someone (a console key, a portal sign-in key) is refused on every
  grant, `approve-response` and `task-consent/decision`, in every version
  (VTI-KEY-235, `helpers::acts_for_approver`).
- **Invariants to preserve**: only an **active member** (live ACL entry, not
  expired/suspended/`application`, member record not removed) signs in, and
  that is re-read on every request and refresh — never trusted from the
  session. Portal tokens carry audience `VTC-member`; console extractors
  validate `aud = VTC`, so the two never cross — do not add a shared audience
  or make a console extractor accept both. Portal sessions and passkeys live in
  `member_sessions` / `member_passkeys`, never `sessions` / `passkey`: that is
  what stops a member-who-is-also-an-admin from redeeming a portal refresh
  token, or a portal passkey, at the console. Portal cookies are
  `Path=/v1/member` (`__Host-vtc_member_csrf` is `Path=/`), and the CSRF gate pairs
  them by path. Adding or removing a portal passkey requires a wallet-proven
  session (`amr` contains `did`). The bundle imports no console shell, plugins
  or API client. The console's login page uses the same `auth/oob/*` flow
  with `ext["org.openvtc.session"].audience = "admin"`: the audience is fixed
  at `request`, signed into step 1 and step 2 (so the grant's
  `contextDigest` covers it), and `redeem` issues exactly that audience's
  session — the console's (`routes::auth::mint_admin_cookie_session`, ACL
  admin role read now) or the portal's, never the other. Never let a
  member-audience request reach the console minter, and never read an
  unreadable audience as `admin`.
- **Data rooms in the portal** (`src/members/Rooms.tsx`, `wallet-rooms.ts`):
  the pages talk only to the member's wallet (`window.vtaWallet.rooms`, the
  extension's P7b channel), which acts as the member's persona through their
  VTA. Never add a `/v1/member/*` route that carries room content, a
  presentation or a key, and never import the extension's code: the wallet's
  gates (the page is the `SignInPortal` origin, rooms the member shared, each
  write confirmed) are the authorization (`data-rooms-files.md` §8.5).
  A room holding messages is shown as its conversation (`conversation.ts`),
  laid out from `rooms.conversation` — the wallet's `assembleRoomRecords` view.
  Never re-derive kinds, ordering, reactions or members' names here: the
  reading rules have one implementation, so the portal, the wallet's console
  and Keyring show one room alike. A chat message is written with the wallet's
  `putMessage` (text, no title), never as a note with an empty or invented
  title; a message is offered only when the wallet has the method. A room
  of notes and files keeps the records list and its Add panel, whose switch
  starts on Note. A room used for chat **is the page** (`ChatRoom.tsx`): a
  window-high card with the room's name, tier and what the community sees,
  the room's DID, epoch, storage and "you post as" folded under *About this
  room*, the messages (runs of one author grouped by `conversation::runsOf`
  — layout only), notes and files as cards opened in a drawer, and a docked
  composer that starts on a message, with a note behind its toggle and a file
  behind the paperclip. The conversation scrolls in its own window opened at
  the newest message — layout only, never a reordering. An author the wallet's
  reading gives **no** name is named as the community's directory shows them
  (`room-authors.ts`, `vtc/directory/query/0.2` with the portal's key — 0.1
  for a community that predates it), else by their DID marked as one. Their
  card's picture is read by the entry 0.2 names (`images/get` through the
  projection, digest-checked — never a URL), its badges by `badges/wall/show`
  only when the card opens, and "Open card" links `#/directory/<entryId>`; the room's own name always comes first, and every
  name in the chat (messages, reactions, rewrites, the drawer's "By", "you
  post as") goes through `speakerOf` and the same cards. Look authors up only
  in `open` / `attributed` rooms, whose host already sees who wrote what —
  never a private room's, which would tell the community who writes there —
  and send only the DID, never the room.
  **Replies, reactions and live updates** go only through the wallet's own
  methods (`putMessage` `replyTo`, `react`, `unreact`, `watch`), feature-
  detected: a wallet without `react` is offered neither replies nor
  reactions, one without `watch` keeps the refresh button. A reaction's
  count, authors and "yours" come from the wallet's reading — the page never
  counts records; selecting the member's own takes it back (`unreact`). The
  wallet confirms every message, reply and reaction, except under a grant the
  member gave this portal in the wallet: a reaction grant (≤30 min, one room,
  reactions only) or a session grant (messages and reactions while this one
  page holds the room open through its `watch` — 30 min idle, 8 h cap,
  rate-limited). Both are revocable and the page can neither ask for nor see
  one, so never build UI that assumes a window will or will not appear, and
  keep the `watch` held for exactly as long as the room is shown (stop it on
  leaving): the wallet ends a session grant when it closes. `recordMembersNotListed` means the
  room's profile does not list what the write needs and nothing was written:
  say so, stop offering replies and reactions, and offer the words as a plain
  message — never drop a reply's target silently. The watch (`room-live.ts`)
  carries only that the room moved: read it again through the wallet, then
  `read(v)` with the room's version — the `changed` event's `latestVersion`,
  never only the highest record the page shows (reactions, names, edits and
  withdrawals are folded away, and acknowledging below the room's version makes
  the host fire again at once, forever); while it is `refused`/`unavailable`/`failed` read on
  a 20-second timer while the tab is visible, and on `closed` watch again with
  backoff. "Live" is derived from the latest event and drops the moment any
  other arrives (R6.2) — never latch it. A watch can stop delivering without
  saying so, so while it is armed the page still reads the room every five
  minutes (`BACKSTOP_READ_MS`) and at once when the tab is seen again; never
  remove that backstop.
- **Elections in the portal** (`src/members/Elections.tsx`, `wallet-elections.ts`):
  the pages talk only to the member's wallet (`window.vtaWallet.elections`). The
  ballot is filled in the wallet's own window and the cast goes from the wallet to
  the ballot box; never render a ballot here, add a `/v1/member/*` route or a
  `signingScope` family that carries a choice, a ticket or a cast, or show the
  page whether a vote was cast — the community is never trusted to learn how
  anyone voted (VTI-VOT-001). Notified elections (`list`'s `notified`, VTI-NTF-063) show only
  identifier, audience, period and status; `memberOf` is passed only from a notification still
  standing — never the page's own choice, never to a wallet that reports no notifications (it
  refuses the field) — and the page never presents anything: the wallet asks first
  (VTI-VOT-016). `electionListOf` accepts every list shape a wallet may answer. The home
  page's attention items take notified elections from the same `member-elections` query
  (`actionableNotified`: standing, voting not closed, not in the community's list) and link
  with `electionHref`, so `memberOf` is still read on the election page. `refusalKind` /
  `declinedInWallet` read the wallet error's `code` first (`REFUSAL_BY_CODE` for Trust Task
  codes, `WALLET_OUTCOME_BY_CODE` for the wallet's own), its words only for an older wallet
  or an unknown code.
- **Held notifications in the portal** (`src/members/wallet-notifications.ts`,
  `HeldNotices.tsx`; VTI-NTF-064 – 077): the `event`, `bookingHost`, `schedulingPoll`,
  `eventFeedback` and `eventSpeaker` notifications the member's agent holds come only from the
  wallet (`window.vtaWallet.notifications`, vta-browser-plugin #465), feature-detected — a wallet
  without it leaves every page as it was. The page keeps only the reference (`heldListOf` drops
  anything else, a sender included), shows a kind and an identifier, and opens the thing from the
  community only when the member follows the link (`hrefFor`; `#/events/feedback/<formId>` reads
  `feedback/show` by `formId`). Never render content a notification does not carry
  (VTI-NTF-003). An invitation to host a team page or to speak is answered **only** through
  `notifications.answer` — the wallet decides in its own window, signs as the member and sends —
  or in the console; never with the portal's key (VTI-BKG-061, VTI-EVT-305). A choice made in the
  wallet's window (`declined`) is no error; a notification gone since the page read it
  (`notFound`) re-reads the list. The home page's attention list and the Events (*Invitations*)
  and Book pages share one `member-notifications` query (`useHeld`).
- **Join page** (`/members/?join`, the landing page's *Join this community*):
  the sign-in page's wallet code, worded for a newcomer, with no
  membership-only option. It changes words only — the wallet decides from
  its own vault whether a code means sign-in or join (a community it holds
  no identity for), and the join itself is `vtc/join-requests/*`. Never give
  this page a route or task of its own.
- **DID self-check**: `did_self_check` resolves the VTC's own DID (boot +
  5-minute lazy cache) and warns when the published document lacks
  `TrustTaskHTTPS` / `SignInPortal`; `GET /v1/member/sign-in/config` carries
  `didDocument` (`ok` / `missing` + types / `unknown`) and the sign-in pages
  hide the code when it is `missing`. Advisory only: never blocks boot, and a
  resolution failure is `unknown`, never `missing`.
- **Code**: `vtc-service/src/member_portal/`, `vtc-service/src/routes/member_portal.rs`,
  `vtc-service/src/routing/{csrf,host_dispatch}.rs`, `vtc-service/src/admin_ui.rs`
  (`MEMBER_UI_DIR`), `vtc-service/admin-ui/src/members/` +
  `vite.members.config.ts`, `vtc-service/website-default/` (the landing page
  that links to it).
- **Docs**: `docs/03-vtc/website-and-admin.md` (*Member portal*).

### VTC direct admission (`vtc/members/admit`, `vtc/members/make-membership`)
- **What**: An administrator admits a DID without a join request — *Add a
  member* (new ACL entry + member record + VMC/role VAC, as a completed join),
  or *Make this a membership* for an ACL entry with no member record (the
  bootstrap administrator), which writes the record and credentials and leaves
  the entry untouched.
- **Invariants to preserve**: it is a ceremony (`PolicyPurpose::Admission`,
  `vtc.admission`, authority-deciding): `refer` parks it as
  `Act::DirectAdmission` for another holder of `vtc.members.manage` (never the
  requester or subject), `deny` refuses. Host checks the policy cannot widen:
  `vtc.members.manage`; a non-`member` role takes `vtc.roles.assign` and
  `granting::check_write` (the invitation rule); `admin` and
  authority-conferring roles are never seated; an administrative role takes the
  bound gesture; `application` entries and removed records are refused for
  make-membership. Wire types, document policy and error codes are the
  generated `vti_specs::vtc::members::{admit, make_membership}`
  (trust-tasks-tf #784); a payload is schema-checked before it is parsed, so an
  out-of-schema `subject` / `role` is `malformedRequest`, never
  `roleNotPermitted`.
- **Code**: `vtc-service/src/ceremony/admission.rs`,
  `vtc-service/src/trust_tasks/admission_tasks.rs`,
  `vtc_client::members`, `cnm-cli/src/members.rs` (`cnm members
  {admit,make-membership}`),
  `vtc-service/policies/default/admission.rego`,
  `admin-ui/src/plugins/members/Admission.tsx`.
- **Docs**: `docs/03-vtc/community-lifecycle.md` (*Admitting a member
  directly*).

### VTC trusted witnesses (`witnesses.trusted`)
- **What**: The witnesses whose Verifiable Witness Credentials (`witnessed/1`
  statements, issued by `vti-witness`) count in a community. Community
  configuration — `[witnesses] trusted` or the runtime key `witnesses.trusted`
  via `config/patch` / `vtc/config/import` (`vtc.config.admin`, audited
  `ConfigChanged`, marked `trust_semantics`) — no Trust Task family of its own.
- **Invariants to preserve**: **every runtime change parks** — add, remove or
  relabel (only a reorder is no change) — as `Act::ChangeTrustedWitnesses`
  (kind `config.witnesses.change`) for the other holders of `vtc.config.admin`,
  pinned to the list in force; single-administrator mode waives it only on the
  requester's operation-bound step-up, at `Critical`. Never let a witness-list
  write reach `patch_config` / `import_inner` past
  `acl_tasks::settle_witness_list_gate`, and never let it share an action with
  a threshold lowering (refused). Empty (the default), unreadable or corrupt
  means **no** witness is trusted. The host settles one verdict per VWC in a fixed
  order — trusted witness (`untrustedWitness`), then outcome evidence of the
  cited session paired by the framework's four checks plus VWC identity
  (`noOutcomeEvidence` / `outcomeInvalid`, VTI-CMP-023), then the digest
  binding — so every later state implies the earlier checks passed and no
  policy can accept what the host refused (VTI-VTC-022). Evidence rides
  `outcomeEvidence` on `vtc/members/personhood/assert/0.2` only (the `evidence`
  `vta/witness/accept` returns; 0.1 and its `ext` stop-gap are not served), read
  as received, and an entry's terminal type is the one its session document's own
  version declares (`submit/0.1` for a 0.1 session, `/0.2` for 0.2, never
  crossed); the join paths carry none, so a VWC meets no criterion there. Never compare witness DIDs other than verbatim,
  never let a community list its own DID.
- **Code**: `vtc-service/src/credentials/{trusted_witnesses,witness}.rs`,
  `vtc-service/src/config_store.rs`, `vtc-service/src/members/ops/personhood.rs`,
  `vtc-service/src/join/criteria.rs`.
- **Docs**: `docs/03-vtc/trusted-witnesses.md`.

### VTC step-up: passkeys and approver devices
- **What**: Authority-changing VTC acts need a step-up bound to a digest of
  that one operation (`acl::bound_step_up`, one use within 300 s). It is
  answered by a passkey, or by a **step-up approver** — an Ed25519 `did:key`
  bound to the subject, such as the browser plugin's per-community approver
  identity (`approveStepUp`) — whose statement is carried in an
  approve-response signed by the subject's own DID (VTI-APV-015).
- **Invariants to preserve**: every enrolment rests on an anchor independent of
  the subject's signing key — install claim 0.3, another administrator's
  invite, a factor already held, or `vtc admin enrol-approver` offline — proves
  possession, and is audited with `enrolledVia` (VTI-APV-016). Nobody invites
  themselves; a revoked approver DID is never bound again. Once a subject holds
  a dedicated factor, their session passkeys stop counting. A
  console-key-signed answer is `subjectMismatch`.
- **The hand-off** (`auth/step-up/requests/show/0.2` and `0.1`, VTI-LNK-125 – 131): a
  refusal for a subject holding an approver carries `details.stepUpHandoff`
  beside the inline request — a 16-byte handle naming the pending step-up, the
  inline request and the operation **as received** (`handoff:<handle>` in
  `step_up_marks`, its expiry the pending mark's). The party refused (a
  delegated key, `vtc-mcp`, or the console when it holds no factor the request
  accepts — `signed-act.ts`'s `handOffToWallet`, the link built byte for byte as
  `vtc_client::step_up::link`) shows the subject a `step-up` link; their wallet
  reads it **signed as the subject** (VTI-LNK-129) and gets the request as a
  document this community signs to the subject (approve-request 0.7 for a 0.2 reading, 0.5
  for a 0.1 one), plus the operation. Keep: the handle is answered **only to a
  reading signed by its step-up's subject** for `authentication`, never by a
  key recorded as acting for someone (`acts_for_approver`); any other reading
  is the same `notFound` and does **not** spend it — `take_handoff` looks the
  row up, compares the subject, and only then takes it (VTI-LNK-126); the
  subject's read takes the row atomically, is answered at most once, and
  every unanswerable handle (never minted, read, expired, step-up already
  answered, someone else's reading) is the one `notFound`; reading is no part of an approval — the step-up is recorded
  only from an approve-response as before: 0.8 signed for `authentication`, or
  0.7 signed for `assertionMethod` by a level-1 approver (show 0.2 consumer
  item 6), and every step-up refusal's `details.expects` names 0.7 then 0.8,
  each with the inline request as `hint` (`refusal_details`; approve-response
  0.8 item 6a); no hand-off on an enrolment
  step-up (it reaches only its requester) or a passkey-only subject.
- **Code**: `vtc-service/src/acl/{bound_step_up,approver}.rs`,
  `vtc-service/src/step_up_approver.rs`,
  `vtc-service/src/trust_tasks/{step_up_approver_tasks,step_up_handoff_tasks}.rs`,
  `vtc-client/src/step_up.rs` (the link a refused party builds),
  `admin-ui/src/lib/{bound-step-up,signed-act}.ts` and
  `admin-ui/src/components/StepUpHandoff.tsx` (the console's).
- **Docs**: `docs/03-vtc/admin-access.md` §3.1,
  `docs/05-design-notes/vtc-approver-step-up.md`.

### VTC role-based administration (`acl/*/0.2`, `vtc/roles/*`)
- **What**: VTC authority is capabilities (optionally resource-qualified)
  bounded by an administrative role's ceiling; built-in roles plus **custom
  roles** stored in the `acl` keyspace (`role:<name>`). Every gate asks the
  live entry (`VtcAclEntry::can`); a custom role is resolved from its stored
  definition on every read, and an entry naming an undefined role confers
  nothing (VTI-ACL-011).
- **Invariants to preserve**: `vtc/roles/define|delete`, authority-conferring
  grants, reductions, threshold lowering, authority policy and a backup
  restore's commit all park in the action list; approvers are read off
  **approve scope** (`admin_consent::may_approve`), so the least-privilege
  `approver` counts. A role's ceiling is bounded by its requester's **and
  approvers'** holdings. A departed (removed, narrowed or expired) granter's
  grants become one `acl.grants.review` action; the delegation sweeper is the
  backstop. Git grants (resource grants beside the role) go to review only on
  the granter's departure from the community, never on a narrowing. `acl/swap-key/0.1` is the only self-modification: same authority,
  link proof from the new key, audited before the atomic move, delegations
  re-pointed.
- **Writer departure** (VTI-ACL-074 – 079, VTI-VTC-055): every entry has an
  `entryId`; its writer (`writerEntry`) and each appointment's or grant's
  appointer (`delegatorEntry`) are recorded by id, and stay as recorded:
  `storage::stamp` carries them (and a suspension) over on every write; only
  a transfer or re-establishment changes them. A suspended entry is not
  amended, and a renewal of a lapsed entry carries out the lapse first.
  Every path that removes an ACL entry goes through `acl::departure`
  (`depart`, or `remove_offline` without a daemon), which transfers or
  suspends the dependants in the **same batch** — never a bare delete of an
  entry that may have written something. A suspended dependant, and anything
  standing on a writer that is gone or expired, confers nothing. A departed
  writer's dependants are the departure's, not the delegation or appointment
  review's. `acl/revoke/0.2` refuses an entry with dependants (0.4 states the
  disposition). Lapse and withdrawal: `acl::suspended::sweep`.
- **Code**: `vtc-service/src/acl/{capability,roles,granting,delegation,admin_consent,lineage,departure,suspended}.rs`,
  `vtc-service/src/trust_tasks/{acl_tasks,acl_departure_tasks,role_tasks}.rs`,
  `vtc-service/src/admin_actions/`.
- **Docs**: `docs/03-vtc/admin-access.md`, `docs/05-design-notes/vtc-admin-roles.md`,
  `docs/05-design-notes/vtc-writer-departure.md`.

### VTC admin console live channel (`vtc/admin/events/*`)
- **What**: An open admin console learns *when* to re-read — the action list,
  acknowledgements, join requests, members, single-administrator mode, the
  configuration, (0.2) the rooms pages, (0.3) the directory and groups
  pages, and (0.4) the community rooms pages — without polling every read on a
  timer. One stream per console session; polling stays the fallback. 0.1 – 0.4
  are served, each stream answered at its own version; the topic set is closed
  per version (`rooms` from 0.2, for `vtc.rooms.admin`; `directory` and
  `groups` from 0.3, for `vtc.directory.{admin,notes}` and
  `vtc.groups.manage`; `communityRooms` from 0.4, for `vtc.rooms.manage` —
  `vtc.rooms.admin` alone does not qualify). `groups` is fingerprinted over the
  groups the recipient manages, so a manager qualified to one group is never
  hinted about another; `directory` is coalesced to one hint per ten seconds;
  `communityRooms` is fingerprinted over what the owner's reads
  (`vtc/rooms/community/{list,get}`, `members/list`) show, so a `rooms` seam
  that moves nothing they show is no hint.
- **Transport**: HTTPS binding 0.3 §2.1 **streamed responses** — the signed
  `vtc/admin/events/subscribe/0.6` document POSTed to the ordinary
  `/v1/trust-tasks` door with `Accept: text/event-stream, application/json;q=0.5`,
  answered `200 text/event-stream` with the signed `#response` as the first
  event and `vtc/admin/events/event/0.5` documents after it (one per `data:`
  line, no `event:` field, SSE `id` = resume token, heartbeats as comments).
  Why SSE and not TSP/DIDComm: the console is a browser holding only a console
  key, and no other binding defines a streamed response — a subscribe arriving
  any other way is `streamUnavailable`. Why `fetch` and not `EventSource`:
  every (re)connection must be a freshly signed POST; resumption is in-band
  `resumeToken` only (`Last-Event-ID` is a cross-check, mismatch → `malformedRequest`).
- **Hints only — the invariant**: an event carries `topic`, `at`,
  `resumeToken` and, on `actions` / `acknowledgements` / `joinRequests`, the
  recipient's `count`. Never a record, a record id or a DID, in any member
  including `ext`. The console re-fetches the topic's own signed read, so
  authorization stays on every read and the stream needs no model of its own.
  Do not "optimise" a hint into carrying the changed row: that is the moment
  the stream needs per-record authorization and diverges from the reads.
- **Invariants to preserve**: refusals are JSON and open no stream; nothing
  but hints and heartbeats after the `#response` (never a `trust-task-error`);
  standing is re-checked on every ACL change, before every hint and once a
  heartbeat, and a shrink **ends** the stream rather than dropping a topic; the
  stream ends no later than the signer's ACL entry / console-key delegation /
  document `expiresAt`, and within an hour; caps 5 per administrator, 256 in
  all (`tooManyStreams`); the subscribe's response is never recorded for
  redelivery (a replay answers `204`); the bus is fed from storage seams
  (action save/delete, join-request store/delete, member store/delete, ACL
  store/delete, config override and profile writes, storage-config writes,
  `vti_rooms::observe`'s hook for room registration/renewal and holdings
  or limit writes, the directory's and groups' own writes, and every
  `community_rooms` write the owner's reads show — `rooms::community::changed`,
  after the record lands) and carries no row data; `rooms` is fingerprinted (rooms, lifecycle state,
  80/95/100 % bands, configs) so only rule-4 changes hint, and
  a stream wakes itself at the next clock-driven lifecycle change;
  no lock across an await (R1.3); the console's live status is derived from
  bytes arriving, never latched (R6.2).
- **Code**: `vtc-service/src/admin_events/` (bus, tokens, caps, standing,
  stream), `vtc-service/src/trust_tasks/event_tasks.rs` (the subscribe
  handler), `vtc-service/src/routes/trust_tasks.rs` (Accept negotiation, the
  stream slot), `admin-ui/src/lib/{live-events,use-live-events}.ts`,
  `admin-ui/src/components/LiveIndicator.tsx`, `cnm-cli/src/actions_watch.rs`
  (`cnm actions watch`).
- **Docs**: `docs/03-vtc/website-and-admin.md` (*Live updates, and polling as
  the fallback*).

### VTC git namespaces (`git-ns/*`)
- **What**: A VTC governs repositories on the forges it has bound — who may
  create them, who owns each, whose commits its CI check accepts — and
  publishes those rights to its Trust Registry. The VTC is the source of
  truth; the registry and the forge (through a per-community bridge) are
  projections of it.
- **Wire**: the `git-ns/*` Trust Tasks, generated types under
  `vti_specs::git_ns`, served on the document dispatcher. Authority
  is the proof signer's **git rights**, read at execution time — never a bearer
  token, and never the community-admin role (whose community-wide
  `git.ns.admin` only binds, reseats a headless namespace and ratifies). **One
  authority model (VTI-VTC-020, phase C3):** a git right is a *resource grant*
  on the holder's ACL entry (`acl::resource_grant`) — `git.ns.admin`,
  `git.repo.manage` graded `create`/`own`/`maintain`, or `git.commit.sign`,
  qualified by `git-ns:<forge>/<owner>` or `git-repo:<forge>/<owner>/<repo-id>`,
  each with its own `delegatedBy`. There is no separate rights store: `git_ns::
  store::{get,put}_rights` and `Snapshot::load` read and write the entries
  (through a `git-holder:` index in the `acl` keyspace), and the fixed rules run
  over that. Grants sit beside the administrative role, never in its ceiling;
  `acl/*` writes keep them (`acl::ops::commit_grant` re-reads them under the
  git-ns lock) and must never drop them. A grant is also bounded by the
  granter's entry (`resource_grant::granter_covers`, VTI-ACL-071). A non-member
  holding a grant (the bridge, an external signer) gets an entry of community
  role `application` — never a membership, never signs in, never an elevated
  right, not assignable by any caller — removed with its last grant. Removing
  an entry tombstones its grants (`git-departed:`) for the lifecycle to record;
  a departed granter's grants go to `acl.grants.review` (`gitGrants`) and are
  withdrawn at the deadline. The old `rights:*` rows are migrated at boot and
  on backup import (`git_ns::migrate`); unmappable ones are kept inert under
  `rights-unmapped:*` with an acknowledge item. The former admin REST routes (`/v1/git-ns/*`) are gone;
  the administrator's view, namespace and repository
  listings and break-glass list are signed reads (`git-ns/view/0.7`,
  `git-ns/namespace/list`, `git-ns/repo/list` in `git_ns::admin_reads`),
  answered to a namespace's administrators only, never to a bearer session.
- **Invariants to preserve**: the fixed rules of `git-ns/right/grant` live in
  `git_ns::rules` and run before the `gitNamespace` policy, which can only
  refuse; rights are keyed by repository id, not name (a rename moves them, a
  new repository at the old name inherits nothing); the projection withdraws
  before it publishes, and publishes the implied `git.commit.sign` of every
  `own`, `maintain` and `ns.admin`; a grant's `reason` is never published or
  audited. Grant and revoke are served at 0.5 and 0.4 only (no 0.1 – 0.3), repo/create
  at 0.5 and 0.4: an implied `repo.create` (from `ns.admin`) carries no creator
  ownership. Elevated rights go only to, and only from, ACL-backed members.
  **Separation of duties** (grant 0.3 rule 7): no elevated self-grant
  through any task; the only way is `git-ns/right/break-glass` (`git_ns::break_glass`),
  which always takes an operation-bound passkey step-up, is audited at
  `AuditSeverity::Critical`, and is announced to every other administrator —
  policy may disable, delay or tighten it, never quieten it. An unratified
  break-glass record never counts toward the last-owner/last-admin invariants.
  In single-administrator mode, where nobody else could make the grant, rule 7
  is instead waived for that one operation (`git_ns::single_admin`, a
  `Waivable` token the rules accept for exactly that self-grant), and that
  record does count.
  Each unratified one is also an action-list `queue` item for the namespace's
  other administrators (`admin_actions::queues`): Ratify/Revoke call
  `right_ratify`/`right_revoke` as the decider, it never expires into
  acceptance, nobody cancels it, and it closes however the record ends.
  A member who is no console user answers that step-up with a **step-up
  passkey** (`step_up_passkey`, `auth/passkey/enroll/invite/0.3` `purpose:
  stepUp`), served only as Trust Tasks on the spine
  (`trust_tasks::step_up_passkey_tasks`). It is enrolled only through a
  community admin's single-use invite (signed, with a bound gesture) plus its
  claim code, redeemed by a `redeem/start` **signed by the invited member**
  (`cnm git enrol-step-up-passkey`); kept in its own keyspace login never
  reads; accepted only by `acl::bound_step_up` for its own current member; and
  never instead of a proof — every approve-response is signed by its subject
  (the console hands a no-key member an answer code for `cnm` to sign).
  A namespace admin gets no forge role: role projection (`bridge::highest_repo_rights`) counts only rights held in the person's own
  name, sends an admin with none as `git.ns.admin` (no role), one entry per
  account, and never a namespace-level `projectRoles` job. Jobs are
  `git-ns/bridge/job` 0.8, or 0.7 to a bridge that lists 0.7 and not 0.8 in
  `trust-task-discovery` 0.3 (`bridge::send_versioned`); a job 0.7 cannot
  carry (a DID over 2,048 characters) goes only as 0.8 (`fits_job_version`);
  never older than 0.7.
  **Superseded versions** (trust-tasks-tf #1544, `git-ns/_shared/0.7`: DIDs
  admit 4,096 characters): the operations take and answer the current version
  only; `tasks::superseded` answers the version before by reading its request
  as the current one and its answer back, refusing an answer the older schema
  cannot carry as `unsupportedVersion` — never an out-of-schema answer.
  The bridge's `event` (0.6) and `result` (0.2) are served at their current
  version only.
- **Code**: `vtc-service/src/git_ns/` (`rules`, `ops`, `tasks`, `projection`,
  `bridge`, `lifecycle`, `admin_reads`),
  `cnm-cli/src/git.rs`, `vtc-client/src/git_ns.rs`.
- **Docs**: `docs/03-vtc/git-namespaces.md`.

### VTC capability modules (`governance/capability/*`)
- **What**: A community's pluggable governance capabilities (`git-trust`
  first) — listed by its members, enabled and disabled by its administrators.
  Not ACL capabilities (`vtc.config.admin` …): keep the two apart in names,
  types and audit text (`capability_modules`, "capability module",
  `CapabilityModuleChanged`).
- **Invariants to preserve**: the VTC is the source of truth and the Trust
  Registry a projection — a decision is persisted (community keyspace) before
  the projector tells the registry, as its admin, over the registry client's
  TSP > DIDComm selection; the projector is the only retry owner, records an
  answer only against the generation it sent, treats `alreadyEnabled` /
  `notEnabled` as success, and surfaces a refusal as `failed` + an audit row
  while still retrying at the cap. `enable`/`disable` take `vtc.config.admin`
  and a step-up bound to the document (destructive class), never the action
  list (they confer no ACL authority). `list` answers members and admins only,
  as the generated `#response` that `trust-tasks-capability-client` parses.
  The git-trust manifest is a copy of the registry's, pinned by a test.
- **Code**: `vtc-service/src/capability_modules/`,
  `vtc-service/src/trust_tasks/capability_module_tasks.rs`,
  `vtc-service/src/registry/{client,messaging}.rs`
  (`project_capability_module`).
- **Docs**: `docs/03-vtc/trust-registry.md` (*Capability modules*),
  `../design-docs/vtc-capability-modules.md`.

### VTC community elections (`vtc/elections/*`, feature `voting`)
- **What**: The community as **registrar** of its polls, surveys and elections
  (VTI-VOT-001 – 100): create from a manifest, list/show, close, cancel, and issue each party
  the roll admits one ticket, blind. The ballot box is a `vti-voting-service`, never the VTC.
- **Invariants to preserve**: the community never handles a ballot, and the ballot box never
  learns who holds a ticket — nothing here may carry one to the other. The ballot box is
  reached over TSP > DIDComm as the community (`elections::link`, `PeerTasks`), never HTTPS
  (VTI-VOT-005). Remote first: `registered` / `closed` / `cancelled` only after the ballot box
  answered; a registration it has not answered is redelivered by `elections::sweeper`, the one
  retry owner. What each request heard from the box is kept (`ElectionRecord::box_contact`; a
  probe before voting opens, when no head is read). A box answering `electionUnknown` is sent the
  registration again only under `ops::may_register_again` (voting not open, no head kept, no
  trustee key formed): anything later would fork the board heads the community kept
  (VTI-VOT-051), so it goes to an administrator instead. `store::box_trouble` decides when the
  action list raises `elections.ballotBox.review` (`Act::ElectionBallotBoxReview`,
  `vtc.elections.manage`): a registration unanswered for a day or refused, a box unanswering for
  a day, or a lost election. Approving asks the box again; the item closes by itself once the
  trouble clears; `show/0.7` (`ballotBox`, `store::ballot_box_view`) and `list/0.6`
  (`ballotBoxAttention`) show the same to `vtc.elections.manage` holders only, `attention` from
  `box_trouble` itself (never the item's state), so the two cannot disagree; cancel stops issuance durably **before** it asks. Tickets: one per party per
  election, recorded before answering, one critical section (`Elections::issue_lock`); the
  audit row never carries the request's identifier, commitment or pre-credential. Unknown and
  unseen are the same `electionUnknown`. A binding election parks as
  `Act::CreateBindingElection` (VTI-VOT-081). The voting key is HKDF from the signer's master
  (`vtc-voting-pcs-secret/v1`), unrelated to hidden vetting's. The trusted ballot boxes are
  host config (`[voting] trusted_ballot_boxes`, VTI-VOT-082). `certify` reads everything from
  the ballot box, never the requester, and re-verifies the board from the community's own key
  (`vti_voting::audit`); auditors' attestations are evidence beside it, never instead. A trustee
  step counts only as a `trusteeStep` entry carrying the trustee's signed request as received,
  its proof verified by the reader (`vti_voting::steps::ProvenRequests`, CONVENTIONS §9.6); the
  election key `show` carries is formed by the community from those steps alone, never taken
  from `voting/trustees/status`, which carries no proof.
- **Credential rolls** (`elections::{roll,presentation}`, VTI-VOT-015 – 018, 025 – 029):
  `roll.memberOf` is classified at create (community, group, or an active member party holding an
  unrevoked VMC of ours; else `rollUntrusted`) and **recorded** (`ElectionRecord::roll_party`) —
  never re-derived, so a deleted group's DID is never read as a member party. A claim's (and a
  `show/0.6` / `0.7` read's) presentation is checked **before** the election is looked up and without
  reference to it; an unobtainable DID document or status list is the standard `indeterminate`,
  identical whatever the election, recording nothing. Never move that check after the lookup,
  and never read anything but the community's own records after it (own status lists, the
  member party's membership and slot, the group's authority and membership). A member-party
  election is seen by anyone but a manager or the party only on a passing presentation; every
  other outcome is `electionUnknown`, never a specific code. Lists never carry a presentation
  and never show such an election to anyone else, not as a stub. Never keep a presentation;
  a read's `id` is kept for the window only (`store::accept_presentation`).
- **Console manifest builder** (`admin-ui/src/plugins/ElectionBuilder.tsx`,
  `admin-ui/src/lib/election-manifest.ts`): a guided form whose checks mirror
  `vti_voting::rules::check_manifest` and whose bounds are pinned to the vendored
  `vtc/elections/create/0.5` bundle by `election-manifest.test.ts` — re-pin a new create
  version there too. A convenience, never the authority: the community re-checks on create.
  Its ballot-box field is a choice from `vtc/elections/ballot-boxes/list/0.1` (answered from the
  same live `[voting]` config `create` checks, so the two can never disagree), falling back to a
  typed DID when the VTC does not list the task.
  Never let the form silently drop a manifest member it does not edit (`manifestToDraft` refuses).
- **Code**: `vtc-service/src/elections/`, `vtc-service/src/trust_tasks/election_tasks.rs`,
  `vtc-service/tests/it/election_tasks.rs`.
- **Docs**: `docs/03-vtc/elections.md`.

### VTC community boards (`vtc/boards/*`, VTI-BRD-001 – 080)
- **What**: Boards where members propose ideas and leave notes, each idea a facilitator
  accepts is put to an election of its own (`board.<boardId>.<ideaId>`), and facilitators
  select among them with the results in view. Records in the `boards` keyspace (backed up).
- **Invariants to preserve**: creating a board or changing its template takes
  `vtc.boards.manage` **and** `vtc.elections.manage` (unqualified); a facilitator
  (`vtc.boards.manage`, unqualified or `board:<id>`) opens elections only from that template,
  never binding, through `elections::ops::{check_create, create}` — never a second registrar,
  never parked. **No copy of election state**: an idea keeps only `election_id` + `accepted_at`;
  open/opening/refused/cancelled, `ballotsOnBoard` and the result are read from the election
  record every time (`boards::view`). The election id is written on the idea **before** the
  election is created. A board never records or reports a ticket or a ballot (VTI-BRD-033).
  Results for selection come from `elections::ops::verify` (certify's items 3 – 9, factored
  out), kept uncertified in `ElectionRecord::verified` by the elections sweeper or by `select`;
  shown `certified: false` until certified. `vtc/boards` is in `PORTAL_SIGNING_SCOPE`: member
  tasks accept the delegated key, facilitator tasks (`create`, `update`, `ideas/decide`,
  `ideas/select`, `notes/hide`) go through `member_signer` only and never do (VTI-BRD-051).
  Audit (`BoardChanged`) by reference, never text. Departure withdraws proposed ideas; erasure
  removes text no election carries (`boards::on_departure`, called beside
  `groups::on_departure`). **Closing ends the voting** (VTI-BRD-006, `boards::ops::end_voting`):
  the board is stored closed first, then each election gets a `PendingEnd` (close early if voting,
  cancel if not yet) recorded **before** the ballot box is asked; the answer never waits, and the
  elections sweeper is the one retry owner. Every board election is opened `allowEarlyClose: true`
  whatever the template says, and a template with `false` is `templateInvalid` (VTI-BRD-030). A
  closed board opens no election. **Deleting** (`vtc/boards/delete`, VTI-BRD-007/008) takes
  `vtc.boards.manage` unqualified and a bound step-up spent only after every check passed; only a
  closed/archived board with no election running; audited before anything goes; each election
  leaves only a `Tombstone` (id, manifest digest, kept heads — never title, roll or tickets) for
  `[boards] tombstone_retention` (days, `0` = none, `"forever"`), removed by the sweeper.
  **Facilitators by appointment** (`vtc/boards/facilitators/*`, VTI-BRD-090 – 093,
  `boards::facilitators` over `acl::appointment`, shared with group managers): a resource grant
  `vtc.boards.manage` at `board:<id>` on the appointee's entry, delegated by a signer who
  facilitates the board, written under the git-ns write lock. Peers never remove one another
  (only the appointee or an unqualified holder). A granter who departs or stops facilitating
  sends it to `acl.grants.review` (`boardGrants`), withdrawn on decline or at the deadline
  (`boards::facilitators::sweep`, run by the directory sweep, audited `facilitatorWithdrawn`);
  deleting the board withdraws them all. Never record facilitators on the board itself.
- **Code**: `vtc-service/src/boards/{mod,ops}.rs`, `vtc-service/src/trust_tasks/board_tasks.rs`,
  `vtc-service/tests/it/board_tasks.rs`.
- **Docs**: `docs/03-vtc/boards.md`, `docs/05-design-notes/vtc-boards.md`.

### VTC member badges (`vtc/badges/*`, VTI-BDG-001 – 095)
- **What**: Badges members earn, hold and show on their directory card: community badges
  defined by `vtc.badges.admin` and given by their owners, kudos badges any member makes and
  gives. Records in the `badges` keyspace (backed up), pictures in `badge_images`.
- **Invariants to preserve**: **a community badge is a badge group** (`Group.badge_id`): its
  owners are the group's managers (`vtc.groups.manage` qualified `group:<id>`, by appointment),
  its holders the group's members, requests are `vtc/groups/join` + `requests/decide`, owners
  `managers/{add,remove}`, retiring deletes the group (one revocation bit, VTI-DIR-083). A
  badge group never carries authority (`bindings/add` refuses it), is left out of
  `vtc/groups/list` and of `audience_groups`. **An award is an offer until accepted**
  (`badges::Award`, VTI-BDG-020): `awards/offer` and `kudos/give` record `offered` and admit,
  issue and show nothing; `mine/accept` issues the badge credential **as the community**
  (`badges::credential`, an Open Badges 3.0 `OpenBadgeCredential`, VTI-BDG-060: `issuer` and
  the Achievement's `creator` the community's named `Profile`, `credentialSchema` the OB3
  schema, one `evidence` per award) through `credentials::issuer::sign_held`
  (`keys/sign-document` at level 1, `vta/dids/attest` at level 2) **before** recording the
  membership; `groups::credential::issue` branches to it for any group with `badge_id`, so
  admission by request, rule and renewal issue the same profile. Never sign it as the badge
  group: an outside verifier knows the community, not a group's DID (VTI-BDG-064); the group
  holds owners, holders, requests and rules and issues nothing. **Two regimes** by `shareableOutside`, fixed at create/promote: inside-only
  (short-lived, renewed, no status) and outside (VTI-BDG-062: `settings.credentialValidDays`,
  default 730, a slot in the **community's** revocation list, `bslot:<badge>:<entry>`, one per
  badge and holder, reused by every re-issue; never a set of the badge's or the group's own —
  the W3C list algorithm compares no issuers). `credential::{revoke_holder,
  revoke_all_holders, revoke_departed}` flip it on take-back of the last award, retire and
  departure (VTI-BDG-063); keep every path that ends a holding on one of them. A shareable
  badge's **public artefacts** (`badges::public`, VTI-BDG-051): `GET /badges/<id>` (the
  Achievement document) and `/badges/<id>/image` (the re-encoded picture), parent-root routes
  beside the identity logs, let through the host-surface gate (`is_badge_artefact_path`),
  unauthenticated, naming no holder or count (VTI-BDG-071); an inside-only or unknown badge is
  the same `404` — never serve an inside badge's picture there (VTI-BDG-050). **Sharing**
  (`badges::share`, `awards/share|unshare`, VTI-BDG-070): the holder's own choice, award by
  award; a 256-bit token derived from nothing (`bshare:<token>` → award, `Award.shared`);
  `/badges/shared/<token>` serves the credential **exactly as issued** — the one
  `credential::issue` keeps at `bcred:<badge>:<entry>` in the outside regime, so a re-issue
  is served at the same location — or an HTML verification page, and `…/image.png` the
  picture with it baked in (`iTXt` `openbadgecredential`). `share::resolve` re-checks the
  award, the token and the badge on every request, and every path that ends a holding
  (`unshare`, take-back, retire, `badges::on_departure`) clears the share: a stopped share
  answers the same `404` as a token never issued. `show` answers the holder's own awards
  as `myAwards`; never another member's. **The registry** (`badges::registry`,
  VTI-BDG-080): each active community badge is one TRQP record `{community DID,
  issue, the Achievement id}` under the community's authority, `context.kind =
  "vtcBadgeIssuer"` and the badge id only — never its name. The `Projector` (spawned with
  a registry and the community DID) is the one retry owner: `reconcile` against a `breg:`
  mirror of what the registry accepted, `verify` against the registry's own marked records
  every 15 minutes; create, promote and retire `kick` it. Never touch an `issue` record
  without the marker. **The group's own paths** (VTI-BDG-013, 020, 024): admission through
  them goes through `groups::credential::issue_admitting`, which for a badge group records
  an accepted award (giver = the approving owner, none for a rule) as the credential's
  evidence — never `issue`, which is renewal; `members/add` on a badge group is refused
  (`awards/offer`); and every membership end outside a badge task (`leave`, opt-out,
  `members/remove`, the rule) calls `badges::on_group_exit`, closing the awards (declined
  or taken back), stopping shares and revoking the slot. **Rule counts** (VTI-BDG-015,
  `groups::dynamic::Counts`, `badges::rule_counts`): `kudosReceived`, `ideasSelected`,
  `electionTickets` with `atLeast` + `count` — `groups::check_badge_rule` admits them,
  `check_rule` (every other group) refuses them; counted from the community's own records at
  each recompute (tickets by the member's current DID, never a cast); accepting kudos,
  selecting an idea and issuing a ticket `dynamic::kick()`. **Claim codes**
  (`badges::claims`, VTI-BDG-025 – 027): a 256-bit code kept only as its digest
  (`bcdig:`), a claim **reserved** (counted and marked) under the lock before the credential
  is issued and released if it fails, so a limit is never exceeded; redemption goes through
  `credential::issue_with_new_award` (always a new award, giver = the issuer); retire
  withdraws the codes; `claims/list` never answers a code. **Hidden is
  portal-only** (`badges::Prefs`, VTI-BDG-030): walls, `holders/list` and counts leave a hidden
  holder out; `awards/list` shows owners `hidden: true`; memberships and credentials stand.
  Holder's tasks accept the portal's delegated key (`vtc/badges` in `PORTAL_SIGNING_SCOPE`);
  `settings/update`, `update`, `retire`, `promote`, `awards/*` go through `member_signer`
  only (VTI-BDG-095). `settings/update` and a community badge's `retire` take a bound
  step-up, never the action list (they confer nothing). Pictures reuse
  `directory::images::{reencode,store,get,may_reference}` over `badge_images`; an upload is
  the uploader's until a badge holds it. Kudos limits count every giving whatever its later
  state. Departure withdraws offers and preferences and keeps givings by reference
  (`badges::on_departure`, beside `groups::on_departure`). Audit `BadgeChanged` by reference.
  **The pages**: the console plugin (`admin-ui/src/plugins/badges.tsx` over `lib/badges.ts`)
  signs with the console key only, and reuses the groups' tasks for a badge's requests and
  owners; the portal (`admin-ui/src/members/Badges.tsx` over `members/badges-api.ts`, the
  `WallSection` on a member's card, the home tile) signs with `K_b` through `send` and never
  offers an owner's act. The badge Type URIs are spelled out in full in both API modules (the
  list-limit census matches the literal), and the console's wire types come from the
  `Badges*01` wrappers in `vta_sdk::openapi` listed in `routes::openapi_spec` — a new badge
  task needs both, then `UPDATE_OPENAPI=1` and `npm run wire:generate`.
- **Code**: `vtc-service/src/badges/{mod,credential,public}.rs`,
  `vtc-service/src/trust_tasks/badge_tasks.rs`, `vtc-service/tests/it/badges.rs`,
  `admin-ui/src/plugins/badges.tsx`, `admin-ui/src/members/Badges.tsx`.
- **Docs**: `docs/03-vtc/badges.md`, `docs/05-design-notes/vtc-badges.md`.

### VTC community events (`vtc/events/*`, VTI-EVT-001 – 251)
- **What**: Calendars (the community's own, made on first need, and one per group), events
  in them, registrations, hosts by appointment, reports, invitations (audience, host, member,
  link), opt-outs, announcements, partner communities, and the `event` notification kind
  (`crate::community_events`, records in the `events` keyspace, backed up). Phases 1 – 2 of
  `docs/05-design-notes/vtc-events.md`, and phase 4 (identity, guests, the door, tickets,
  attendance), and phase 5 (series; anonymous and persona registration). `create`/`update`/`publish`/`cancel`/
  `show`/`list` and `registrations/list` are served at 0.4, `mine/list` and the other `registrations/*` at 0.3, `calendars/*`,
  `invitations/links/create`, `checkin/*` and `access/show` at 0.2, the rest at 0.1; no earlier
  version is served.
- **Invariants to preserve**: the **roster setting is fixed at publish** — an update that
  changes it on a published event is `rosterLocked`, never parked — and every registration
  records the setting it was made under (VTI-EVT-051/052). **Access details are released, not
  published**: never in `show`/`list`/notifications/feeds unless the host marked them
  `public`; `access/show` answers only a registrant who is `going` (and hosts), from
  `revealAt` (VTI-EVT-060/061). Capacity counts going + guests; the waitlist moves in order,
  each that fits, under `community_events::WRITE_LOCK` (every read-modify-write of
  registrations takes it). The audience is checked live; a held registration still lets its
  holder see and change it; anything not visible is the same `notFound` (VTI-EVT-021/023),
  answered as the task's own declared `vtc/events/<task>:notFound` — `community_event_tasks::
  not_found` / `event_reject` read it off the pinned specification, falling back to the
  generic not-found only for a task that declares none.
  Withdrawal is always allowed and never parked (VTI-EVT-037). Time is local + IANA zone +
  duration, resolved on read (`When::interval`), never stored as an instant. The community
  sends **no reminder** (VTI-EVT-040). Hosts are `acl::appointment` grants
  (`Kind::EventHost`, `vtc.events.manage` at `event:<id>`), reviewed under `eventGrants` —
  keep them on that module, never a list on the event. Member acts accept the portal key
  (`vtc/events` in `PORTAL_SIGNING_SCOPE`); host acts go through `member_signer` only. The
  `events` policy only refuses. Audit `EventChanged` by reference, never an answer, a note or
  a report's text. Departure removes live registrations (and, on purge, answers) beside
  `groups::on_departure`.
- **The pages**: the console plugin (`admin-ui/src/plugins/events.tsx` over `lib/events.ts`)
  signs with the console key only; the portal (`admin-ui/src/members/Events.tsx` over
  `members/events-api.ts`, styles `members/events.css`, home tile + `eventsStatus` /
  `eventsAttention`) signs with `K_b` through `send`. Time and the `.ics` file are
  `lib/event-time.ts`, which reads a skipped local time with the offset before the gap
  (RFC 5545 §3.3.5, VTI-EVT-005) to match `clock::resolve_local` — keep the two in step. Never show an access detail,
  answer or roster the API did not return. The Type URIs are spelled out in full in both API
  modules (the list-limit census matches the literal) and listed in
  `tests/it/trust_task_manifest.rs`; the console's wire types are the `Events*01` / `*02` / `*03` wrappers in
  `vta_sdk::openapi`, listed in `routes::openapi_spec`.
- **Invitations and the `event` kind** (`community_events::invitations`, VTI-EVT-100 – 110,
  VTI-NTF-064 – 067): one invitation per member per event, carrying the member's `answer`
  (`respond`: going/maybe register through `register_as`, decline registers nothing). A host's,
  a member's or a link's invitation widens who may see the event (`visible_event`); the audience
  sweep (`invitations::settle`, run by the events sweeper and kicked by `community_events::kick()`
  from `admin_events::notify` and event writes) invites the audience under `notify`/`expect`,
  skipping registered, invited and opted-out members. **The notice row is written before
  anything is sent, and `settle` is its only sender** (`push_signed`), as for elections: a
  revision per `sequence` change, a withdrawal on cancel, revocation or leaving the audience,
  and the invitee re-checked before every offering revision. The notification carries only the
  community, event id, `show/0.4`, audience DID and period — never a title, place or
  announcement. Link codes are 256 random bits, kept only as their SHA-256 digest, answered
  once (`SECRET_RESPONSES`: the response is not recorded for redelivery), and every failure is
  the one `linkInvalid`.
- **The programme** (`community_events::sessions`, `trust_tasks/community_event_session_tasks.rs`,
  VTI-EVT-300 – 312): sessions are child records of one event held as minute **offsets from its
  start** (never instants), so they move with it; `vtc/events/update` refuses a `when` leaving
  a scheduled session past the end (`sessionOutsideEvent`) and making an event with sessions a
  series. Registration, tickets, check-in and attendance stay the event's — never add a
  per-session registration or check-in. A speaker is named only after accepting **signed as
  the named identifier** (persona or guest included; `own_identifier` refuses the portal key);
  the `eventSpeaker` notice row is written before sending and `sessions::notices::settle` is
  its only sender (withdrawn when the hosts end it, lapsing on the party's answer). Seats
  exist only on a session with `capacity`, are reserved under `WRITE_LOCK`, and are released by
  `put_registration` the moment a registration stops being `going` — keep that the one place.
  Who holds a seat follows the roster setting (hosts on `visible` only). Audit by the session's
  reference only. On an `anonymous` event seats take `sessions/seats/anonymous/*`
  (`vetting-pcs`, `[events] anonymous`): checked by `checked_attestation` before any
  registration is read, the registration found by its tag, then the same `hold_seat` rules the
  identified task uses — keep one copy of those rules.
- **Announcements** (VTI-EVT-120): no `sequence` change, but `updated_at` moves; text never in
  a notification; read by hosts and live registrants only (`notRegistered` otherwise); within
  `[events] announcements_per_day` per event (invitations: `invitations_per_day` per inviter).
- **Partners** (VTI-EVT-130 – 135): `audience.partners` must each be an active member party with
  a current VMC and unrevoked slot, or a relationship counterparty in force (`partnerInvalid`).
  A partner's member's presentation is checked with `elections::presentation` **before** the
  event is looked up (`indeterminate` the same whatever the event); they register under their
  DID (`registrantDid`), never appear on the roster (`othersGoing` counts them), and a partner
  gets one notification at its own DID.
- **Reports** reach the action list as a queue item (`Act::EventReportReview`, kind
  `events.report.review`, one per event while open, `admin_actions::queues::raise_event_report`):
  approve upholds (`community_events::uphold_reports` cancels the event), decline dismisses;
  the reporter is never on the item.
- **Phase 4** (VTI-EVT-140 – 186). **Identity** (`community_events::identity`): minted from
  `vtc-event` through `groups::identity::mint_as` with an `issue-tickets` authority, **before**
  the event is stored — a failure stores nothing; revoked on cancel/delete, renewed at half life
  by the sweeper; only at create. **Guests** (`guests/*`): admitted by `ev.guests` alone, never
  the audience; a guest link (`Link.for_guests`) admits no member and a member's link no guest;
  a guest's registration is keyed by their DID with `guest: true`; a guest holds no ACL entry,
  so the spine charges every guest operation to the VTI-TRN-029 budget for signers without
  standing (`trust_tasks::operation_budget`, VTI-EVT-154). `guests/withdraw` answers `notRegistered` for any event without the
  signer's guest registration, seen or not. **The door** (`community_events::door`): challenges
  are 128 bits, stored only as a digest, accepted 300 s and **not consumed** (one code admits
  every arrival); door staff are hosts or `vtc.events.checkin` at `event:<id>`
  (`Viewer::door_staff`); self check-in only where the calendar's `selfCheckIn` ≠ `none` and
  only while the event runs; no record of no-shows. **Attendance**: the only record is the
  tally `att:<entry>:<cal>:<YYYY-MM>` in `events`, incremented by `door::record` when
  `check_in_counts` (never a guest's or partner's); `groups::dynamic::Counts::attendance` feeds
  `eventsAttended` (badge rules only; `calendarId`/`withinDays` qualify it alone); the
  attendance badge is offered as an award, never issued. **Tickets**
  (`community_events::tickets`): signed via `credentials::issuer::sign_held` (`keys/sign-document`
  at level 1, `vta/dids/attest` at level 2) by the event's identity or the community, slot in the community's revocation list; the sweeper is the one issuer and
  revoker (and re-issues to a registrant going again); `tickets/show` may issue an owed one at
  once and revokes its spare if it lost a race. **The ticket door**
  (`community_events::ticket_door`, VTI-EVT-173, `checkin/ticket-session/{start,status}/0.1`):
  a door session is an `oid4vp_sessions` row with `door: Some(DoorBinding)` — opener in
  `applicant_did`, criterion fields empty — so join code must keep filtering `door.is_none()`
  (`open_count`, `held_for`, the join status task). `wallet::receive` branches to
  `ticket_door::answer` for it. Refusals in the specification's order (`ticketInvalid`,
  `wrongEvent`, `ticketRevoked`, `notGoing`, `ticketUsed`); the used-ticket record
  (`tkused:<event>:<occurrence|->:<sha256(ticket id)>`) is written under
  `community_events::WRITE_LOCK` with the check-in (method `ticket`, counts like `challenge`).
  Pass `verify_vp_token_with_anchors` the DCQL **map** (`{ "ticket": [vp] }`): a bare VP
  object is read as a map of presentations.
- **Phase 6 — attachments and event boards** (VTI-EVT-240 – 252;
  `community_events::attachments`, `trust_tasks/community_event_attachment_tasks.rs`). A `room`
  attachment is read by the **group-binding reconciler** as a binding of group
  `event:<eventId>` (`Attachment::as_binding`, `EVENT_SOURCE_PREFIX`) whose members are the
  event's active member registrants going (and `maybe` with `goingAndMaybe`) on a `visible`
  roster (`attachments::room_members`) — never a guest, partner's member or persona. Keep it
  on that reconciler: one owner of offers, sources and withdrawals. Removal and the
  `[events] room_retention_days` expiry put it into `removing`; it is forgotten once no
  admission names it. `put_registration` kicks the reconciler. Records `eatt:` / `eatti:` in
  `events` (`att:` is the attendance tally — never reuse it). `attachments/list` answers a
  `material` only to hosts and registrants going. **Boards 0.2**: `BoardAudience::Event`;
  `boards::Who::read` precomputes `EventStanding` (host, going, roster) for each event a board
  names, so `in_audience` stays synchronous; `Who::may_post` refuses every post on an
  `anonymous` event's board; `Authors::for_viewer` takes the board and hides authors on a
  hidden roster (but to hosts and the author) and on an anonymous one (to all). A 0.1
  `create`/`update`/`show`/`list` never sees an event-audience board (`version_reads`); the
  idea and note tasks are 0.1 only and serve it. An idea's roll on such a board is `listed` —
  the registrants going and the hosts (`attachments::going_dids`, `host_dids`) — so on a
  `hidden` or `anonymous` roster no idea is accepted (`boards::ops::open_election`, code
  `rosterNotListable`), as no meeting motion is opened (VTI-EVT-250, 262). `vtc-client` and the admin UI stay on boards 0.1 deliberately.
  **Opt-in rooms** (VTI-EVT-244, 246; `attachments/{enter,leave}`): an `optInRoom` is read
  by the same reconciler as a binding of `event:<eventId>` whose members are its **entries**
  that still stand (`attachments::Entry`, records `eopt:<attachmentId>:<identifier>`), never the
  registrants — the community admits nobody of its own accord. An entry names the identifier
  that signed `enter` (the member's DID, or a persona's), and stands while a registration
  `going` by that identifier holds on a `hidden` roster (`attachments::going_by`); one that stops
  is **ended for good** inside `room_members` (re-registering must not readmit without a new
  request). `remove` of an opt-in room goes through `removing` like a bound room
  (`settles_admissions`), and `forget` drops its entries. Not subject to
  `room_retention_days`. `vtc/rooms/offers/*`'s `active_signer` also answers a **persona whose
  entry stands** (`attachments::persona_entered`) — the one non-member who may list and accept
  an offer. Nothing about an entry is answered to anyone; it is audited by attachment only.
  **Anonymous board posts** (VTI-EVT-252; `trust_tasks/board_anonymous_tasks.rs`, module
  `board_tasks::anonymous`, `vetting-pcs` only, served under `[events] anonymous`): `propose`,
  `note`, `withdraw` reuse `community_event_tasks::anonymous::{door_signer,
  checked_attestation}` (a one-time key; the attestation checked and recorded as carried before
  any registration is read) and require a registration `going` keyed `tag:<tag>`. The post's
  `proposer`/`author` is that `tag:` key (`boards::ANONYMOUS_AUTHOR`), so limits and the note
  rate are per tag and withdraw is by the same tag; `Authors::author` answers `{}` for any
  `tag:` author to every reader — never show the tag. The ordinary idea/note tasks still refuse
  every post there (`Who::may_post`).
- **Phase 6 — meetings** (VTI-EVT-255 – 268; `community_events::meetings`,
  `trust_tasks/community_event_meeting_tasks.rs`). The chair and secretary are appointments
  (`appointment::Kind::MeetingChair` / `MeetingSecretary`, capabilities `vtc.events.chair` /
  `vtc.events.secretary` at `event:<id>`), covered by the granter's `vtc.events.manage` at the
  event (`Kind::covered_by`), and reviewed in the same `eventGrants` list as hosts (each
  `hosts::ReviewItem` names its `role`). Check them with `Viewer::holds_meeting_role` — never
  `can()`, which a `community-admin` ceiling would satisfy. Quorum is computed from check-ins on
  every read (`meetings::quorum`); never store who is present. A motion's election is
  `meeting.<eventId>.<motionId>`, recorded on the meeting before `elections::ops::create`, and
  removed again if creation fails; the registrar is behind `voting` (`registrar` module in the
  handler file). Records `mtg:` / `mact:` / `macti:` in `events`; `meetings::on_event_deleted`
  runs with a draft's deletion.
- **Phase 6 — polls and public pages** (VTI-EVT-270 – 273, 280 – 282;
  `community_events::{polls,publication}`, `trust_tasks/community_event_poll_tasks.rs`,
  `routes/events_public.rs`). A poll's `voters` is fixed at creation; answers are keyed by entry
  (`epans:<poll>:<entry>`) and deleted by the events sweeper once the poll has been closed for
  `answers_retention_days`, leaving `kept_counts`. Closing with `createEvent` goes through
  `make_draft` — the same function `vtc/events/create` uses, so every create check applies;
  never build an `EventRecord` by hand for it. Publication is a flag per calendar or event
  (`epub:cal:` / `epub:evt:`), and the projection is computed on every read
  (`publication::projection`), never stored; `publication::projectable` is VTI-EVT-280 and
  `project_event` never reads `access` (VTI-EVT-281, stricter than the task's own prose, which
  the VTI specification overrides). The two public routes are on the governed unauthenticated
  chain and listed in `REST_EXCEPTIONS` / `GOVERNED_UNAUTH`.
- **Phase 9 — find-a-time** (VTI-EVT-274 – 276, `community_events::poll_notices`,
  `polls/{show,answer}/0.2`): an answer carries `answeredBy` (`member` when absent), held on
  `PollAnswers::answered_by` and told only to that member (`answeredBy` / `myAnswersBy`) —
  never in tallies or `voters`. `polls::may_replace` is VTI-EVT-276: an agent's answer after the
  member's is `memberAnswered`, for good. `poll_notices::settle` (events sweeper, kicked on
  poll create / close) is the one sender of `schedulingPoll`: a row per member the audience
  admits while the poll takes answers (`pnote:<poll>:<entry>:<nid>`), recorded before it is
  pushed, withdrawn on close or leaving the audience, a never-queued withdrawal dropped. The
  notification carries only community, poll id and `polls/show/0.2`, no period, never relayed
  (VTI-NTF-075).
- **Phase 9 — feedback forms** (VTI-EVT-290 – 299, VTI-NTF-076; `community_events::feedback`,
  `trust_tasks/community_event_feedback_tasks.rs`). Respondents are **check-ins**, never
  registrations (`feedback::checked_in`, `respondent_of`: `e:<entry>` / `d:<did>` / `t:<tag>`).
  A form opens only through `feedback::ensure_opened` — called under `WRITE_LOCK` by every
  handler and by the events sweeper (`feedback::settle`), which also records the `eventFeedback`
  notices (`fbnote:`) and is their one sender; never set `opened_at` anywhere else. `mode` is
  fixed at create; `hostsOnly` holds the respondent only as the answer's key (`fbans:<form>:<r>`)
  and audits with the community as actor — never hand an answer's respondent to an audit row,
  a reply or a result unless the form is `identified`. Results under `hostsOnly`/`anonymous` are
  withheld until closed and their texts ordered by digest (`feedback::results`). The retention
  pass (`feedback::sweep`) deletes `fbans:` / `fbiss:` / `fbnote:` and keeps `Form::kept`.
  **Anonymous** forms (`vetting-pcs`, `[events] anonymous`): own PCS identity
  (`ClassIssuer::form_identity`) and class `feedback/<formId>` (`vti_vetting_pcs::events::
  feedback_class`); `enrol` issues blind once per respondent (`fbiss:`), on an `anonymous` event
  through the anonymous door's `checked_attestation`; `anonymous/answer` verifies against the
  form's identity with `Binding { event_identity: form identity, event_id: formId, .. }` and
  records the attestation carried before the answer changes. The floor is counted twice
  (VTI-EVT-296): a form opens at the floor of **check-ins**, then takes no answer, and once
  closed shows no results, while fewer **class credentials** than the floor are issued
  (`feedback::below_issued_floor` over `issued_count`; the sweep freezes the count in
  `Form::issued` before deleting `fbiss:`). The issued count is not yet shown with the form:
  `FeedbackAnonymity` has no member for it. `show/0.2` (VTI-EVT-313) adds the
  community's class verification key and deployment to an anonymous form's `anonymity`, read
  from the same issuer `classes/show` answers from (`class_key` in the handler), via
  `Reader::class_key`; 0.1 is still answered without them, and `eventFeedback` opens with 0.2.
  The member's VTA half (`attest` 0.2 `feedbackAnswer`, `enrol-request`/`enrol-accept` 0.2) is
  served by `vta-service`'s events engine (`docs/02-vta/pcs-engine.md`).
- **Phase 5 — series** (VTI-EVT-190 – 198, `community_events::series`): `recurrence` is one
  rule of the JSCalendar subset plus overrides keyed by **original start**; occurrences are
  expanded on read only (≤ 400 days, `series::within`), never stored. Never key anything by an
  occurrence's *current* start. A registration's key within its event is its **slot**
  (`entry` or `entry@occurrence`, `community_events::slot`) — never look one up by entry alone
  on a series registered by occurrence. Capacity, waitlist and check-in are per occurrence
  (`regs_for`, `promote_all`, `Registration::check_in_for`); a series-wide registration keeps
  per-occurrence check-ins in `occurrence_check_ins`. `registrationScope`, `identified` and
  (on a published series) the rule and `when` are fixed; `series/split` ends the series with
  `until` and carries registrations (copy series-wide, move per-occurrence, renamed by
  position). Door challenges are scoped `event@occurrence`. A series' notification states only
  its next occurrence (`Notice::occurrence`) and is revised when it ends.
- **Anonymous and persona** (VTI-EVT-210 – 218, 230 – 232; `community_events::anonymity`,
  `trust_tasks/community_event_anonymous_tasks.rs`): **experimental**, built only with
  `vetting-pcs`, served only under `[events] anonymous` (file only, off by default); the
  cryptography (`vti_vetting_pcs::events`) is unaudited protocol code over audited primitives.
  Class credentials (`classes/{show,enrol}`) are issued blind, once per class and period
  (`pcs-class:<label>:<entry>`), to the one PCS identifier a membership is bound to for life
  (`pcs-id:<entry>`) — never let a member enrol a second identifier: one key is one tag.
  `classes/enrol` takes the member's own key, never the portal's. The anonymous door
  (`anonymous/{register,withdraw,checkin}`) takes only a key the community does not know
  (no ACL entry, not the portal's) — charged to the without-standing budget by the spine —
  verifies the attestation before reading any registration, records it carried
  (`pcs-att:<sha256>`) before the registration changes (so a resend after a refusal is
  `attestationReplayed`), and keys the registration by `tag:<tag>`: no DID, no entry, audit by
  tag only, hosts see a count only, never an attendance tally. A persona (`personas/*`) is a
  `registrant_did` registration marked `persona: true` whose tag is indexed
  (`pcs-tag:<event>:<tag>`) so one member holds one place. On a `visible` roster
  (`registrations/list/0.4`) it is named by `registrantDid` — never the member's entry — after
  those named by `entryId`; `othersGoing` counts only partners' members and guests, and an
  anonymous registration is neither named nor counted (`community_events::roster_names` /
  `roster_counts_only`). `mine/list` signed as a persona identifier (no ACL entry, never the
  portal's key) answers that persona's persona registrations alone (`MineCaller::Persona`,
  VTI-EVT-233); a signer with none is refused as a stranger is. Refused on `identified` events
  and unprovable audiences; never counted
  toward attendance or offered a badge (`door::check_in_counts`). `anonymity` on every event
  answer is computed when read (`event_wire_live`), never stored — only the event's PCS
  identity, minted at publish, is.
- **Not yet**: nothing of the plan's phases 1 – 7 at the community beyond team booking pages —
  see the design note. The console and portal screens for meetings, attachments, polls and
  booking pages, team pages and invitations to host included, are `admin-ui/src/plugins/eventMore.tsx` and `admin-ui/src/members/EventsMore.tsx`. A revoked invitation is kept, so the sweeper never
  re-invites from it.
- **Code**: `vtc-service/src/community_events/{mod,hosts,policy,invitations,identity,door,tickets,series}.rs`,
  `vtc-service/src/trust_tasks/community_event_tasks.rs` (not `event_tasks.rs`, which is the
  console's live channel), `vtc-service/policies/default/events.rego`,
  `vtc-service/tests/it/{community_events,community_events_door,community_events_series}.rs`.
- **Docs**: `docs/03-vtc/events.md`, `docs/05-design-notes/vtc-events.md`.

### VTC booking pages (`vtc/booking/*`, VTI-BKG-001 – 067)
- **What**: a member's page where others book time with them — meeting types, weekly
  availability in the host's zone with dated exceptions, and per meeting type a rule for each
  of three tiers (`members`, `known`, `guests`). `[events] booking_pages` (default on, wherever
  events are) turns it off: every task then answers `bookingOff` or as if nothing existed.
- **A booking is an event** (VTI-BKG-050): `bookings/book` makes an unlisted `meeting` in the
  community calendar, roster `hidden`, `EventRecord::booking` set. A booking event is **run by
  its hosts alone** — the page's owner (`created_by`) and the hosts it books
  (`EventRecord::booking_hosts`), via `EventRecord::booking_hosted_by`; never the calendar
  runners, an appointment, or a team page's other hosts (VTI-BKG-067) — admitted by **nobody's
  audience**
  (`Viewer::in_audience_of` — never test `in_audience(&ev.audience)` on an event that may be a
  booking), and takes no invitation, link or appointed host. The booker is registered `going`
  (or `pending` where the tier needs approval, decided with `vtc/events/registrations/decide`);
  **each of its hosts is registered `going` too** (`booking::host_registration`), so
  `vtc/events/mine/list` carries it to every host's agent. A booking's time is its event's and its status its booker's registration's, read when
  answered. Its audience is answered as **`parties`** (`vtc/events/show` / `list` 0.5,
  `event_wire`), never `members`; and because an `Event` older than `_shared/0.5` cannot carry
  `parties`, `vtc/events/update` / `publish` / `cancel` refuse a booking
  (`hosted_not_booking`) — it is rescheduled and cancelled with `vtc/booking/bookings/*`.
- **Tiers are proven, never asserted** (VTI-BKG-031, `booking::placement`): membership, else a
  partner's credential presented with the request (verified first; one that fails, or names no
  partner a known rule admits, is `presentationInvalid`) or a relationship in force, else the
  page's link code (`linkCode`, the trigger link's `_id`). The link code is kept on the page and
  shown to the host only.
- **Slots** (`booking::Offer`): the tier's availability within the page's, stepping by the
  meeting's length; notice, horizon (60 days), daily cap and booker limit (counted over the
  page's bookings, `Clear::on_page`); each bookable host clear of buffers around every live
  booking that takes **their** time on every page they host, their events (registered or
  appointed; series expanded) and the busy time **their** agent supplied
  (`booking::clear_for(state, page, host)`, `booking::clearings`). `team_judge` maps one start
  to `slotNotOffered` / `slotTaken` / `limitReached` and the hosts free for it; booking holds
  `community_events::WRITE_LOCK` across judge and write. A pending booking holds its slot,
  except a `guests` one against a `members` booker (VTI-BKG-051: `Taken::yields_to_members`,
  `Offer::for_tier`): that booking declines it (`booking::decline_displaced`, note
  `SLOT_NO_LONGER_AVAILABLE`, nothing more). Pending bookings are bounded per booker per page
  (`MAX_PENDING_PER_BOOKER`) and in the `guests` tier per page (`MAX_GUEST_PENDING_PER_PAGE`),
  refused `limitReached`. A reschedule does not displace (it judges without a tier).
- **Team pages** (VTI-BKG-060 – 067, `pages/*` 0.2, `pages/hosts/accept|leave` 0.1):
  `Page::team` — a mode fixed at creation and up to seven other hosts, each `invited` until
  their own signed acceptance (never the portal's key). Only accepted hosts are bookable
  (`Page::bookable_hosts`, owner first). `roundRobin` offers a slot where one host is free and
  books the one `booking::round_robin_choice` names (fewest not-started bookings on the page,
  then earliest acceptance, owner first); `collective` needs and books every one.
  `Booking::booked` is whom it takes (empty on an older record: the owner). Only the owner
  changes or deletes a page; `booking::remove_host` (leave, `removeHosts`, departure) discards
  their busy time and reassigns or cancels their round-robin bookings / drops them from
  collective ones, raising each event's `sequence`. Inviting a member sends no notification —
  no notification kind carries it; the invitee finds it with `pages/list` `mine`.
- **Busy time** (`busy/put`, VTI-BKG-040, 041, 065): only from a host of the page — the owner
  or an accepted host — as their membership identifier, stored per host (`Busy::host_entry`)
  and applied to that host alone; merged, quarter hours, ≤ 90 days (`booking::check_busy`);
  replaces that host's last, empty withdraws; read only as an absence of slots — never
  answered, never audited by content.
- **Departure** (VTI-BKG-003, 061): `booking::on_departure` (called from `ceremony::execute`)
  deletes the pages the member owns, cancelling bookings not yet started, and takes them off
  every team page that names them as `remove_host` does; `pages/delete` does the same for one
  page.
- **Invitees' notification** (VTI-BKG-068, VTI-NTF-069): `booking::notices` — a `bookingHost`
  row per invitation (`bknote:<page>:<entry>:<notificationId>`) written on `pages/create` /
  `update` `invite`, withdrawn on `removeHosts` of an invitee, `pages/delete` and departure
  before accepting, dropped (lapsed) on `hosts/accept` / `hosts/leave`; `notices::settle`, run
  by the events sweeper (kicked on each change), is the only sender, through
  `notifications::push_signed`. Only the reference — never the page's content (VTI-NTF-003).
- **Policy**: the `events` policy is asked last on `pages/create` / `update` with
  `input.operation` `bookingPageCreate` / `bookingPageUpdate` and `input.page`
  (`policy::decide_page`).
- **Storage**: the `events` keyspace, prefixes `bkp:` / `bkph:` (pages, by owner) / `bkpt:`
  (team pages, by other host), `bkg:` / `bkgp:` / `bkgb:` (bookings), `bkbusy:` (the owner's
  busy time) / `bkbusyh:` (another host's) / `bknote:` (invitees' `bookingHost` notices).
- **Code**: `vtc-service/src/booking/mod.rs`, `vtc-service/src/trust_tasks/booking_tasks.rs`
  (a child of `community_event_tasks`), `vtc-service/tests/it/booking.rs`,
  `vtc-service/tests/it/booking_team.rs`.
- **Docs**: `docs/03-vtc/booking.md`, `docs/05-design-notes/vtc-events.md` (decision 28).

### VTC bookable resources (`vtc/resources/*`, VTI-RES-001 – 063)
- **What**: the rooms, equipment and vehicles the community owns, booked by its members. A
  resource is a community-owned booking page: availability, buffers, notice, horizon and the
  three proven tiers are read with the booking pages' own code (`booking::read_availability`,
  `meeting_types_problem`, `rule_admits`, `needs_approval`); only a booking of any length within
  `minimumLengthMinutes`–`maximumLengthMinutes`, starting on `slotStepMinutes` after local
  midnight, is the resource's own (`resources::Offer`). `[events] resources` (default on,
  wherever events are) turns it off: changes answer `resourcesOff`, reads `notFound` / an
  empty list; `bookings/book` answers `resourcesOff` only to a manager. **Refusals reveal no
  resource** (VTI-RES-014): to a party no tier admits who manages none of it, a retired
  resource, resources off, a tier not offered and a partner the resource does not name are all
  `notFound` (`bookable`, `booker_tier`); `resourceRetired` / `tierNotOffered` go to managers.
- **Authority**: `vtc.resources.manage` (`Capability::ResourcesManage`) unqualified creates
  and manages every resource, qualified `resource:<id>` (`ResourceQualifier::Resource`) manages
  that one (`Viewer::manages_resource`). Managers' acts (`create`, `update`, `retire`,
  `bookings/decide`) and booking **for an event** take the signer's own key only — never the
  portal's (VTI-RES-063); a member's standalone booking may use the portal key. `update` /
  `retire` answer `permissionDenied` to one who may book but not manage, `notFound` to anyone
  else.
- **Two kinds of booking** (`resources::Booking`): **for an event** — by a host of it
  (`Viewer::hosts`), taking the event's span or, for a series, one occurrence's
  (`resources::span_of`; a series without `occurrence` is `occurrenceUnknown`); in the tier
  the resource admits the host by, under that tier's windows, notice, approval and limit
  (VTI-RES-020; `bookerLimit` counts a booker's bookings of both kinds). **Standalone** — by a booker the tiers admit; a member's is
  an event of its own: `EventRecord::booking` set to the booking id, `created_by` the booker,
  audience `parties`, roster `hidden`, unlisted, `countsAttendance: false`, with the booker's
  `going` host registration — so it is run and seen by the booker alone and reaches their
  calendar; a non-member's is a booking alone. Conflicts are checked under
  `community_events::WRITE_LOCK` against every `pending` / `confirmed` booking, buffers around
  each (`resources::free`); a pending booking holds its slot.
- **A booking follows its event** (VTI-RES-040, 041): the events handlers carry it —
  `update` (non-series `when`), `occurrences/update` and `series/split` compute
  `resources::moves_for` / the carried occurrences and refuse `resourceTaken` **before** any
  write when a resource is not free at the new time (`moves_fit`), then `apply_moves`; `cancel`,
  `delete` and a cancelled occurrence `release_for_event` what has not started
  (`releasedBecause`), and `retire` releases a resource's. A released standalone booking
  cancels its own event. Each release is audited.
- **Capacity** (VTI-RES-030): `resources::capacity_problem` — a live booking for an event of a
  room with a capacity, the event's `registration.capacity` absent or larger — refuses
  `publish` and a published event's capacity change (`resourceCapacityExceeded`), a booking for
  a published event (`capacityExceeded`), an approval (`capacityExceeded`), and a resource
  capacity lowered below such an event (`capacityBelowBooked`).
- **Disclosure** (VTI-RES-050 – 052): `bookings/list` and a booking's reads go to the
  resource's managers, its booker and — for an event — that event's hosts; an event only by its
  identifier. Everyone else gets `slots/list`'s merged, buffered `booked` intervals and free
  slots. A booker sees their own tier's rule only (`resource_wire(r, Some(tier))`).
- **Guests** (VTI-RES-013, 014): `Resource::link_code` is held only while the resource offers
  `guests` (`settle_link` on create, update and retire; `rotate_link` on `rotateLink`), answered as
  `link` to managers only (`manager_wire`), and matched by `link_matches` — a stale or revoked code
  places nobody. Bookings made with it stand.
- **Retention**: `resources::sweep`, run hourly by the events sweeper on
  `answers_retention_days`, deletes bookings over and past it, then a retired resource with
  none left (VTI-RES-003, 061).
- **Storage**: the `events` keyspace, under the events' write lock so a booking and its event
  change together — prefixes `res:` (resources), `rbk:` (bookings), `rbkr:` / `rbke:` /
  `rbkb:` (by resource, by event, by booker).
- **Code**: `vtc-service/src/resources/mod.rs`, `vtc-service/src/trust_tasks/resource_tasks.rs`
  (a child of `community_event_tasks`), the resource hooks in `community_event_tasks.rs`,
  `vtc-service/tests/it/resources.rs`.
- **Screens**: console `plugins/resources.tsx` (managers at `/events/resources`; an event's
  host books one from the event's Details tab, `EventResourcesCard`) over `lib/resources.ts`;
  portal `members/Resources.tsx` (`#/resources`, standalone booking and cancelling) over
  `members/resources-api.ts`. Every task the console or portal sends is in
  `trust_task_manifest::SPINE_DOCUMENT_TYPES`; the wire types are the `vta_sdk::openapi`
  `Resources*` wrappers.
- **Docs**: `docs/03-vtc/resources.md`, `docs/05-design-notes/vtc-events.md` (decision 20).

### VTC community payment cards (`payments/community/*`, feature `payments`)
- **What**: Cards the community itself holds at its own VTA, governed by its administrators
  and spent by members of the groups a card is open to (payments design note, *Community
  cards in a VTC*). The community's DID is the card's one owner at the VTA; each group the
  card is open to has its own **open mandate** there, given to the community's DID. A member
  asks the community to pay; the community checks the member's live group membership and pays
  under that group's `mandateId`. Off unless built with `payments` **and** `[payments]` is
  configured (`context`, else `vta_context`: where the cards sit at the VTA).
- **Invariants to preserve**: **no card number is stored, sent or answered** — every payload is
  read by `community_payments::reads_as_card_number` before anything happens
  (`payments:cardDataRefused`), and a view shows brand and last four only. Who governs is
  `vtc.payments.manage` on the live entry, unqualified or `card:<id>`; a card the caller may not
  see is the one `payments:instrumentNotFound`, for governors and members alike. A change that
  can start or widen spending (`cards/{enrol,limits,unfreeze,delete}`, `groups/open`) parks as
  `Act::ChangePaymentCard` and sends **nothing** to the VTA before the last approval. A **stop**
  (`cards/freeze`, `groups/close`) never parks and holds **here first**: the freeze is recorded,
  the opening removed, before the VTA is asked, so a VTA that cannot be reached stops nothing
  less; a revocation the VTA did not take is owed (`owed_revocations`) and sent again at the
  next change. The VTA's approval rules are `never` per currency — the governors' consent and
  step-up stand for the owner's presence — so an unfreeze the VTA answers with a `next` is
  refused, never followed. A payment outside a mandate is decided by **one** governor after a
  bound step-up (`approvals/decide`), as a closed mandate for exactly that payment. A member's
  payment is recorded (`PaymentRecord`) **before** it is sent, under a reference of the
  community's own (`vta_reference`, never the member's); a reused reference for another card,
  group or target is `payments:referenceReused`. Members see their own reference and
  themselves as the agent, never the community's. **Finishing an account link**
  (`cards/authorize`) carries a provider's single-use code: it goes to the VTA and **nowhere
  else**. The task never parks, mints no step-up hand-off (`trust_tasks::carries_credential`,
  whose census holds every served request with a `code`), and no refusal quotes the payload.
  Only the governor who **enrolled** the card finishes it — they choose the account, which the
  provider never names — and only they are given its page (`ownerActionUrl`). The card's
  status is the VTA's answer, never assumed from a request that was sent.
- **Code**: `vtc-service/src/community_payments.rs`,
  `vtc-service/src/trust_tasks/payment_tasks.rs`, `vtc-service/tests/it/community_payments.rs`
  (a stand-in VTA, and `end_to_end` against a real one with a simulated seller). A payment
  over a group's limits is **denied** at the VTA (the mandate narrows the card); only one
  the mandate does not cover (currency, seller, date) waits for a governor — say so
  wherever either is described.
- **Screens**: console `admin-ui/src/plugins/payments.tsx` over `lib/payments-api.ts`,
  shown only when discovery lists `payments/community/*` (`vti_common` discovery reads a
  slug under any authority) and always under the liability warning — keep it first. The
  manifest census reads only `trusttasks.org` URIs, so
  `tests/it/community_payments.rs::every_payments_uri_the_console_names_is_served` holds the
  console's (and the portal's). The portal (`admin-ui/src/members/Payments.tsx` over
  `members/payments-api.ts`, `#/payments`, a home tile only when a card is open to the member):
  `PORTAL_SIGNING_SCOPE` gains `payments/community/{mine,status,pay}` (feature-gated), read
  by `member_reader`. **A sign-in key never spends alone**: a delegated `pay` must name
  `maxAmount` (`payments:maxAmountRequired`) and, for a new reference, takes the member's own
  bound step-up (`member_payment_step_up`, after every other check and before the payment is
  recorded or sent) whose reason names card, group, target and ceiling; the page shows the
  hand-off code (`lib/step-up-link.ts`, pure so the portal imports no console client) and
  sends the identical request again. Never let a delegated pay skip the step-up, and never
  accept its answer from the portal key — it is signed by the member's own DID.
  **A member's approval devices** (`payment_approvers`, `payments/community/approvers/*`)
  are the member's to enrol (own DID, never the portal key) and remove (portal key too: a
  stop). They are `ApproverRecord`s with `payments_only`, anchored on the member's DID, so
  never VTI-APV-016 step-up approvers: `approver::live_approvers` and everything built on it
  (`factors_of`, the dedicated-factor rule, `enroll/0.1`, `list`, decisions) must keep
  leaving them out, and only `bound_step_up::payment_factors_of` /
  `redeem_or_request_member_payment` (the member's own pay) may offer them. The one
  rebinding `check_bindable_kind` allows is such a key enrolled again as the **same**
  member's step-up approver (a wallet holds one approver key per community); never widen it.
  **Only the first is the member's DID alone** (fixes A–C, 2026-12-22): a later `finish` is
  held (`Enrolment::held`, the approver and statement digest it must be sent again with) for
  a step-up offered to the member's live payment approvers **only**
  (`redeem_or_request_by_payment_approver` — no passkey, never the device being added); the
  binding re-checks the cap, the cooling-off and that no approver appeared meanwhile under
  `approver::lock`. Each binding records `member_keys` (a digest of the member's DID-document
  keys); `payment_approvers::reconcile`, run by `live_payment_approvers` and every approver
  task, removes every approver whose digest no longer matches (`keysChanged`) — never on a
  document it cannot read. After the last approver is removed, by any cause, no enrolment for
  72 hours (`payments:enrollmentCoolingOff`, `paylast:`): without it A is bypassed by removing
  and re-enrolling. Every enrolment, hold and removal writes a notice (`paynote:`, keyed by a
  digest of the member, never the DID) **under the approver lock**, read only by the
  approvers themselves (`approvers/notices`, the signer's own `did:key`, live or removed
  ≤ 30 days, nothing from before its enrolment or after its removal). A card or group
  `memberStepUp` (`MemberStepUp`, rule 11) makes a member-DID-signed `pay` name `maxAmount`
  and take `member_payment_step_up` too; `mine` shows the stricter of the two.
- **Clients**: `vtc_client::payments`, `cnm payments …` (`cnm-cli/src/payments.rs`), and
  `vtc-mcp`'s `vtc_call` (every pinned URI; the guard classes them in
  `vti-mcp-common/src/guard.rs`) with the guide `vtc://guide/payments`.
- **Docs**: `docs/03-vtc/payments.md` (keep its liability warning first),
  `docs/05-design-notes/payments.md` (*Community cards in a VTC*).

### VTC notifications (`notifications/*`, VTI-NTF-040 – 063)
- **What**: The community as **originator** of the `election` kind — an election under a
  credential roll naming a member party is notified to that party once the ballot box has
  registered it, and withdrawn (higher revision, `withdrawn`) if cancelled or closed before
  voting closes — and as **recipient and relayer** of notifications addressed to it.
- **Invariants to preserve**: the notice (`party-notice:<electionId>` in `elections`) is written
  **before** anything is sent; `notifications::election::settle`, run by the election sweeper,
  is its only writer and sender, through the durable member push — never send it from a task
  handler. It carries only the reference (community, `electionId`, `vtc/elections/show/0.6`,
  `memberOf`, voting period); nothing is sent after voting closes. Received notifications are
  verified (`verify_delivery`) and kept **exactly as received** (`admin_actions::
  received_document`) in `notifications` (backed up) by the stated policy (ACL entry, or a
  relationship in force with the community DID); the receipt never says what was done. A relay
  is never automatic: `inbox::relay_to_members` refuses a decision that has not acknowledged
  `inbox::disclosure` (VTI-NTF-046), and records the members before it queues anything; every
  later revision goes to the same members (`inbox::settle`, the one retry owner); the record
  is kept until the period ends (30 days without one) and used for nothing else; nothing is
  ever reported to the originator (VTI-NTF-043). The policy also counts a network the
  community is an **acknowledged** member of by its own record (VTI-NTF-034); a listing never
  acknowledged does not count. Administrators read with `vtc/notifications/{list,show}/0.1`
  (`vtc.notifications.read`) and decide with `vtc/notifications/relay/0.1`
  (`vtc.notifications.relay`, qualifiable `group:<id>`, which permits only that group): the
  selection — all members, one group, one role — is resolved once at the decision to **active**
  members, never the community, the originator or any relayer in the chain (VTI-NTF-047, also
  re-checked for every later revision), and the relay is allowed while the received chain has
  at most three relays (VTI-NTF-041). `allMembers` takes the requester's bound step-up
  (VTI-NTF-074). Each decision is recorded with its selection and count, audited as
  `NotificationRelayDecided`, and never names or returns whom it reached (VTI-NTF-073). The
  election notice re-checks that the member party is still an active member before every
  offering revision; a withdrawal goes regardless (VTI-NTF-005).
- **Code**: `vtc-service/src/notifications/{mod,election,inbox}.rs`,
  `vtc-service/src/trust_tasks/notification_tasks.rs`, `vtc-service/src/elections/sweeper.rs`,
  `vtc-service/tests/it/notifications_admin.rs`, console `admin-ui/src/plugins/notifications.tsx`.
- **Docs**: `docs/02-vta/notifications.md`, `docs/03-vtc/notifications.md`,
  `docs/03-vtc/elections.md`.
