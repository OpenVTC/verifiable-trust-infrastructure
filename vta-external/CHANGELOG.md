# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.62.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.62.0...vta-external-v0.62.1) — 2027-01-02


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.61.0...vta-external-v0.62.0) — 2027-01-02


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.60.0...vta-external-v0.61.0) — 2026-12-31


## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.59.0...vta-external-v0.60.0) — 2026-12-30


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.57.0...vta-external-v0.59.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.56.0...vta-external-v0.57.0) — 2026-12-27


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.55.0...vta-external-v0.56.0) — 2026-12-26


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.54.0...vta-external-v0.55.0) — 2026-12-23


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.53.0...vta-external-v0.54.0) — 2026-12-20


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.51.0...vta-external-v0.53.0) — 2026-12-18


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.50.0...vta-external-v0.51.0) — 2026-12-17


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.48.0...vta-external-v0.50.0) — 2026-12-16


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.47.0...vta-external-v0.48.0) — 2026-12-15


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.46.0...vta-external-v0.47.0) — 2026-12-14


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.45.0...vta-external-v0.46.0) — 2026-12-13


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.44.0...vta-external-v0.45.0) — 2026-12-12


### Added

- **external**: Credentials/issue 0.4 seals v2 to a published X-Wing key-agreement method ([#3187](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3187))

Implements trustoverip/dtgwg-trust-tasks-tf#1519 (keys/_shared/0.2
  CONVENTIONS §7, external/credentials/issue/0.4), pinned from that PR's
  branch until it merges.

  - vta_sdk::sealed_transfer::xwing_vm parses and emits
    XWingKeyAgreementKey2026 (z + base58btc of the raw 1216-byte key) and
    finds it in a DID document by type, never by #id; a method that fails
    §7.2 is an error, so a sender cannot downgrade to X25519.
  - The X-Wing key is derived from the DID's X25519 key-agreement secret
    (derive_xwing_keypair_for_key_agreement): no new secret is stored or
    delivered.
  - The VTA serves issue/0.4: v2 to a published X-Wing method, else v1;
    noKeyAgreement with neither; responseTooLarge sized for the version
    sealed. 0.3 is still served and still seals v1.
  - The SDK and the VTC send 0.4 and fall back to 0.3 at a VTA without it;
    a consumer publishing an X-Wing key refuses a v1 answer.
  - DID templates gain an opt-in keyAgreement slot with algorithms
    ["xwing"], rendered from the ka slot's secret. No built-in declares it.



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.43.0...vta-external-v0.44.0) — 2026-12-08


### Changed

- **vta-external**: Sealed secrets open through the key engine ([#3131](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3131))

Slice 4 of the key engine (post-quantum design note, section 5.8.1). Three
  subsystems loaded the seed themselves only to wrap and unwrap secrets
  under the imported-secret KEK. Each now asks the engine, which never hands
  out the seed. Those subsystems are the PCS engine state, the calendar
  connectors' OAuth tokens and CalDAV passwords, and external accounts'
  secrets.

  - KeyEngine gains imported_secret_under and store_imported_secret_under.
    Both are pinned to a named seed generation, so a secret still opens
    under the generation that sealed it after a seed rotation.
  - vta_external::store::{store_secret, load_secret} take &KeyEngine in place
    of &dyn SeedStore. This is a breaking change to a published crate.

  The key custody census loses its entries for vta-external/src/store.rs,
  operations/calendar_connectors/mod.rs and operations/pcs.rs.



### Fixed

- **vta-external**: A restored account reports its secret unset ([#3152](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3152))

* fix(vta-external): a restored account reports its secret unset

  External-account secrets are excluded from backups, but the account
  record kept the secret's fingerprint and setAt, so `external get`
  showed a secret the VTA no longer held while `probe` reported it unset.

  The restore boot now forgets the secret on each restored account whose
  secret is not stored and sets providerSetupRequired, as
  docs/02-vta/external-accounts.md describes.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.42.0...vta-external-v0.43.0) — 2026-12-06


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.41.0...vta-external-v0.42.0) — 2026-12-06


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.40.0...vta-external-v0.41.0) — 2026-12-05


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.39.0...vta-external-v0.40.0) — 2026-12-04


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.38.0...vta-external-v0.39.0) — 2026-12-03


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.37.0...vta-external-v0.38.0) — 2026-12-02


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.36.0...vta-external-v0.37.0) — 2026-12-02


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.35.0...vta-external-v0.36.0) — 2026-12-01


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.34.0...vta-external-v0.35.0) — 2026-12-01


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.33.0...vta-external-v0.34.0) — 2026-11-28


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.32.0...vta-external-v0.33.0) — 2026-11-28


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.30.0...vta-external-v0.32.0) — 2026-11-24


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.29.0...vta-external-v0.30.0) — 2026-11-24


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.28.0...vta-external-v0.29.0) — 2026-11-24


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.27.0...vta-external-v0.28.0) — 2026-11-18


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.26.0...vta-external-v0.27.0) — 2026-11-15


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.25.0...vta-external-v0.26.0) — 2026-11-14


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



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.24.0...vta-external-v0.25.0) — 2026-11-12


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.23.0...vta-external-v0.24.0) — 2026-11-10


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.22.0...vta-external-v0.23.0) — 2026-11-09


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.21.0...vta-external-v0.22.0) — 2026-11-05


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.20.0...vta-external-v0.21.0) — 2026-11-05


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.19.0...vta-external-v0.20.0) — 2026-11-05


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.18.0...vta-external-v0.19.0) — 2026-11-04


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.17.0...vta-external-v0.18.0) — 2026-11-04


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.16.0...vta-external-v0.17.0) — 2026-11-04


### Fixed

- **contexts**: Purge every context-scoped record on delete ([#2419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2419))

vta/contexts/delete removed a context's keys, DIDs, ACL scope, DID
  templates, app state and memory ([#2415](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2415)), but every other store that holds
  data for a context kept its rows. Most are keyed by the context id, or by a
  digest of it, so a context later created under the same id inherited them.

  Seen with OpenVTC: a context deleted and recreated under the same id failed
  vta/pcs/root-request with memberMismatch. The vetter engine record
  (pcs_engine vetter:<sha256(ctx, community)>) had survived, still pinned to
  the old member DID and to a derivation path under the old context's base.

  delete_context now purges, for every context in the subtree:

  - pcs_engine: vetter, applicant, voter and trustee records whose contextId
    is the context, with the wrapped state beside each (secret:<key>, and a
    voter's secret:voter-casts:<digest>). The keys are digests, so the purge
    scans each record prefix and matches the record's own contextId.
  - persona: every context-scoped prefix (pb, pc, pcr, pca, pcl, pd, plp, plb),
    driven from PREFIX_SCOPES so a new context-scoped prefix is purged without
    anyone remembering to; and the agent-scoped face-value edges that name one
    of the context's local profiles.
  - vault: credentials in the context's custody (with their index rows) and
    vault entries, hard-deleted whatever their lifecycle state.
  - notifications: held records with their dedup and bound rows (the sweep's
    removal, factored out and shared).
  - consent: grants decided in, and pending requests scoped to, the context;
    consent_approvers: its approver bindings.
  - external_accounts / external_secrets: each live account deleted the way
    external/accounts/delete deletes one (secret gone, id retired).
  - contexts: the daily quota counters (quota:<ctx>:...).
  - imported_secrets / internal_keys: the material of each key record the
    purge removes, as revoke_key does for an imported key.

  Each store purges itself next to the code that writes it, and the counts go
  in the deletion's log line. As in #2415 none of this is in the not-empty
  gate: the gate must agree with preview-delete, whose wire shape has no
  member for these, so surfacing them needs a spec revision.

  Kept on purpose: the audit log; issued credentials (revoked through the DID
  cascade, never deleted); operator policy; room groups and invitations (keyed
  by persona DID / credential id, unreachable from a recreated context); and
  external accounts' retired: tombstones, which hold no data and stop a
  recreated context reusing an account id a provider-side trust policy may
  still name.

  The census is now a claim the code is held to:

  - vta_keyspaces::context_delete_effect classifies every keyspace for a
    context deletion (Purged / Retained / Lapses / Unrelated), and
    context_delete_labels_match_the_cascade ties the Purged set to the
    cascade's own list.
  - did_delete_effect labelled most keyspaces Cascade (and five Blocks) though
    the DID deletion reaches only keys, webvh, acl, sessions, issued
    credentials and contexts. Those labels are now Orphaned, with the intended
    effect beside each, and did_delete_labels_match_the_cascade holds
    Cascade / Blocks / Revoke to DID_DELETE_REACHES.



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.15.0...vta-external-v0.16.0) — 2026-11-03


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.14.0...vta-external-v0.15.0) — 2026-11-03


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.13.0...vta-external-v0.14.0) — 2026-11-02


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.12.0...vta-external-v0.13.0) — 2026-10-30


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.11.0...vta-external-v0.12.0) — 2026-10-30


### Changed

- **specs**: Take every Trust Task wire type from the generated vti-specs crates ([#2343](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2343))

Every `trust_tasks_rs::specs::<family>` path becomes `vti_specs::<family>`
  (`vti_specs_rooms::rooms` in vti-rooms, which stays wasm-light), and every
  `trust_tasks_rs::schema_index::*` call becomes `vti_specs::schema_index::*`,
  which answers for exactly the versions the vti-specs-* locks pin. The
  framework's own specs are re-exported from vti_specs unchanged.

  No crate turns a trust-tasks-rs spec family on any more: the workspace
  compiles none of the deprecated prebuilt modules, only `validate`.

  The generated types are the same generator's output at the same module paths,
  but they are distinct Rust types from the prebuilt ones: a downstream crate
  that passes a `trust_tasks_rs::specs` value into a vta-sdk API must move its
  import to `vta_sdk::specs` (a find-and-replace).

  CLAUDE.md's rule now points at the generated crates and says how to pin a
  version; the SPEC FAMILIES notes in Cargo.toml are replaced.



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.10.0...vta-external-v0.11.0) — 2026-10-28


### Added

- **external**: Serve and send only the current external/* versions ([#2311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2311))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and withdraws each about 90 days later. Every current `external/*` version is already in 0.35, so the VTA serves it now and stops serving the old one, and every client in the workspace sends it.

  Served now (the old versions are refused `unsupportedVersion`/`unsupportedType`):

  - `external/accounts/{list,get,create,update,bindings/grant,bindings/revoke,probe,keys/rotate,suspend,resume,archive,restore}` 0.2 (from 0.1). `secret/set`, `setup` and `delete` stay at 0.1, their current version.
  - `external/credentials/issue` 0.3 only (0.1 and 0.2 are no longer served).

  On the wire:

  - An account's `lastProbe` (`AccountProbeReport`, `external/_shared/0.2`) names when the probe ran `probedAt`, not `at`. A report stored by an earlier VTA is answered under the new name; nothing is rewritten.
  - Issuance is 0.3's: a `scope` for every brokered model but `s3-static-presign`, which takes a `presign` batch of at most 64 operations (a 65th is `malformedRequest`); a batch whose sealed answer would not fit is `responseTooLarge` and costs none of the binding's rate. 0.1's single, unbound presigned request is gone with it.

  Clients move with it:

  - `vta-sdk`: `TASK_EXTERNAL_ACCOUNTS_*_0_1` become `_0_2`; `TASK_EXTERNAL_CREDENTIALS_ISSUE_0_1`/`_0_2` are removed. `VtaClient::external_credentials_issue` sends 0.3 (it took the 0.1 payload); `external_credentials_issue_v2`/`_v3` are removed, and `external_credentials_issue_presign` no longer falls back to 0.2.
  - `vta-external`: `batch::PresignBatch`/`PresignRequest` are 0.3's types and `MAX_OPERATIONS` is 64; `MAX_OPERATIONS_0_3` is removed.
  - `pnm external issue` drops `--object-key` (0.3's `scope` takes none; an `s3-static-presign` account is asked with `--presign`).
  - The VTC (`auth: vta-account` storage) asks its VTA only at 0.3: the account check is a one-`get` batch on the canary, reads and deletes are batches of one, and a write the VTC makes itself is presigned as a `put` bound to its length and SHA-256 (`PresignedBlobs::put` hashes the staged file whenever its presigner `presigns_ops`). It no longer falls back to 0.2 for a VTA without 0.3.



### Build & CI

- **deps**: Compile only the trust-tasks-rs spec families each crate uses ([#2326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2326))

The workspace `trust-tasks-rs` entry enabled `all-specs`, so every crate that
  depends on it, and every consumer of a published VTI crate, compiled all 34
  generated spec families (~70 MB of Rust, 14 GB peak rustc RSS). The workspace
  entry now enables `validate` only, and each crate lists the families it names:
  a `trust_tasks_rs::specs::<family>` path, or a Type URI it sends, serves or
  looks up in `schema_index`.

  The workspace union is 29 families. The five dropped (chat, process-attestation,
  sync, vrc, webvh) appear nowhere in VTI: no path, no Type URI, no handler. A
  received document of one of those types was already refused as unsupported;
  it is now dispatched to that refusal without a schema check first.

  What shrinks: `vti-rooms-wasm` compiles `rooms` alone (trust-tasks-rs dev
  build 14.2 GB / 174 s -> 1.5 GB / 7 s). Everything that depends on vta-sdk
  still needs 23-29 families, so the workspace, service and mobile builds are
  roughly unchanged (mobile `check` 12.9 -> 11.1 GB); the swap safety nets stay.



### Chore

- **deps**: Trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48 ([#2319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2319))

One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.9.0...vta-external-v0.10.0) — 2026-10-27


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.8.0...vta-external-v0.9.0) — 2026-10-26


### Added

- Growth types in published crates are #[non_exhaustive] ([#2196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2196))

A new variant on a public enum, or a new field on a public struct a consumer
  can build with a literal, is a breaking change in a published crate. It kept
  happening on types that were always going to grow (#1231, #1234, #1244, #1247,
  #1250); #1262 fixed it for Capability and AuditEvent only.

  This marks the rest once. 143 enums are marked: every error and refusal enum
  (VtaError, AppError, ...) and the growth vocabularies (kinds, statuses,
  reasons, codes, transports, SealedPayloadV1). 32 structs are marked: config
  and response bags that no caller builds with a literal. Adding the attribute
  is itself breaking, once. After it, additions to these types are minor
  changes.

  Left exhaustive on purpose, and pinned that way by the census:
  VerifiedAssertion, AssertionProof, ActScope, ApproveScope, ContextDirection,
  SigningDomain, TokenStatus and Role. For each of these, every arm must be
  considered, and a downstream wildcard would be the bug.

  Every downstream match in the workspace gets a `_ =>` arm that takes the most
  restrictive or most generic reading: an internal error, a hidden or refused
  entry, a stale attribute. None is unreachable!().

  vta-sdk/tests/non_exhaustive_census.rs fails on a public enum in a published
  library crate whose name ends in Error, Refusal, Violation, Kind, Event,
  Status, Capability, Reason or Code and that is not #[non_exhaustive], unless
  it is listed as deliberately exhaustive with a reason. It also fails when a
  listed enum gains the attribute or disappears.



## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.7.0...vta-external-v0.8.0) — 2026-10-18


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.6.0...vta-external-v0.7.0) — 2026-10-18


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.5.0...vta-external-v0.6.0) — 2026-10-16


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.4.0...vta-external-v0.5.0) — 2026-10-15


### Added

- **vta**: External/credentials/issue 0.3 — responseTooLarge, sized before the rate, and the VTC splits ([#2127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2127))

* build(deps): trust-tasks-rs 0.31.8 — external/credentials/issue 0.3 (trust-tasks-tf #781)

- **rooms**: Direct uploads — rooms/blobs 0.2 straight to storage, presigned by the VTA (trust-tasks-tf #775) ([#2121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2121))

* build(deps): trust-tasks-rs 0.31.5 floor — external/credentials/issue 0.2 (trust-tasks-tf #775)

- **rooms**: Rooms/blobs 0.2 — the single-use upload key, and reads straight from storage (trust-tasks-tf #771) ([#2108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2108))

* build(deps): trust-tasks-rs 0.31.4 floor — rooms/blobs 0.2 and rooms/keys/act (trust-tasks-tf #771)



### Fixed

- **vta-external**: Probe honours VTA_ALLOW_PRIVATE_ENDPOINTS, lifecycle rule per bound prefix ([#2124](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2124))

* fix(vta-external): probe honours VTA_ALLOW_PRIVATE_ENDPOINTS; lifecycle rule per bound prefix



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.3.0...vta-external-v0.4.0) — 2026-10-13


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.2.0...vta-external-v0.3.0) — 2026-10-12


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-external-v0.1.0...vta-external-v0.2.0) — 2026-10-11


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-external-v0.1.0) — 2026-10-11


### Added

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.


