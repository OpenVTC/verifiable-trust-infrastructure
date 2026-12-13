# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.57.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.57.0...vta-sweepers-v0.57.1) — 2026-12-13


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.55.0...vta-sweepers-v0.57.0) — 2026-12-08


### Fixed

- **acl**: Read-modify-write of an ACL entry is conditional ([#3144](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3144))

* fix(acl): read-modify-write of an ACL entry is conditional

  Every writer that read an ACL entry, changed it and stored it back did so
  with an unconditional store. A device heartbeat (or register, disable,
  wipe, set-wake) that read the entry just before an administrator narrowed
  it - a room end time, a leaf-lifetime cap, a scope change, an expiry -
  wrote the older entry back, and the narrowing was silently lost after the
  administrator had been told it succeeded.

  vti-common gains a compare-and-set on the bytes read:
  replace_acl_entry_if_unchanged, delete_acl_entry_if_unchanged and
  modify_acl_entry, which re-reads and re-applies the caller's change up to
  ACL_ENTRY_WRITE_ATTEMPTS times and returns Conflict, with nothing written,
  when every attempt loses. The existing update_acl_entry_versioned was not
  enough: it compares the version, and most writers do not move it.



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.54.0...vta-sweepers-v0.55.0) — 2026-12-06


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.53.0...vta-sweepers-v0.54.0) — 2026-12-06


### Added

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.52.0...vta-sweepers-v0.53.0) — 2026-12-05


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.50.0...vta-sweepers-v0.52.0) — 2026-12-03


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.49.0...vta-sweepers-v0.50.0) — 2026-12-02


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.46.0...vta-sweepers-v0.49.0) — 2026-12-01


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.44.0...vta-sweepers-v0.46.0) — 2026-11-28


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.43.0...vta-sweepers-v0.44.0) — 2026-11-27


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.40.0...vta-sweepers-v0.43.0) — 2026-11-24


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.38.0...vta-sweepers-v0.40.0) — 2026-11-15


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.37.0...vta-sweepers-v0.38.0) — 2026-11-14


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



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.36.0...vta-sweepers-v0.37.0) — 2026-11-12


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.35.0...vta-sweepers-v0.36.0) — 2026-11-10


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.34.0...vta-sweepers-v0.35.0) — 2026-11-09


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.33.0...vta-sweepers-v0.34.0) — 2026-11-05


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.32.0...vta-sweepers-v0.33.0) — 2026-11-05


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.29.0...vta-sweepers-v0.32.0) — 2026-11-04


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.28.0...vta-sweepers-v0.29.0) — 2026-11-04


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.27.0...vta-sweepers-v0.28.0) — 2026-11-03


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.26.0...vta-sweepers-v0.27.0) — 2026-11-03


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.25.0...vta-sweepers-v0.26.0) — 2026-11-02


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.23.0...vta-sweepers-v0.25.0) — 2026-10-30


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.22.0...vta-sweepers-v0.23.0) — 2026-10-28


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.21.0...vta-sweepers-v0.22.0) — 2026-10-27


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.20.0...vta-sweepers-v0.21.0) — 2026-10-26


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.18.0...vta-sweepers-v0.20.0) — 2026-10-18


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.17.0...vta-sweepers-v0.18.0) — 2026-10-16


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.16.0...vta-sweepers-v0.17.0) — 2026-10-15


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.15.0...vta-sweepers-v0.16.0) — 2026-10-13


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.12.0...vta-sweepers-v0.15.0) — 2026-10-11


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.11.0...vta-sweepers-v0.12.0) — 2026-10-06


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.10.0...vta-sweepers-v0.11.0) — 2026-10-06


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.9.0...vta-sweepers-v0.10.0) — 2026-10-05


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.8.0...vta-sweepers-v0.9.0) — 2026-10-04


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.7.0...vta-sweepers-v0.8.0) — 2026-10-02


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.6.0...vta-sweepers-v0.7.0) — 2026-10-02


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.5.0...vta-sweepers-v0.6.0) — 2026-10-01


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.4.0...vta-sweepers-v0.5.0) — 2026-10-01


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.17...vta-sweepers-v0.4.0) — 2026-09-30


## [0.3.17](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.16...vta-sweepers-v0.3.17) — 2026-09-30


## [0.3.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.15...vta-sweepers-v0.3.16) — 2026-09-27


## [0.3.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.14...vta-sweepers-v0.3.15) — 2026-09-26


## [0.3.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.13...vta-sweepers-v0.3.14) — 2026-09-26


## [0.3.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.12...vta-sweepers-v0.3.13) — 2026-09-24


## [0.3.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.11...vta-sweepers-v0.3.12) — 2026-09-23


## [0.3.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.10...vta-sweepers-v0.3.11) — 2026-09-22


## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.9...vta-sweepers-v0.3.10) — 2026-09-22


## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.8...vta-sweepers-v0.3.9) — 2026-09-21


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.7...vta-sweepers-v0.3.8) — 2026-09-20


## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.6...vta-sweepers-v0.3.7) — 2026-09-17


## [0.3.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.5...vta-sweepers-v0.3.6) — 2026-09-16


## [0.3.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.4...vta-sweepers-v0.3.5) — 2026-09-10


### Changed

- **audit**: One construction point for the audit sink, and the prerequisites for chaining it ([#1412](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1412))

* refactor(audit): build the keyspace audit sink in one place

  The workspace built the same sink over the same keyspace in
  thirty-one places, including three times inside one function
  (run_create_did_webvh, which already had one in scope two hundred
  lines above the other two). Each was somewhere a later change to what
  a VTA's audit writes would have to be found and repeated.

  There is now one constructor, vta_audit::shared_keyspace_sink, and
  every caller goes through it. A server still takes its sink from
  AppState — that path was already correct, and its comment already said
  why. The factory is for the callers with no AppState to take one from:
  offline CLI commands, setup, sweepers and tests.

  No behaviour change. The next change to this subsystem — writing
  chained envelopes rather than flat rows — is now one edit instead of a
  search.



## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.3...vta-sweepers-v0.3.4) — 2026-09-07


## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.2...vta-sweepers-v0.3.3) — 2026-09-07


## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.1...vta-sweepers-v0.3.2) — 2026-08-29


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.3.0...vta-sweepers-v0.3.1) — 2026-08-28


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.2.0...vta-sweepers-v0.3.0) — 2026-08-26


### Added

- **audit**: Make the audit destination a deployment choice, not a protocol one ([#1049](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1049))

`AuditLogEntry` is `{id, timestamp, action, actor, resource, outcome, channel,
  contextId, detail}` — no signature, no hash chain. The log corroborates what
  happened; it cannot prove it, and a compromised VTA can rewrite its own history.
  The canonical `AuditEnvelope` already names the members that would change that
  (`prevHash`, `entryHash`, `schemaVersion`) and records why this maintainer omits
  them: its log is flat and unchained.

  This does not add tamper-evidence, deliberately. It adds the seam, so an
  operator who needs a stronger guarantee implements one — an append-only file, a
  transparency log, a blockchain anchor, a hash chain filling in those three
  members — without the VTA committing to any scheme. Closes #1031.

  ## The shape



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.1.4...vta-sweepers-v0.2.0) — 2026-08-20


### Added

- **vta**: Dedup keyed Trust Tasks on an idempotency key ([#1011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1011))

A client that retries a timed-out request is doing the right thing. The
  dangerous case is the one where the VTA processed it and only the reply
  was lost, because the retry then produces a second durable effect —
  `webvh/dids/create` being the sharp example, where auto-assigned paths
  mean the retry mints a *different* DID and the first stays published
  with nobody holding a reference to it.

  The existing `trust_tasks::replay` layer cannot catch that. It keys on
  `(actor, envelope-id)` and every SDK path mints a fresh `urn:uuid:` per
  attempt, so a genuine retry sails past it. Its own module docs name this
  work as the deliberate follow-up.

  ## Built on the store that was already here



## [0.1.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.1.3...vta-sweepers-v0.1.4) — 2026-08-18


## [0.1.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.1.2...vta-sweepers-v0.1.3) — 2026-08-17


## [0.1.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.1.1...vta-sweepers-v0.1.2) — 2026-08-16


## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.1.0...vta-sweepers-v0.1.1) — 2026-08-13


### Added

- **release**: Publish vta-service and its closure again ([#962](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/962))

* feat(release): publish vta-service and its closure again

  #938 unpublished `vta-service` and the twelve subsystem crates behind it,
  on the finding that nothing external depended on them. The audit read
  normal dependencies. `openvtc-core` depends on `vta-service` as a
  **dev-dependency**, for `test_support::MockVta` — an in-process VTA its
  end-to-end tests run against. That harness boots the real service, so no
  client crate can stand in for it.

  Unpublishing did not merely freeze the crate. It broke it.

  `vti-common` re-exports `vta_sdk::acl::{ActScope, ApproveScope,
  ContextDirection}` as its own public API, so **a re-export makes the
  re-exported crate's version part of your public API**: any graph
  combining `vti-common` with another `vta-sdk` consumer must resolve one
  `vta-sdk`. The frozen `vta-service` 0.14.37 asks for `vta-sdk ^0.21`
  while `vti-common` has moved to `^0.23`. A downstream `cargo update`
  resolves both and `vta-service` fails to compile with

    expected `vti_common::acl::ApproveScope`,
       found `vta_sdk::acl::ApproveScope`

  at ten call sites — which is how this surfaced, in openvtc #213. Nothing
  downstream can fix that; only a release that moves the requirements
  together can.

  So the thirteen manifests go back to the workspace default. The cost is
  the closure — twelve subsystem crates return to crates.io, which is
  exactly what #938 set out to stop. Taken deliberately over the
  alternatives: yanking the published copies breaks OpenVTC's tests with no
  replacement, and leaving them up ships a crate on the registry that
  cannot be built.

  **On release ordering.** `cargo publish --dry-run -p vta-service` fails
  today, and will until the closure is on the registry: packaging strips
  path deps, so `vta-keys = "0.2"` resolves the *published* 0.2.1, which
  still asks for `vta-sdk ^0.21` — two nodes, same error. That resolves
  itself in the release, which publishes in dependency order: every
  subsystem crate in this workspace already requires `vta-sdk = "0.23"`, so
  once they upload, `vta-service` verifies against them. Crates whose
  dependencies are all published already dry-run clean (verified on
  `vta-keyspaces` and `vta-config`).

  Docs updated to match: CLAUDE.md, RELEASING.md and the release-plz.toml
  header all said 7-of-21. They now say 20-of-26, name the six that stay
  internal, and record the rule the audit missed — check dev-dependencies,
  in sibling repos, before unpublishing anything.



### Build & CI

- **release**: Adopt release-plz, publish 7 crates instead of 21 ([#938](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/938))

Merging and releasing were the same act. publish.yml fired on every push to
  main and shipped whatever versions were newly present, and a CI guard required
  the version bump to live in the feature PR — so every PR was a release
  decision, taken by whoever opened it, days before it merged. Two open PRs
  touching one crate wrote the same number into the same line of the same
  Cargo.toml, and the second to merge had to rebase, renumber, and fix a
  changelog entry that had gone stale. #932/#936/#937 hit it three times in one
  afternoon.


