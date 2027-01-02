# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.74.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.74.0...vta-sweepers-v0.74.1) — 2027-01-02


## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.73.0...vta-sweepers-v0.74.0) — 2027-01-02


### Fixed

- Refuse a setup key without a claim window, and restore or delete a suspended entry ([#3631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3631))

* fix: tell the operator to grant a new setup key, not the deleted one

  A DID whose entry was deleted cannot be granted again in the same scope
  (VTI-ACL-086). Three refusals during setup still advised `pnm acl delete`
  followed by `pnm acl create` for the same DID, which is refused. They now
  say to start the setup again with a new key and grant that one. A context
  reprovision to a request key that already has an entry no longer offers to
  reuse that key either.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.72.0...vta-sweepers-v0.73.0) — 2026-12-31


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.71.0...vta-sweepers-v0.72.0) — 2026-12-30


## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.69.0...vta-sweepers-v0.71.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.68.0...vta-sweepers-v0.69.0) — 2026-12-27


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.67.0...vta-sweepers-v0.68.0) — 2026-12-26


### Added

- **acl**: A context's creator record is a dependant of its creating entry (VTI-CTX-029, VTI-ACL-074 – 079) ([#3518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3518))

A context created under `context-create` now records its creator by entry
  id, in the ACL keyspace (`acl-ctx-creator:<context>`, `vti_common::acl::
  CreatorRecord`), bound to the context's base path. Kept beside the entries,
  it is transferred or suspended in the same batch that removes its creator
  (VTI-ACL-075), with its departure event (VTI-ACL-079).

  - The creator check (`is_provisioner_of`) asks for the caller's stored entry
    by entry id, an unsuspended record bound to the context as stored, and a
    standing entry that still holds `context-create`. A rotation keeps the
    creator; a re-enrolled subject is not it; a departed creator is the creator
    of nothing even before its record is rewritten.
  - A departure lists the record as a `creatorRecord` dependant, transfers it
    to an adopter whose act scope covers the context's parent
    (`could_adopt_creator_record`), and suspends it otherwise.
  - `acl/suspended/list/0.1` discloses a suspended record to administrators
    covering the context; `acl/suspended/re-establish/0.1` re-establishes it;
    the sweep withdraws it after the review period.
  - Creation claims the context row, then writes the record bound to the
    creator's row as read; deletion removes the record, then the context. A
    gap between the two writes leaves a context with no creator, never a
    creator who should not be one.
  - Legacy `ctx_provisioner:` rows (creator by DID) are migrated at boot:
    bound to the entry under that DID only where it existed before the
    context, recorded suspended otherwise. Until migrated they confer nothing.
    `store_new_provisioned_context` and `context_provisioner` are deprecated.

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.66.0...vta-sweepers-v0.67.0) — 2026-12-23


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.65.0...vta-sweepers-v0.66.0) — 2026-12-20


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.63.0...vta-sweepers-v0.65.0) — 2026-12-18


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.62.0...vta-sweepers-v0.63.0) — 2026-12-17


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.60.0...vta-sweepers-v0.62.0) — 2026-12-16


## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.58.0...vta-sweepers-v0.60.0) — 2026-12-14


### Changed

- Affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common ([#3282](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3282))

* refactor!: affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common

  Moves the did:webs stack to affinidi-did-webs 0.17 (affinidi-keri 0.11,
  did-scid 0.8, affinidi-did-resolver-cache-sdk 0.11.1) and affinidi-vc 0.4,
  and removes chrono from vta-sdk and vti-common, so a consumer of those two
  (webvh-service, trust-registry) no longer needs the RUSTSEC-2026-0543 ignore
  on VTI's account. Time is std `SystemTime` / `Duration` and the first-party
  `affinidi-time` crate.

  affinidi-tdk stays at 0.55: 0.56 changes only the optional did-webs / did-scid
  dependencies VTI does not enable, and test-mediator 0.62 (a dev-dependency)
  needs ^0.55, so 0.56 would put two affinidi-tdk copies in the graph. VTI takes
  did-webs 0.17 directly; every crate above resolves to one copy, with no new
  cargo-deny skip. deploy/nitro/enclave-proxy moves with it.

  Wire formats are unchanged:
  - Trust Task `issuedAt` / `expiresAt` and every `_secs` stamp keep whole
    seconds with `Z`; serde timestamps keep chrono's form (`Z`, 0/3/6/9
    fractional digits).
  - Audit chain digests, checkpoint signatures, audit storage keys and the
    audit-log `recordedAt` keep chrono's `to_rfc3339` form (`+00:00`), so
    existing chains and checkpoints verify unchanged.
  - Response bodies built with `json!` (chunked backup and HCP transfer,
    room blob targets, website uploads, the MCP bridge's `retryAfter`) write
    RFC 3339, never `SystemTime`'s own serde form.
  - Expiry, freshness and window checks compare instants and refuse on
    overflow (fail closed): card and statement windows, auth retry windows,
    provisioning credential and request validity, the acceptance window,
    presigned-URL reuse, idempotency grace.

  Behaviour changes:
  - Timestamps are parsed as strict RFC 3339: chrono's lenient forms (a space
    for `T`) are refused. An HTTP-date `Retry-After` is read by a std parser
    (IMF-fixdate and `+hhmm` offsets; RFC 850 and asctime forms are refused).
  - A timestamp past year 9999 cannot be written: where a request states one,
    it is refused (`BadIssuedAt`, `Validation`) instead of formatted as
    `+10000-…`.
  - `VtaError::Unavailable` / `RateLimited` and `TaskConsentError::Expired`
    display their instant as RFC 3339 instead of chrono's `… UTC` form.
  - provision/integration refuses a `vcValiditySeconds` that is not positive
    rather than issuing an already-expired credential, and the VTA's
    `--vc-validity-hours` refuses one that is not positive and finite.

  Breaking API changes (vta-sdk, vti-common and the crates on them):
  - Every `chrono::DateTime<Utc>` in a public type, field or signature is
    `std::time::SystemTime`; every `chrono::Duration` is `std::time::Duration`.
    This includes the SDK's wire and client types, `VtaError::Unavailable` /
    `RateLimited` (`retry_after`), `TaskConsentError::Expired`,
    `vetting::card::{MAX_CARD_VALIDITY, CLOCK_SKEW}`,
    `vetting::max_statement_age` / `parse_iso8601_duration`,
    `provision_integration::{DEFAULT_VALIDITY, VtaAuthorizationParams::with_validity}`,
    `ProvisionRequestBuilder::validity`, `BootstrapRequest::sign`,
    `verify_template_bootstrap`, vti-common's `trust_task::ACCEPTANCE_WINDOW`,
    `AcceptanceWindow { max_age, clock_skew, expiry_horizon }`,
    `acceptance::retain_until`, `IdempotencyStore::claim_retained`'s grace,
    `blob_store` presigned requests, the telemetry filter and the backup
    bundle records.
  - `vta_sdk::tt_time`: `to_chrono`, `to_naive_date` and `to_rfc3339_date` are
    gone; `to_timestamp` / `stamp` take `impl Into<SystemTime>`; new
    `rfc3339_secs`, `stamp_secs`, `now_rfc3339_secs`, `rfc3339_offset`,
    `now_rfc3339_offset`, `truncate_to_seconds` and `parse_http_date`.
  - `vti_common::backup_transfer::sweeper::RETENTION_DURATION_HOURS` is `u64`.
  - vta-sdk's `vetting` feature still pulls chrono through dtg-credentials 0.18,
    whose API is chrono's; it is used only at that boundary. vti-common's
    `policy` (regorus) and `blob-s3` / `blob-gcs` (object_store) features pull it
    through those crates.
  - vta-audit, vti-trust-task-server, vti-oob-server, vta-test-support and
    vta-webvh drop chrono too. The other crates keep it internally and convert
    at the SDK boundary.



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-sweepers-v0.57.0...vta-sweepers-v0.58.0) — 2026-12-13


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


