# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.41.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.41.0...vti-specs-v0.41.1) — 2027-01-02


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.40.0...vti-specs-v0.41.0) — 2027-01-02


### Added

- **vta-service**: A list of did:webvh witnesses ([#3679](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3679))


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.39.0...vti-specs-v0.40.0) — 2026-12-31


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.38.0...vti-specs-v0.39.0) — 2026-12-27


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.37.0...vti-specs-v0.38.0) — 2026-12-26


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.36.0...vti-specs-v0.37.0) — 2026-12-23


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.35.0...vti-specs-v0.36.0) — 2026-12-20


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.34.0...vti-specs-v0.35.0) — 2026-12-19


### Fixed

- **vta-sdk**: Require vti-specs-rooms 0.17.1 for rooms/owner/retire ([#3412](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3412))

* fix(vta-sdk): require vti-specs-rooms 0.17.1 for rooms/owner/retire

  The 0.115.1 publish failed its package verify: vta-sdk calls
  rooms/owner/retire/0.1 ([#3406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3406)), new in vti-specs-rooms 0.17.1, but it
  reaches that crate through the published vti-specs 0.34.0, whose `0.17`
  floor resolved 0.17.0 and the build failed. vta-sdk now holds the
  0.17.1 floor directly under specs-rooms, and vti-specs raises its own.



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.33.0...vti-specs-v0.34.0) — 2026-12-18


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.32.0...vti-specs-v0.33.0) — 2026-12-17


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.31.0...vti-specs-v0.32.0) — 2026-12-16


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.30.0...vti-specs-v0.31.0) — 2026-12-15


### Added

- **vta-sdk**: Make the vti-specs spec families optional features ([#3296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3296))

A consumer of any part of vta-sdk compiled all six generated vti-specs
  crates. Those are the largest units in the graph (rustc peaks at about
  8.5 GB on vti-specs-vtc, 6.5 GB on vti-specs-core, 6 GB on vti-specs-vta),
  and trust-registry's CI ran out of memory on 16 GB runners because of it.



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.29.0...vti-specs-v0.30.0) — 2026-12-14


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



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.28.0...vti-specs-v0.29.0) — 2026-12-13


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.27.0...vti-specs-v0.28.0) — 2026-12-12


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.26.0...vti-specs-v0.27.0) — 2026-12-08


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.25.1...vti-specs-v0.26.0) — 2026-12-05


## [0.25.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.25.0...vti-specs-v0.25.1) — 2026-12-04


### Fixed

- **specs**: Require vti-specs-rooms 0.13.1, which the rooms chain 0.3 types first ship in ([#3021](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3021))

vti-specs 0.25 re-exports vti_specs_rooms::rooms, and vta-sdk 0.102 names rooms::keys::chain::v0_3 through it; vti-rooms names rooms::epoch::chain::v0_3 directly. Both modules first shipped in vti-specs-rooms 0.13.1 ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994)), but both crates required ^0.13, so a lock holding 0.13.0 satisfied the requirement and failed to compile (unresolved import chain::v0_3). Seen adopting vta-sdk 0.102 in the mediator, where the fix was a manual cargo update -p vti-specs-rooms. The workspace lock is already on 0.13.1 and does not change.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.24.0...vti-specs-v0.25.0) — 2026-12-03


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.23.0...vti-specs-v0.24.0) — 2026-12-02


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.22.0...vti-specs-v0.23.0) — 2026-12-02


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.21.0...vti-specs-v0.22.0) — 2026-12-01


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.20.0...vti-specs-v0.21.0) — 2026-12-01


### Added

- **hcp**: Pin the hcp/* 0.1 suite in vti-specs-hcp (A1) ([#2859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2859))

HCP V0 task A1 (docs/05-design-notes/hcp-tasks.md): pins the seven hcp/*
  0.1 tasks V0 speaks in vti-specs-hcp: hcp/grants/{request,revoke,revoked},
  hcp/entries/{query,create}, hcp/audit/read and hcp/disclosures/summary. The
  bundles are as published at trusttasks.org, digests in the lock, and
  trust-tasks-build 0.3.0 generates every one. vti-specs re-exports the family
  as vti_specs::hcp and merges its index; the six generated tables stay
  disjoint.

  Pinned is not served: nothing dispatches an hcp/* task until A8 wires the
  handlers behind the `hcp` feature. The one census that holds every pinned
  request URI, vti-mcp-common's verb classification, gains `revoked`
  (hcp/grants/revoked, a provider's revocation notice) as mutating, beside
  `granted` and `notice`.

  The suite is `draft`, so a version may change in place upstream:
  `trust-tasks -C vti-specs-hcp check` is what says a re-pin still matches.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.19.0...vti-specs-v0.20.0) — 2026-11-28


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.18.0...vti-specs-v0.19.0) — 2026-11-28


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.16.0...vti-specs-v0.18.0) — 2026-11-24


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.15.0...vti-specs-v0.16.0) — 2026-11-18


### Added

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.14.0...vti-specs-v0.15.0) — 2026-11-15


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.13.0...vti-specs-v0.14.0) — 2026-11-14


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.12.0...vti-specs-v0.13.0) — 2026-11-12


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.11.0...vti-specs-v0.12.0) — 2026-11-10


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.10.0...vti-specs-v0.11.0) — 2026-11-09


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.9.0...vti-specs-v0.10.0) — 2026-11-05


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.8.0...vti-specs-v0.9.0) — 2026-11-05


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.7.0...vti-specs-v0.8.0) — 2026-11-05


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.6.0...vti-specs-v0.7.0) — 2026-11-04


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.5.0...vti-specs-v0.6.0) — 2026-11-04


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.4.1...vti-specs-v0.5.0) — 2026-11-04


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.4.0...vti-specs-v0.4.1) — 2026-11-03


### Added

- **vti-specs-vtn**: Generated vtn/* 0.1 wire types, re-exported as vti_specs::vtn ([#2412](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2412))

The Verifiable Trust Network's own Trust Tasks (trustoverip/dtgwg-trust-tasks-tf#1020),
  pinned in a fifth generated crate so vti-vtn and vtn-service can depend on it alone.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.3.0...vti-specs-v0.4.0) — 2026-11-03


### Added

- **notifications**: Notify/relay, the VTA's held notifications and the election notice (VTI-NTF-001 – 063) ([#2397](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2397))

* feat(notifications)!: notifications/notify + relay, the VTA's held notifications, and the election notice to a member party (VTI-NTF-001 – 063)

  Implements the Notifications chapter of the VTI specification
  (dtgwg-vti-spec #91, VTI-NTF-001 – 063, Appendix G `election`) over the
  tasks pinned from dtgwg-trust-tasks-tf #1012: notifications/notify/0.1 and
  notifications/relay/0.1 (vti-specs-core), vta/notifications/{list,show,
  dismiss}/0.1 (vti-specs-vta).

  - vta-sdk: `notifications::verify_delivery` -> `VerifiedDelivery`, the one
    way to a notification's members: every layer's type and pinned schema,
    each proof over the JSON as received as its own issuer, each forwarded
    document addressed to the relay carrying it, at most four relays,
    `relayable` honoured (VTI-NTF-042). TASK_* constants, retry_safety
    (notify/relay/dismiss RetrySafe, list/show ReadOnly), typed and `_json`
    client methods for list/show/dismiss.
  - VTA: notify/relay are counterparty tasks (zero-authority claim for a
    sender the ACL does not know); the stated acceptance policy
    (`[notifications]`: an ACL entry, an issuer of a membership credential or
    a party of a relationship credential held in the context, `accept_from`,
    `accept_any`) counts the delivering relayer, never the originator
    (VTI-NTF-030/031); one record per (addressee, originator, notificationId),
    higher revision replaces, dismissal kept (VTI-NTF-022); the same receipt
    whatever was done (VTI-NTF-023); bounds per originator and deliverer
    (VTI-NTF-033); held per context in the new `notifications` keyspace
    (backed up), listed/read/dismissed only with standing there
    (VTI-NTF-050 – 052); lapsed records swept after `retain_lapsed_days`.
  - VTC as originator: an election under a credential roll naming a member
    party is notified to that party once registered and withdrawn (higher
    revision) if cancelled or closed before voting closes (VTI-NTF-060/061);
    the notice is recorded before it is sent and queued on the durable member
    push by the election sweeper, its one sender.
  - VTC as recipient and relayer: notify/relay on the open door, verified and
    held by its stated policy in its own `notifications` keyspace (backed up);
    a relay engine that refuses a decision which has not acknowledged what
    the relay discloses (VTI-NTF-046), relays the document exactly as
    received to every member, keeps whom it relayed to until the period ends
    (30 days without one) and relays every later revision, withdrawals
    included, to them (VTI-NTF-044). No remote surface for the relay decision
    yet: the specification defines no administrator task for it.
  - pnm: `pnm notifications list|show|dismiss`.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.2.0...vti-specs-v0.3.0) — 2026-11-02


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-v0.1.0...vti-specs-v0.2.0) — 2026-10-30


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-v0.1.0) — 2026-10-30


### Added

- **specs**: Generate the Trust Task wire types VTI pins, with trust-tasks-build ([#2340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2340))

* feat(specs): generate the Trust Task wire types VTI pins, with trust-tasks-build

  trust-tasks-rs 0.36 deprecates every prebuilt trust_tasks_rs::specs module.
  Five new crates generate the versions VTI uses instead:

  - vti-specs-rooms, vti-specs-vta, vti-specs-vtc, vti-specs-core: each
    build.rs runs trust-tasks-build (.index(true)) over its own
    trust-tasks.lock and vendored bundles. Each version is pinned in exactly
    one crate, so a type is the same type across the workspace. rooms stands
    alone so vti-rooms-wasm compiles nothing else.
  - vti-specs: re-exports every family at its trust_tasks_rs::specs path and
    merges the four Type URI indexes (type_index::lookup) into a drop-in
    schema_index, plus is_pinned. Framework specs fall through to
    trust_tasks_rs::schema_index.
  - vta-sdk re-exports it as vta_sdk::specs.

  664 versions are pinned: every version module the workspace names, plus the
  Type URIs it sends or serves as strings (registry/*, did-management/*,
  push/provision, ...).

  spec_pin_census in vta-service and vtc-service fails on a dispatched,
  served, sent or TASK_* Type URI no crate pins: an unpinned URI answers None
  from the index, and the gates that read None as nothing to check fail open.

  Nothing moves to the new crates yet; the import rewrite follows.


