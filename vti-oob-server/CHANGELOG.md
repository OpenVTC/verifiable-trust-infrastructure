# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.33.0...vti-oob-server-v0.34.0) — 2026-12-18


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.31.0...vti-oob-server-v0.33.0) — 2026-12-17


### Added

- **vta-sdk**: Verify Trust Task proof sets, all or nothing (trust-tasks-rs 0.47, messaging-sdk 0.57) ([#3377](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3377))

* chore(deps): trust-tasks-rs 0.47 / trust-tasks-proof 0.49 and did-common 0.6.6

  TrustTask.proof is now a ProofOrSet (framework SPEC §4.7.4). Signers wrap
  their one proof with .into(); the messaging/account/update document is
  built as JSON, since its payload type is the messaging SDK's and is
  generated for that SDK's own trust-tasks-rs.

  affinidi-did-common 0.6.6 brings posture::crypto_posture, which the
  proof-set verifier reads.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.30.0...vti-oob-server-v0.31.0) — 2026-12-16


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.29.0...vti-oob-server-v0.30.0) — 2026-12-15


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.28.0...vti-oob-server-v0.29.0) — 2026-12-14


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



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.27.0...vti-oob-server-v0.28.0) — 2026-12-13


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.26.0...vti-oob-server-v0.27.0) — 2026-12-12


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.25.0...vti-oob-server-v0.26.0) — 2026-12-08


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.24.0...vti-oob-server-v0.25.0) — 2026-12-06


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.23.0...vti-oob-server-v0.24.0) — 2026-12-05


### Added

- **specs**: Pin the latest trust task versions ([#3024](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3024))

Re-resolve every pin against https://trusttasks.org and pin the newer
  versions of tasks VTI already speaks.

  - Drafts changed in place, re-pinned: the auth/oob request, claim,
    identify, prove, respond, grant and redeem versions served now,
    auth/step-up/approve-request 0.5, push/register 0.2, rooms/keys/list
    0.2 and rooms/records/put 0.1-0.5 (deprecation notes only), and
    rooms/{epoch,keys}/chain 0.3, whose EpochFloorAuthority text adds the
    notAhead check and states that its recipient and age are not checked.
    The key holder already does all three (room_group::verify_floor_authority).
  - Newly pinned beside the versions served: auth/oob claim 0.3, grant 0.4,
    identify 0.2, prove 0.4, redeem 0.3, request 0.3 and respond 0.4 (device
    enrolment, 4-digit match numbers); auth/step-up/approve-request 0.6;
    push/register 0.3 (selfControl); rooms/records/put 0.6 (2 MiB request
    documents); vta/did-templates/{create,get,list,update} 3.2 (keyRoles,
    schemaVersion 3). None is served or sent yet; the versions still
    served carry allow(deprecated) with the reason.
  - vta-sdk: room_list asks rooms/keys/list 0.3, falling back to 0.2 at a
    VTA without it, and answers the 0.3 response (readMarker under
    includePersonal).
  - vti-rooms holds an open record's members to put 0.6's schema, whose
    members are 0.5's.

  Not pinned: vta/webvh/dids/rotate-keys 2.0 and update 2.1, retired in the
  registry in favour of vta/dids/keys/rotate and vta/dids/update.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.21.0...vti-oob-server-v0.23.0) — 2026-12-03


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.20.0...vti-oob-server-v0.21.0) — 2026-12-02


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.18.0...vti-oob-server-v0.20.0) — 2026-12-01


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.17.0...vti-oob-server-v0.18.0) — 2026-12-01


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.16.0...vti-oob-server-v0.17.0) — 2026-11-28


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.12.0...vti-oob-server-v0.16.0) — 2026-11-24


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.10.0...vti-oob-server-v0.12.0) — 2026-11-15


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.9.0...vti-oob-server-v0.10.0) — 2026-11-14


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.8.0...vti-oob-server-v0.9.0) — 2026-11-12


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.7.0...vti-oob-server-v0.8.0) — 2026-11-10


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.6.0...vti-oob-server-v0.7.0) — 2026-11-09


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.1.0...vti-oob-server-v0.6.0) — 2026-11-04


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-oob-server-v0.1.0) — 2026-11-04


### Changed

- **vtc-service**: Wallet sign-in (auth/oob/*) as the vti-oob-server crate ([#2425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2425))

* refactor(vtc-service): wallet sign-in (auth/oob/*) as the vti-oob-server crate

  The auth/oob key-grant flow (a wallet approving a browser's key K_b)
  moves out of vtc-service into a new workspace crate, so the VTN service
  can serve the same flow instead of a copy.

  The crate owns the request store and compare-and-set, the claim and
  decision clocks, the redeem long poll and its caps, the did:key precheck
  (T21), the carried-document checks (T7, T15) and the check order of
  request, claim, prove, respond, redeem and cancel. A host implements
  OobHost: records keyspace, DID, origin and name, step signer,
  carried-proof verifiers, accepted-id record, a per-audience gate at three
  fixed points, signingScope, audit, and redeem's completion. Audiences
  are the host's associated type, and the default is never stored or
  signed, so VTC rows and signatures are byte for byte unchanged. The
  generic half of delegated signing (scope match, exclusions, record,
  armed over the host's row and liveness) moves too.

  vtc-service keeps SessionAudience, the member and admin gates,
  PORTAL_SIGNING_SCOPE, the audit events, session and cookie minting, its
  delegation row, the session liveness check, and the DID-document checks.
  Behaviour is unchanged. Every existing test passes unmodified.


