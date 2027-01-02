# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.78.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.78.0...vta-tee-v0.78.1) — 2027-01-02


## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.77.0...vta-tee-v0.78.0) — 2027-01-02


## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.76.0...vta-tee-v0.77.0) — 2026-12-31


## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.75.0...vta-tee-v0.76.0) — 2026-12-30


## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.73.0...vta-tee-v0.75.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.72.0...vta-tee-v0.73.0) — 2026-12-27


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.71.0...vta-tee-v0.72.0) — 2026-12-26


### Added

- **acl**: Replace the withdrawn hand-off with claimBy bootstrap entries (VTI-ACL-004/053/059, CLT-014/029) ([#3503](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3503))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



### Fixed

- **vta**: Harden ACL bootstrap, step-up writes and auth challenges (VTI-ACL-059, ACL-053, SES-005/007, AUD-001, LNK-145) ([#3499](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3499))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.70.0...vta-tee-v0.71.0) — 2026-12-23


## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.69.0...vta-tee-v0.70.0) — 2026-12-20


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.67.0...vta-tee-v0.69.0) — 2026-12-18


### Fixed

- **vta-service**: Provisioning and TEE first-boot review follow-ups ([#3393](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3393))

Review follow-ups to #3388 and #3385.

  - The key-role creation lock is keyed by holder and context (the scope a
    creation plan supersedes within), not process-wide, so a slow hosting
    service stalls only that holder's provisionings into that context.
  - A hosted slot reads as absent only when did/info names no head and both
    the host's log URL and the DID's own resolution URL (didwebvh-rs's
    derivation, webvh_host::did_log_url) answer 404.
  - A hand-off rollover whose marker or granter bound has expired is
    terminal: one security_alert naming the fix, one acl.handoff failure
    audit row, row dropped. The rollover: row is bound to the marker it was
    checked against, so it never exercises a later re-grant of the same
    holder DID.
  - SlotEvidence, CreationVerdict, SlotReading and ServedLog are
    #[non_exhaustive] (none released yet).
  - vta_tee::did_autogen maps the context DID through log_did_for before
    reading the own-raise marker, so an interrupted level-2 first boot
    presented as did:scid is not re-minted at level 1; an unmapped did:scid
    is refused. A level-1 re-mint revokes the interrupted attempt's key
    records once the new identity is recorded.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.66.0...vta-tee-v0.67.0) — 2026-12-17


### Fixed

- **vta-tee**: Refuse a level-1 mint over an interrupted level-2 first boot; state the level-2 grant's risk ([#3385](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3385))

Follow-up to #3382's review.

  - vta_tee::did_autogen's level-1 path refuses (security_alert) only when
    the vta context's DID carries the own-raise marker, read through
    vta_webvh::webvh_store::own_raised: an interrupted level-2 first boot
    is never re-minted at level 1, and is adopted at level 2. An interrupted
    level-1 first boot (no marker) mints again with a plain warning; nothing
    is published before tee:vta_did commits. tee:vta_did and the KEYS copy
    of tee:did_log are written in one batch (the context lives in another
    keyspace, so it is written first, as commented). vta-tee now depends on
    vta-webvh (layer 4); the crate map and the keyspace owner census are
    updated.
  - The printed level-2 provisioning grant stays a full super-admin
    (`pnm acl create --did <did> --role admin --expires 1h --handoff`):
    the hand-off successor is capped at the setup key's capabilities
    (VTI-ACL-055), so narrowing it would starve the integration's long-term
    admin, and super-admin authority is role plus scope, not capabilities.
    Every place that prints it now adds a one-line risk note
    (vta_sdk::provision_client::grant::SUPER_ADMIN_GRANT_RISK).
  - A vta-service test pins provisioning_refusal's text to the SDK's
    is_attestation_refusal recogniser.
  - The SDK's delete-then-create fix names its scope ("for a setup DID
    scoped to one context"), and vtc setup says first, at level 2, that the
    VTC does not support a level-2 VTA yet and recommends a level-1 VTA.



## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.64.0...vta-tee-v0.66.0) — 2026-12-16


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.63.0...vta-tee-v0.64.0) — 2026-12-15


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.62.0...vta-tee-v0.63.0) — 2026-12-14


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



## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.61.0...vta-tee-v0.62.0) — 2026-12-13


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.60.0...vta-tee-v0.61.0) — 2026-12-12


### Fixed

- **vta-tee**: Keep the enclave clock on the hypervisor's time ([#3215](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3215))

* feat(tee): keep the enclave clock on the hypervisor's time

  A Nitro enclave's clock is set once, when the enclave starts, and then
  runs free: it has no network and no time service. The VTA stamps and
  checks every timestamp from that clock, so a long-running enclave ends up
  producing times its peers refuse, starting with a did:webvh log entry
  whose versionTime is in the future.

  Every attestation document from /dev/nsm carries a millisecond timestamp
  written by the hypervisor, which the parent instance cannot set. The new
  vta_tee::clock_sync samples it (three requests, tightest round trip),
  steps the clock once at boot when it is more than 100 ms off, and then
  feeds the kernel's phase-locked loop every 60 s, which also learns the
  drift rate. Later steps happen only above 500 ms. Only the wall clock
  moves; monotonic timers never jump.

  It does nothing outside an enclave, never fails the boot, and stops with
  one warning when the process may not set the clock.

  Proof of concept: compiled and unit-tested, not yet run in an enclave.
  The method follows nitro-timesync (MIT OR Apache-2.0).



### Security

- **vta-sdk**: Key records carry the purpose the VTA minted them for (VTI-KEY-021) ([#3205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3205))

A KeyRecord said how a key was made and where it lives, never what it is
  for, so the VTA could not tell a DID's verification-method key from a
  free-standing admin credential ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198)). VTI-KEY-021: "A key authorized for
  one purpose MUST NOT be used for another."

  KeyRecord gains `purpose: Option<KeyPurpose>` (didVerificationMethod,
  didUpdate, adminCredential, didKeyIdentity, freeStanding), set by the VTA on
  the path that creates the key and never taken from a caller:
  `save_key_record` and `derive_and_store_did_key` / `KeyEngine::did_key` take
  the purpose; keys/create and keys/import write freeStanding; DID mints and
  updates write didVerificationMethod, pre-rotation and next keys didUpdate;
  provision-integration's admin mint writes adminCredential and its
  integration did:key didKeyIdentity; a committed did:webs next key becomes a
  verification method.

  Storage only: the keys/_shared KeyRecord has no such member
  (additionalProperties: false), so wire_record strips it beside
  owner_handle. It survives keys/rename, which a DID URL id does not.

  Records written before this are backfilled at boot from the id the VTA
  stored them under (a DID URL other than a did:key's own is that DID's key:
  keys/create, import and rename refuse such ids); `effective_purpose` reads
  the same inference until then. A did:key:<mb>#<mb> record stays unmarked.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.59.0...vta-tee-v0.60.0) — 2026-12-08


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.58.0...vta-tee-v0.59.0) — 2026-12-06


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.57.0...vta-tee-v0.58.0) — 2026-12-06


### Added

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.56.0...vta-tee-v0.57.0) — 2026-12-05


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.55.0...vta-tee-v0.56.0) — 2026-12-04


### Build & CI

- **deps**: Re-enable the mediator-backed harnesses on mediator 0.60 ([#3014](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3014))

* build(deps): re-enable the mediator-backed harnesses on mediator 0.60

  affinidi-messaging-mediator 0.60.0 is the first release on the TDK 0.53
  generation (on vta-sdk 0.102), which closes the mediator <-> VTI cycle
  #3005 had to break. Everything it switched off under TEMP(tdk-0.53 cycle)
  comes back:

  - affinidi-messaging-test-mediator 0.60 as a workspace dependency, and the
    `transport-harness` features of vta-service, vta-test-support and
    vtc-service, and vta-mcp's `hcp-e2e`;
  - the full tests/e2e suite, room-host's carrier test, and the vtc-service
    join_didcomm, election and vetting tests gated on the harness;
  - `pnm messaging`, on mediator-admin and mediator-tui 0.60;
  - the mediator-backed CI steps and the join_didcomm soak workflow;
  - the `unexpected_cfgs` declarations that only existed for the gates.

  No TEMP(tdk-0.53 cycle) marker is left.



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.54.0...vta-tee-v0.55.0) — 2026-12-03


### Build & CI

- **deps**: Move to the affinidi TDK 0.53 generation ([#3005](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3005))

* build(deps)!: move to the affinidi TDK 0.53 generation

  The workspace moves to the coordinated breaking TDK release that removed
  deprecated and dead API (affinidi-tdk-rs #1204): affinidi-tdk 0.53,
  affinidi-tdk-common 0.9, affinidi-messaging-sdk 0.54,
  affinidi-messaging-didcomm 0.17, affinidi-crypto 0.5, affinidi-did-common 0.6,
  affinidi-secrets-resolver 0.7, affinidi-data-integrity 0.10,
  affinidi-did-resolver-cache-sdk 0.10, affinidi-did-resolver-traits 0.3,
  affinidi-did-webs 0.15, agent-names 0.3, affinidi-oid4vc-core 0.2,
  affinidi-openid4vci 0.3, affinidi-openid4vp 0.2, affinidi-status-list 0.3,
  affinidi-messaging-delivery 0.3.5, affinidi-vc 0.3.4, affinidi-sd-jwt 0.2.3,
  affinidi-mdoc 0.6.4, with trust-tasks-didcomm 0.46, trust-tasks-https 0.45,
  trust-tasks-tsp 0.45, didwebvh-rs 0.8.5 and dtg-credentials 0.17.



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.53.0...vta-tee-v0.54.0) — 2026-12-02


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.51.0...vta-tee-v0.53.0) — 2026-12-01


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.50.0...vta-tee-v0.51.0) — 2026-12-01


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.49.0...vta-tee-v0.50.0) — 2026-11-28


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.48.0...vta-tee-v0.49.0) — 2026-11-28


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.44.0...vta-tee-v0.48.0) — 2026-11-24


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.42.0...vta-tee-v0.44.0) — 2026-11-15


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.41.0...vta-tee-v0.42.0) — 2026-11-14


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



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.40.0...vta-tee-v0.41.0) — 2026-11-12


### Added

- **vta**: A TEE VTA can take a key-role did:webs as its own DID at first boot ([#2696](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2696))

A TEE operator asks for a key-role did:webs as the enclave's identity with
  `[tee.kms.vta_did_webs]` (server_did, domain, optional path / server_id), in an
  image built with vta-enclave's new `webs` feature and `[dids] webs_enabled`.
  Additive: absent, first boot is unchanged; exclusive with `vta_did_template`.

  First boot mints it inside the enclave from the KMS-bootstrapped seed through
  `operations::did_webs::create_own_identity` — the one create `vta setup`'s
  `create_webs` now calls too, on first-boot authority (no claims; refused once
  the VTA has an identity; no transport reaches it) — records it unpublished and
  persists the DID as `tee:vta_did`, so later boots restore it store-first. A
  boot that died before that adopts what it minted. Startup publishes it exactly
  as for a plain VTA (`publish_own_webs_identity`, self-certifying
  `did/register/0.1`). A refused mint is fatal on Nitro: never another
  identifier (VTI-KEY-001, VTI-KEY-009).

  The enclave proxy allowlists the identity's host and domain from the same
  table; `extract_host_from_did` reads did:webs and honours a `%3A` port for
  every method (it dropped the port before).

  A restore that replaces another identity now detaches did:webs slots as well
  as did:webvh ones: the record keeps its slot and loses its server, so nothing
  is published to the source's host.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.39.0...vta-tee-v0.40.0) — 2026-11-10


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.38.0...vta-tee-v0.39.0) — 2026-11-09


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.37.0...vta-tee-v0.38.0) — 2026-11-05


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.36.0...vta-tee-v0.37.0) — 2026-11-05


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.33.0...vta-tee-v0.36.0) — 2026-11-04


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.32.0...vta-tee-v0.33.0) — 2026-11-04


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.31.0...vta-tee-v0.32.0) — 2026-11-03


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.30.0...vta-tee-v0.31.0) — 2026-11-03


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.29.0...vta-tee-v0.30.0) — 2026-11-02


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.27.0...vta-tee-v0.29.0) — 2026-10-30


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.26.0...vta-tee-v0.27.0) — 2026-10-28


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.25.0...vta-tee-v0.26.0) — 2026-10-27


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.24.0...vta-tee-v0.25.0) — 2026-10-26


### Added

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)

- **pnm**: Select the TEE claim key by its DID, not by slug ([#2207](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2207))

* feat(pnm): select the TEE claim key by its DID, not by slug

  The claim DID is minted before the VTA exists, so no slug can be known then.
  `claim-did create` stores the key under its DID and `bootstrap connect
  --claim-did` selects it; `--slug` only names the VTA locally (default: the
  VTA DID's tail). A malformed or unknown claim DID is refused before any
  network call, and the not-found error no longer suggests minting a new claim
  DID, which the VTA would not accept.

  Older command lines keep working: without `--claim-did`, connect uses the key
  stored under the slug, as earlier pnm did; with it, a slug-keyed key is used
  only if it holds that DID. `claim-did create/show/discard --slug` stay as
  hidden flags.

  A VTA whose enclave predates vta-service 0.63 cannot parse the v2 claim and
  answers 422; connect now says so and names the workaround.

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



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.22.0...vta-tee-v0.24.0) — 2026-10-18


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.21.0...vta-tee-v0.22.0) — 2026-10-16


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.20.0...vta-tee-v0.21.0) — 2026-10-15


### Added

- **vta**: Gate the TEE first-boot admin claim on a pre-registered c… ([#1987](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1987))

* feat(vta)!: gate the TEE first-boot admin claim on a pre-registered claim DID

  POST /bootstrap/request (Mode B) accepted an anonymous caller: whoever
  reached a fresh TEE VTA first claimed admin, gated only by the carve-out
  sentinel, which a hostile host can make vanish by forging its absence or
  dropping its write.

  - pnm: `bootstrap claim-did create|show|discard` mints an Ed25519 claim
    DID before the VTA exists; the private key lives only in the OS
    keyring (file store refused). `bootstrap connect --slug` signs the
    request with it and drops the key once attestation verifies.
  - vta-sdk: optional `claim_signature` on the sealed BootstrapRequest,
    over a domain tag || client pubkey || nonce.
  - vta-config: `tee.bootstrap_claim_did`, settable only via the tenant
    overlay (deny_unknown_fields kept; admin_did still forbidden),
    validated at boot and covered by the attested config digest.
  - vta-service: verify the signature, require client_did == the
    configured claim DID (403, nothing written), then the carve-out;
    burn the claim DID with the sentinel on success.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.19.0...vta-tee-v0.20.0) — 2026-10-13


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.18.0...vta-tee-v0.19.0) — 2026-10-12


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.17.0...vta-tee-v0.18.0) — 2026-10-11


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.16.0...vta-tee-v0.17.0) — 2026-10-11


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.15.0...vta-tee-v0.16.0) — 2026-10-06


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.14.0...vta-tee-v0.15.0) — 2026-10-06


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.13.0...vta-tee-v0.14.0) — 2026-10-05


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.12.0...vta-tee-v0.13.0) — 2026-10-04


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.11.0...vta-tee-v0.12.0) — 2026-10-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.10.0...vta-tee-v0.11.0) — 2026-10-02


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.9.0...vta-tee-v0.10.0) — 2026-10-01


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.8.0...vta-tee-v0.9.0) — 2026-10-01


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.7.0...vta-tee-v0.8.0) — 2026-09-30


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.6.0...vta-tee-v0.7.0) — 2026-09-30

### Changed

- Breaking bump: this release moves the internal `vta-sdk` / `vti-common` requirements to their new compatibility range, which a patch release must not do (a caret dependent would resolve a second copy of either).


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.5.1...vta-tee-v0.6.0) — 2026-09-27


### Added

- **attestation**: The TEE attestation reads are public Trust Tasks, over any transport ([#1776](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1776))

* feat(attestation)!: the TEE attestation reads are public Trust Tasks, over any transport

  A TEE VTA answered three attestation reads only as unauthenticated REST routes
  (`GET /attestation/status`, `GET`/`POST /attestation/report`,
  `POST /attestation/config-report`), plus a bare DIDComm protocol arm that
  nothing sent to. Under the rule that every remote API is a spec-first,
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, they are now
  `vta/attestation/{status,report,config-report}/0.1` (trustoverip/
  dtgwg-trust-tasks-tf#654, trust-tasks-rs 0.23.2), dispatched on the spine.

  Public tasks
  - `vta_sdk::trust_tasks::PUBLIC_URIS` names the tasks a caller may send with no
    identity: no session, no ACL entry, no request proof. A verifier asks before
    it trusts the VTA; the nonce bound into the evidence is what makes a report
    its own, and every response is the VTA's signed operational document.
  - HTTPS: `/trust-tasks` takes an optional credential. An anonymous caller may
    send only a public task (anything else is 401), capped at 64 KB, and those
    requests are charged to the unauthenticated limiter — which charges only
    requests presenting no credential, decided by the extractor's own rule
    (`vti_common::auth::extractor::presents_credential`), so a junk header cannot
    move a request between the two classes.
  - DIDComm/TSP: a sender the ACL does not know gets a zero-authority claim for a
    public task, and `bind_document_to_sender` accepts it unsigned — the spec
    makes the request proof OPTIONAL and HTTPS accepts it unsigned, so refusing it
    here would make the requirement depend on the transport (VTI-OPS-021). An
    attached proof is still verified and bound.
  - A census (`every_public_task_is_proof_optional_and_read_only`) fails if a task
    whose spec requires a proof, or whose dispatch class changes state, discloses
    a secret or acts as its subject, is ever added to `PUBLIC_URIS`.

  Behaviour
  - `report` and `config-report` require a 32-byte verifier nonce; the cached,
    nonce-less report is not carried over — evidence nobody asked for is evidence
    anybody can replay.
  - Failures carry the specs' declared codes: `notAttested` (no provider),
    `noConfigSnapshot` (only the enclave front-end captures one),
    `evidenceUnavailable` (the platform refused a quote).
  - The VTA still requires `issuedAt` on every document (bounding its replay
    record), stricter than the spec; the deploy README examples send it.

  Removed (breaking)
  - The REST routes above and the DIDComm `firstperson.network/vta/1.0/
    attestation/*` arms, with their SDK constants; `TASK_ATTESTATION_{STATUS,
    REPORT}_1_0` become `TASK_ATTESTATION_{STATUS,REPORT,CONFIG_REPORT}_0_1` and
    leave `REST_ROUTED_URIS`.
  - The `TeeAttestation` DID-document service, which pointed at the REST route
    (user decision: removed, not re-pointed). `tee.embed_in_did` and
    `VTA_TEE_EMBED_IN_DID` are **refused** at config load as retired, naming the
    replacement, rather than silently ignored. The shipped Nitro configs drop the
    key; the deploy scripts' health hints point at `/health`.



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.5.0...vta-tee-v0.5.1) — 2026-09-26


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.4.2...vta-tee-v0.5.0) — 2026-09-26


### Fixed

- **vta-service**: Close the key-material follow-ups from the export audit ([#1743](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1743))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.



### Security

- **workspace**: No type derives Debug over secret material ([#1711](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1711))

A derived `Debug` prints every field, so on a type holding a private key, a
  seed or mnemonic, a bearer or refresh token or a password it puts the secret
  into anything that formats the value — a `tracing` field, an `unwrap` or
  `expect` on an enclosing type, a test failure, a panic message. About 55 types
  across twelve crates did exactly that. It surfaced when `vtc-client` began
  holding an operator's key in a `HolderKey`, whose derived `Debug` printed it.

  Each now has a hand-written `Debug` that reports the secret as `<redacted>` —
  presence kept visible for an `Option` — and prints every other field as
  before, the idiom the workspace already used where someone had thought of it.
  Among them: `HolderKey`, `Session`, `ClientIdentity`, `CredentialBundle`,
  `SecretEntry`, `AgentConfig`, `AgentConnect`, `AuthResult`, the key-import and
  seed-rotation requests (mnemonic), `SeedRecord`, `MnemonicExportResponse`,
  `SecretsConfig` (seed, Vault token, AppRole secret id), `VaultSecret`, its
  `CustomField` values and secure notes, `TotpSeed`, the VTC install flow's
  ephemeral signing keys, setup tokens and install JWT, the VTC backup's signing
  bundle and password, mobile-core's X25519 and Ed25519 private keys, auth tokens
  and push tokens (including the Web Push auth secret), and vta-mcp's
  `--agent-key`/`--holder-key`/`--agent-secrets`.

  `Zeroizing<T>` is not a redaction — its `Debug` prints the inner value — so the
  fields wrapped in it were redacted too.

  `vta-sdk/tests/secret_debug_census.rs` keeps the class closed. It parses every
  workspace crate with `syn` and fails on a `#[derive(Debug)]` struct or enum
  whose field has a secret-sounding name (`*_key`, `*token*`, `*secret*`,
  `seed*`, `password`, `mnemonic`, `jwt`, and `secret_id` despite its `_id`)
  and a raw type (`String`, bytes, `Zeroizing<_>`, optionally in an `Option` or
  behind a reference). A field whose type is another workspace type inherits that
  type's `Debug`, which is checked where it is defined. What the name rule
  catches and is not a secret — a claim-type vocabulary token, a webvh path
  called `mnemonic`, the name of an entry in a secret store — is on a
  shrink-only list with what the field holds, and the census also refuses a
  stale entry and a walk that has stopped finding types.

  Not an API change: every type still implements `Debug`; only what it prints
  differs, and no test asserted on the old output.



## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.4.1...vta-tee-v0.4.2) — 2026-09-24


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.4.0...vta-tee-v0.4.1) — 2026-09-23


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.3.2...vta-tee-v0.4.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.



## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.3.1...vta-tee-v0.3.2) — 2026-09-22


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.3.0...vta-tee-v0.3.1) — 2026-09-21


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.10...vta-tee-v0.3.0) — 2026-09-21


### Fixed

- **did-webvh**: Serialize versionTime log updates ([#1599](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1599))

* fix(did-webvh): serialize versionTime log updates

  Use one current-time policy for TEE genesis and runtime did:webvh
  updates. Wait for the next valid whole-second boundary, rechecking
  after wall-clock rollback, instead of backdating entries.

  Serialize same-DID log appends within a VTA process and add regression
  coverage for rapid updates, concurrent appends, legacy timestamps, and
  TEE genesis followed by an immediate validated update.



## [0.2.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.9...vta-tee-v0.2.10) — 2026-09-20


## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.8...vta-tee-v0.2.9) — 2026-09-17


## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.7...vta-tee-v0.2.8) — 2026-09-16


## [0.2.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.6...vta-tee-v0.2.7) — 2026-09-16


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.5...vta-tee-v0.2.6) — 2026-09-14


### Fixed

- **pnm-cli**: Anchor TEE bootstrap connect by DID and PCR0 ([#1454](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1454))

* fix(pnm-cli): anchor TEE bootstrap connect by DID and PCR0

  Add mutually exclusive --vta-did and --vta-url targets. Resolve WebVH locally without guessing a URL on failure, preserve the advertised REST endpoint, and reject credentials for a different VTA DID.

  Accept a pinned PCR0 as the online connect trust anchor without requiring the server-generated digest or an opt-out warning. Preserve explicit digest opt-out warnings, conflicting-flag errors, and mandatory offline digest verification.

  Add regression tests for target selection, strict endpoint resolution, credential identity checks, and anchor combinations. Update the PNM quick start and TEE bootstrap guide.

- **webvh**: Clamp versionTime against the previous log entry ([#1456](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1456))

* fix(tee): backdate WebVH genesis versionTime

  The TEE genesis path used the library's current-time default while
  runtime updates used PR #600's backdated timestamps. This caused the
  first update to have a lower versionTime than genesis, making the DID
  unresolvable.

  Apply the shared PR #600 backdating policy to TEE genesis and move the
  helper into vta-support so both TEE and service paths use one implementation.



## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.4...vta-tee-v0.2.5) — 2026-09-12


## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.3...vta-tee-v0.2.4) — 2026-09-07


## [0.2.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.2...vta-tee-v0.2.3) — 2026-09-06


### Fixed

- **tee**: Make allow_kms_reinit explicit authorization for reinit regardless of KMS failure type ([#1249](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1249))

* fix(tee): make allow_kms_reinit explicit authorization for reinit regardless of KMS failure type



## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.1...vta-tee-v0.2.2) — 2026-09-01


## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.2.0...vta-tee-v0.2.1) — 2026-08-29


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.10...vta-tee-v0.2.0) — 2026-08-28


### Chore

- **deps**: Aes-gcm 0.11, and stop the nonce conversions panicking ([#1173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1173))


## [0.1.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.9...vta-tee-v0.1.10) — 2026-08-26


## [0.1.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.8...vta-tee-v0.1.9) — 2026-08-20


### Fixed

- **tee**: Bootstrap 410 and vsock enotconn ([#1003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1003))

* fix(tee): retry transient ENOTCONN on first vsock config-overlay read

  tokio-vsock can report a stream connected just before Nitro finishes the
  nonblocking handshake, so the very first read on a fresh vsock:5800
  connection to the parent config server can return ENOTCONN even though
  the parent is listening and ready. Retry only that specific transient
  error kind with a short delay; any other I/O error still fails closed
  immediately, and the existing overall READ_TIMEOUT deadline still
  bounds the whole fetch.

  Adds positive (retries ENOTCONN then succeeds) and negative (does not
  retry PermissionDenied) unit tests against the inner read loop.



## [0.1.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.7...vta-tee-v0.1.8) — 2026-08-16


## [0.1.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.6...vta-tee-v0.1.7) — 2026-08-14


### Added

- **nitro**: Un-bake tenant config, deliver to the enclave over vsock ([#939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/939))

* feat(nitro): un-bake tenant config, deliver to the enclave over vsock

  The Nitro enclave image no longer bakes tenant config.toml into the EIF, so one image (one PCR0) serves every tenant. The entrypoint fetches a versioned config envelope from the parent over vsock:5800 (bounded connect/read timeouts, 1 MB size cap, version check), fails closed unless VTA_ALLOW_DEFAULT_CONFIG=true, and writes /etc/vta/config.toml before start. Adds jq to the runtime; documents the KMS-policy isolation requirement and the tee-mode enforcement floor.



## [0.1.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-tee-v0.1.5...vta-tee-v0.1.6) — 2026-08-13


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


