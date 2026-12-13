# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.27.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.27.0...vti-oob-server-v0.27.1) — 2026-12-13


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


