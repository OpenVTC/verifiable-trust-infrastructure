# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.37.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.37.0...vti-rooms-host-v0.37.1) — 2027-01-02


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.36.0...vti-rooms-host-v0.37.0) — 2027-01-02


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.35.0...vti-rooms-host-v0.36.0) — 2026-12-31


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.32.0...vti-rooms-host-v0.35.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.31.0...vti-rooms-host-v0.32.0) — 2026-12-27


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.30.0...vti-rooms-host-v0.31.0) — 2026-12-26


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.29.0...vti-rooms-host-v0.30.0) — 2026-12-23


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.28.0...vti-rooms-host-v0.29.0) — 2026-12-20


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.26.0...vti-rooms-host-v0.28.0) — 2026-12-18


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.24.0...vti-rooms-host-v0.26.0) — 2026-12-17


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.23.0...vti-rooms-host-v0.24.0) — 2026-12-16


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.21.0...vti-rooms-host-v0.23.0) — 2026-12-14


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.20.0...vti-rooms-host-v0.21.0) — 2026-12-13


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.18.0...vti-rooms-host-v0.20.0) — 2026-12-08


### Security

- Close open low findings, slice 1 (SEC-4254) ([#3126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3126))


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.17.0...vti-rooms-host-v0.18.0) — 2026-12-06


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.16.0...vti-rooms-host-v0.17.0) — 2026-12-06


### Security

- Opaque internal errors with correlation ids, uniform not-found answers, capped listings (SEC-4254) ([#3069](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3069))

Fixes a batch of Low findings from the SEC-4254 review. Each falls under one of
  two themes.

  Errors and existence oracles
  - Every routed `internalError` passes through one funnel
    (vti-trust-task-server `reject_with`). The cause a handler wrote is logged
    under the error document's id. The wire carries the opaque sentence plus
    "(correlation id urn:uuid:...)" (B113 and every hand-built reason like it).
  - REST: `AppError`'s internal-fault variants (Internal, Config, Io, Store,
    Serialization, SecretStore, Secrets, Vsock) answer 500 with
    `{"error": "internal error (correlation id ...)", "correlationId": ...}`.
    The cause is logged under the same id.
  - The rooms signing and oracle paths keep source chains, serde errors and
    host-chosen reply types in the log, not the message (B094, B095, B176).
  - A body-parse refusal keeps the parser's verdict, which keyring VTI-09
    requires. It drops the line and column, is capped at 160 chars, escapes
    control characters and carries a correlation id (B103).
  - webvh: "absent" and "in a context you cannot reach" now give the same 404
    message, and that message names no context (B114, plus the agent-name
    lookup).
  - keys show, rename, revoke and set-exportable use
    `load_record_in_caller_scope`, so absent and out-of-scope keys get the same
    answer. The internal-key refusal comes after the scope check (B085).
  - persona/claim-types/list sends its operator report (rejected rows, file
    error) to super-admins only. The file error no longer names a path (B106).
  - Reflected peer text is bounded and control-escaped with the new
    `vti_common::error::quote_untrusted`. This covers webvh library rejections
    (B081) and vault format tags (B116).

  Caps
  - `vti_common::pagination::clamp_limit` (default and max, saturating).
    keys/list clamps to 200 instead of accepting a `u64::MAX` limit (B082).
  - rooms/epoch/chain applies `fromEpoch` and `limit` in a descending store
    scan. An absent limit means 500, the schema maximum (B149, B193).
  - vtc/rooms/list pages by keyset in the store
    (`vti_rooms::storage::list_rooms_page`) instead of loading and sorting
    every room per call. The cursor is now `k<base64url room id>`, and an old
    offset cursor is refused as foreign (B157, B199).
  - A presentation may carry at most 16 witness statements, because each one
    scans every relationship (B128, which also bounds B129).



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.15.0...vti-rooms-host-v0.16.0) — 2026-12-05


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.13.0...vti-rooms-host-v0.15.0) — 2026-12-03


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.12.0...vti-rooms-host-v0.13.0) — 2026-12-02


### Security

- **rooms**: Raise an epoch floor only on the room admin's prune ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994))

A floor makes a member's key holder discard keys for good, and until now it
  was raised on a bare number: relayed by the member's client on
  rooms/keys/chain/0.2, or served by whichever host the caller named on backfill
  and catch-up. Nothing maps a room to its host, so a host's number is not the
  room's decision (trust-tasks-tf #1477, EpochFloorAuthority).

  Hosts keep each prune request exactly as received and serve it as
  epochFloorAuthority on rooms/epoch/chain/0.3 (vti_rooms_host::dispatch_received).
  The VTA raises its floor only on a verified authority: a prune of this room,
  its proof made by its issuer, a chain from the room conferring admin at its
  issuedAt, not withdrawn (vti_rooms_dtg::floor, room_group::verified_floor).
  rooms/keys/chain/0.3 and rooms/keys/backfill/0.3 are served; 0.2 keeps rungs
  and raises no floor; #2947's cap is removed; backfill and catch-up fetch with
  epoch/chain 0.3, falling back to 0.2.



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.10.0...vti-rooms-host-v0.12.0) — 2026-12-01


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.9.0...vti-rooms-host-v0.10.0) — 2026-12-01


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.7.0...vti-rooms-host-v0.9.0) — 2026-11-28


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.5.0...vti-rooms-host-v0.7.0) — 2026-11-24


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.3.0...vti-rooms-host-v0.5.0) — 2026-11-24


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.1.0...vti-rooms-host-v0.3.0) — 2026-11-15


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-rooms-host-v0.1.0) — 2026-11-14


### Changed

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


