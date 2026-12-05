# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.15.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-host-v0.15.0...vti-rooms-host-v0.15.1) — 2026-12-05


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


