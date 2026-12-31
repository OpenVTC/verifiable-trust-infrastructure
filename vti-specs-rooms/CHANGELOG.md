# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.17.1...vti-specs-rooms-v0.18.0) — 2026-12-31


## [0.17.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.17.0...vti-specs-rooms-v0.17.1) — 2026-12-18


### Added

- **vta-service**: Retire a data room through its owner (rooms/owner/retire/0.1, VTI-VTA-021) ([#3406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3406))

The room's owner ends a data room for good through the VTA holding its keys
  (rooms/owner/retire/0.1, trust-tasks-tf #1638; VTI-VTA-021, VTI-KEY-064):
  the final revocation list (every live entry plus one room withdrawal)
  delivered to every host named, the room's did:webvh deactivated, collection,
  watches and group state ended, and every room key destroyed. Authority is the
  room's own chain, exactly as rooms/owner/revoke — never delete-identifier or
  context-admin authority over the room's DID.

  The named key must be the room's own (matched by key material against an
  assertionMethod method the room's held document lists), else noSigningKey.
  The room's keys are marked retiring as the first write and refused at every
  door from then on (signing of every kind, export, key agreement, derivation,
  the log's update keys; re-checked after signing); collection for the room DID
  stops the moment the marks are written. Only a crate-private RetirementPass
  admits the room's keys, for the final list and the deactivation alone. The
  retirement record makes every other rooms/owner/* act refuse; a repeat answers
  from the record, and a part-finished retirement resumes without signing a
  second list or entry. room_list_delivery is the one retry owner for the
  list's deliveries and a hosted deactivation's publish.

  The final list, rooms/owner/revoke and group/remove name the verification
  method the room's held document lists the key under (revocation::list_method,
  sign_next_as), no longer #key-1 by assumption; the released sign_next keeps
  its signature.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.16.0...vti-specs-rooms-v0.17.0) — 2026-12-18


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.15.1...vti-specs-rooms-v0.16.0) — 2026-12-17


## [0.15.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.15.0...vti-specs-rooms-v0.15.1) — 2026-12-16


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.14.2...vti-specs-rooms-v0.15.0) — 2026-12-13


### Added

- **rooms**: Serve the rooms/* versions admitting post-quantum member DIDs (trust-tasks-tf #1552) ([#3257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3257))

Pin the rooms/* versions trust-tasks-tf #1552 published, whose DID members
  (member, host, principal, subject, createdBy) admit 4,096 characters rather
  than 2,048, so an ML-DSA-65 or -87 did:key (up to 3,552) can take part:
  keys/act 0.13, browse 0.7, changed 0.2, label 0.2, list 0.4,
  profile/{read,write} 0.2, read 0.4, read-marker/{set,moved} 0.2, watch 0.3;
  owner/group/{create 0.2, add 0.4, remove 0.5, renew 0.3}, owner/revoke 0.2.

  The VTA serves each beside its predecessor, on the same handler, which now
  reads the newest types (the schemas differ only in maxLength). The older
  version keeps its 2,048: the spine's schema check holds its request, and what
  the VTA itself puts in a response is held by trust_tasks::room_did_bound —
  act refuses a resolved principal over 2,048 characters before anything is
  signed, list 0.2/0.3 leave such an entry out, rooms/keys/changed and
  read-marker/moved go at 0.2 only when their DIDs do not fit 0.1, and
  earlierRemovalRefused bounds details.member as the asked version does. The
  group/remove item 8 settle and earlierRemovalRefused extend to remove/0.5,
  add/0.4 and renew/0.3 through the shared handlers.

  vta-sdk asks each new version first and its predecessor of a VTA that does
  not serve it (dispatch_rooms_1552), reading the response as the new type;
  room_list, room_label, room_read_marker_set, room_profile_*, room_group_*,
  room_owner_revoke, room_watch_live and room_browse move, and room_list_v0_4
  and room_act_v0_13 are added. Breaking: those methods now return the new
  versions' generated types, and RoomListOrder is browse/0.7's.

  TASK_* constants, retry_safety, budget, census and conformance rows, the
  policy gate's subject lists and the personal-state lists cover the new
  versions. vtc-service keeps asking its community VTA at the older versions
  (targeted allow(deprecated)): the community's own DID fits them.



## [0.14.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.14.1...vti-specs-rooms-v0.14.2) — 2026-12-12


### Added

- **vta**: Serve rooms/keys/present/0.3 - an earlier leaf end and an audited grantId ([#3176](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3176))


## [0.14.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.14.0...vti-specs-rooms-v0.14.1) — 2026-12-08


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.13.1...vti-specs-rooms-v0.14.0) — 2026-12-05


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



## [0.13.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.13.0...vti-specs-rooms-v0.13.1) — 2026-12-02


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



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.12.0...vti-specs-rooms-v0.13.0) — 2026-12-01


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.11.1...vti-specs-rooms-v0.12.0) — 2026-11-28


## [0.11.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.11.0...vti-specs-rooms-v0.11.1) — 2026-11-24


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.10.0...vti-specs-rooms-v0.11.0) — 2026-11-24


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.9.0...vti-specs-rooms-v0.10.0) — 2026-11-15


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.8.0...vti-specs-rooms-v0.9.0) — 2026-11-14


### Added

- **rooms**: Load older by version (records/list 0.8, keys/browse 0.6) and host limits in rooms/info 0.5 ([#2727](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2727))

* build(vti-specs-rooms): pin rooms/records/list 0.8, rooms/keys/browse 0.6, rooms/info 0.5

  trustoverip/dtgwg-trust-tasks-tf#1289, for #2294 points 3 and 4. Older versions
  stay pinned beside them while they are still served or sent. The registry's
  in-place refresh of rooms/records/put 0.1-0.5 and rooms/keys/list 0.2 (marking
  them superseded) is left out: adopting put/0.6 is separate work.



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



## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.7.1...vti-specs-rooms-v0.8.0) — 2026-11-12


### Added

- **rooms**: A live watch while a conversation is open (rooms/watch 0.2, rooms/keys/watch 0.2) ([#2671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2671))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: A room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3) ([#2667](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2667))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: Open a conversation at its newest records (rooms/records/list 0.7, rooms/keys/browse 0.5) ([#2668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2668))

Implements trustoverip/dtgwg-trust-tasks-tf#1088.

  Pins rooms/records/list/0.7 and rooms/keys/browse/0.5 in vti-specs-rooms,
  beside the versions already pinned.

  Hosts (room-host and the VTC, through vti_rooms): rooms/records/list/0.7 is
  served beside 0.5 and 0.6. `order: newestFirst` returns rows in descending
  version, each cursor continuing downward; `sinceVersion` stays a lower bound,
  tombstones and `lastPrune` are as oldest first, and the commitment, count and
  head are over the whole room. A cursor is bound to its order (`v<N>` oldest
  first, `n<N>` newest first) and refused with the declared `invalidCursor`
  under the other (Order item 5). `vti_rooms::storage::list_records_page_in`
  takes a `RecordOrder`; `list_records_page` is unchanged (oldest first).
  Records are keyed by key, not version, so both orders sort the room in memory,
  which is no more than every page already pays for its uncached whole-room
  commitment; a version index belongs with a cached commitment.

- **vta**: A member's room read marker, kept by their VTA and shared across their devices (rooms/keys/read-marker 0.1, keys/list 0.3) ([#2665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2665))

Implements trustoverip/dtgwg-trust-tasks-tf#1086.

  Pins rooms/keys/read-marker/set 0.1, rooms/keys/read-marker/moved 0.1 and
  rooms/keys/list 0.3 (beside 0.2) in vti-specs-rooms. Only the three new
  versions are added to the lock; the existing pins keep their digests.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.7.0...vti-specs-rooms-v0.7.1) — 2026-11-10


### Added

- **rooms**: The VTA writes a grant's purposes into the credential it issues (issue-authority 0.3, VTI-ACL-110) ([#2546](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2546))

The VTA serves rooms/owner/issue-authority/0.3 beside 0.2. The request's
  `purposes` are stated in the VAC's subject unchanged (DTG context v2), and a
  request stating none issues a credential stating none, which grants `any`
  (*Purpose of use* item 1).

  A credential is a grant the caller writes, so it may not grant purposes the
  caller's own entry does not (VTI-ACL-107): a purpose the caller does not hold,
  or none at all from a caller whose entry lists purposes, is refused rather
  than issued narrower or wider (item 2). This applies to 0.2 as well, which
  cannot state purposes: a caller whose entry lists purposes asks 0.3.

  - vta-sdk: TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3 (Keyed) and
    VtaClient::room_owner_issue_authority_for.
  - vti-specs-rooms pins issue-authority 0.3; get/0.4's bundle takes the
    upstream description change (trust-tasks-tf #1077).

- **rooms**: The key holder holds every opening to the caller's purposes (VTI-ACL-102) ([#2541](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2541))

* feat(rooms): the key holder holds every opening to the caller's purposes (VTI-ACL-102)

  Implements trustoverip/dtgwg-trust-tasks-tf#1076 at the VTA, as #2539 did for
  agent memory.

  Opening a room record discloses it, so it is purpose-bound (VTI-ACL-102). New
  versions rooms/keys/open/0.3, read/0.3 and file-key/0.3 carry the purpose the
  caller will use what it opens for (`purposeOfUse` on file-key, where `purpose`
  already means seal or open). The purpose is judged against the caller's stored
  ACL entry before anything is decrypted or the host is asked; one not granted is
  `purposeNotGranted`, disclosing nothing (VTI-ACL-103, -104). The earlier
  versions, still served, name none: served under `any` or a single listed
  purpose, refused as `taskFailed` under an entry listing more. Only a key to
  open a file is held to a purpose; a sealing key discloses nothing. Every
  opening's audit row records its purpose, served or refused (VTI-ACL-106).

  read/0.3 passes a named purpose to the host as rooms/records/get/0.4's, and
  asks get/0.3 of a host that answers unsupportedType.

  Not yet: room authority credentials stating purposes (VTI-ACL-110). A VAC has
  no such member until trustoverip/dtgwg-cred-spec#84 defines one, and
  dtg-credentials 0.13 refuses a VAC that carries it, so a chain grants `any`
  and the caller's entry is what narrows. issue-authority/0.3 is not pinned, and
  no host serves get/0.4 yet.

  The purpose helpers move from the memory handlers to trust_tasks::helpers.
  The signing test state now seeds the super admin's ACL entry, as a running VTA
  always has one.



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.6.0...vti-specs-rooms-v0.7.0) — 2026-11-05


### Added

- **rooms**: The VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head ([#2461](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2461))

* feat(rooms)!: the VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head

  rooms/keys/watch/0.1, rooms/keys/changed/0.1 and rooms/keys/act/0.12
  (trust-tasks-tf #1040), pinned in vti-specs-rooms (act 0.8-0.11 are now
  marked superseded upstream, so their uses carry allow(deprecated)).

  The VTA serves rooms/keys/watch/0.1: up to 64 rooms at one host, one
  outcome per room. A delegate is refused permissionDenied, a member the
  VTA holds no authentication key for that the caller may act as is
  refused memberNotPrincipal (details.member), a room named twice is
  malformedRequest. Each room is its own rooms/watch/0.1 at the host,
  completed as act/0.12 completes one (presentation narrowed to read,
  granted to and signed by the member), with an address of the VTA's
  own: a did:peer:2 minted for that one watch from fresh keys, whose
  only service is DIDCommMessaging at the VTA's mediator. A re-arm of an
  unfired watch keeps its address; every other arming takes a new one.
  Per room: notAMember, actionNotHeld, limitReached (the VTA's own bound:
  64 per member, 64 per caller, 256 in all; a VTA with no mediator holds
  none), hostUnreachable, or hostRefused with the host's code unaltered.

  The record (operations::room_key_watch, keyspace room_key_watches,
  encrypted at rest, excluded from backup) is Recipient item 6's list and
  nothing else: caller, member, room, host, address and its keys, lapse.
  messaging::watch_addresses holds one mediator connection per address
  and runs the sweep. A rooms/changed at an address is passed on only
  when DIDComm authcrypt proved the watch's host as sender, it names the
  watch's room, and the watch has not lapsed; the watch is forgotten
  before the pass-on is sent. rooms/keys/changed carries roomId, member,
  host and latestVersion only, signed by the VTA, through the push path
  task-consent/granted uses, without a doorbell (Producer item 5) and
  with a deadline of one attempt window, so an accepted push is never
  re-sent (Producer item 4). A watch is also forgotten when cancelled,
  at its lapse (never later than the host's expiresAt, 30 days at most),
  when its caller loses standing to act as the member, and when the
  member's credentials for the room are gone. rooms/changed addressed to
  the VTA's own DID matches no watch and is dropped.

  rooms/keys/act/0.12 is served beside 0.8-0.11; its table adds
  rooms/watch/0.1 (read). A watch whose address is the caller's DID, the
  VTA's or the member's is refused malformedRequest (Producer item 6;
  Recipient item 6).



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.5.0...vti-specs-rooms-v0.6.0) — 2026-11-05


### Added

- **rooms**: Members' names in a room (memberProfile), and rooms/watch with its rooms/changed signal on both hosts ([#2457](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2457))

A member's name in a room (trust-tasks-tf #1035, rooms/_shared/0.3
  member-profile): a record of kind `memberProfile` whose `title` is the
  name. `vti_rooms::member_profile` holds the writer's and reader's rules
  (MemberName: one line, no controls, at most 64 code points after NFC;
  empty or white space withdraws; MemberProfileRecord /
  MemberProfileCleartext shapes; `Names`, which takes per author the most
  recently stored version and refuses a rewrite by anyone but the original
  author). `record_members::used` names `memberProfile` for a body of that
  kind, so the writer's rule asks for `kind` and `memberProfile` listed;
  the SDK's copy (`RECORD_KIND_VALUES`, `MEMBER_PROFILE_KIND`) is pinned
  equal by the existing test. No host, seal or act change: a key holder
  seals the body unchanged, as the schema says. `pnm rooms name set|clear`
  writes the record (seal/0.3 + act/0.11 on sealed tiers, put/0.5 on open),
  over the member's existing name record when it holds one; `pnm rooms
  list|get|read` show a name record as a name, never a note, and an
  author's name beside their DID.

  rooms/watch/0.1 and rooms/changed/0.1 (trust-tasks-tf #1036), pinned in
  vti-specs-rooms. `vti_rooms::watch` is the host-neutral half both hosts
  call: authorized as a listing (`read`), with the task's chainTooDeep and
  subjectBindingMissing; one watch per room and address in its own
  keyspace (host state, never backed up, never consulted to authorize);
  lease 7 days by default, 30 at most, never past the presentation's
  first credential lapsing (`VerifiedChain::valid_until`, new);
  addressUnreachable when the address offers no transport the host
  speaks; limitReached past 1024 per room or 16 per member. After any
  successful room task the room's watches past their watermark are
  removed under one lock and signalled once, after a 2-6 s randomised
  delay, with the room and its latest version only; a watch whose
  presentation the held revocation list withdraws never fires. room-host
  signals over its mediator session (TSP before DIDComm, by service type);
  the VTC over `PeerTasks::send_one_way`, signed as the community. Neither
  sends REST or retries.



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.4.1...vti-specs-rooms-v0.5.0) — 2026-11-04


### Added

- **rooms**: Record kinds, replies and image previews at the VTA — serve rooms/keys/seal/0.3 and act/0.11, carry recordMembers ([#2449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2449))

The first stage of trust-tasks-tf #1027: a record says what it is to a
  reader (kind), what it answers (inReplyTo), when it was written and edited
  (writtenAt, editedAt), and a file can carry an image's width, height and
  preview. A room's profile lists which of these its writers may use
  (RoomProfile.recordMembers).

  Pinned in vti-specs-rooms beside the versions already pinned:
  rooms/keys/seal/0.3, rooms/keys/act/0.11, rooms/records/put/0.5,
  rooms/records/list/0.6, rooms/records/get/0.3, rooms/keys/browse/0.4 and
  rooms/keys/read/0.2. Every bundle referencing rooms/_shared was re-vendored:
  #1027 changed SealedRecordBody, RoomProfile and FileManifest in place.



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.4.0...vti-specs-rooms-v0.4.1) — 2026-11-04


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.3.0...vti-specs-rooms-v0.4.0) — 2026-11-04


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.2.0...vti-specs-rooms-v0.3.0) — 2026-11-02


### Added

- **vtc**: Archive, unarchive and remove a community-owned data room ([#2380](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2380))

A community could create, describe and staff a room it owns, but never close
  or remove one. This adds the owner's lifecycle beside the host's computed one,
  stored on the owner's record: active -> archived (readOnly | noAccess) ->
  removalScheduled -> purging -> removed
  (vtc/rooms/community/{archive,unarchive,remove}/0.1,
  vtc/rooms/community/removal/cancel/0.1).

  - readOnly freezes the host record (vti_rooms::Room::frozen_at): the host
    refuses every task but a read, except the owner's own Admin acts. Open
    offers are withdrawn.
  - noAccess, and every removal, resets the room: one `room` withdrawal through
    rooms/owner/revoke, the only withdrawal a private room's host applies.
    Admitted members become `suspended`. The community's own credentials are
    re-issued after the second the reset falls in, because a credential whose
    validFrom is before revokedAt is withdrawn. The reset is recorded as a
    pending change before it is asked for, and rooms::community_lifecycle (the
    one retry owner) finishes it; a reset the host accepted is never repeated.
  - Unarchiving restores suspended members with fresh credentials (same actions
    and expiry), delivered as an offers/list renewal.
  - Removal only from archived, with a grace period (default 30 days,
    `[rooms.community] removal_grace_days`) or at once. The purge deletes host
    rows, every blob (including moved copies), usage, the storage assignment,
    group bindings and the served DID log; it asks the VTA to delete the DID (a
    SHOULD, reported and never holding the purge); and it keeps a tombstone.
  - get/list 0.4 carry `status`, members/list 0.2 and memberships/list 0.2 the
    `suspended` state, and members/add 0.2 refuses `wrongState`. The 0.3 and 0.1
    reads stay served: purged rooms are hidden from them, and a suspended
    admission reads as admitted. members/add 0.1 is no longer served.
  - The VTA serves rooms/keys/act 0.10, which adds memberships/list 0.2.
    vta-sdk and pnm move to it.
  - cnm rooms archive|unarchive|remove|cancel-removal, list --state; the admin
    console's state chips, filter, Lifecycle card and dialogs (remove requires
    typing the room's label); the member portal's room-state wording.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-rooms-v0.1.0...vti-specs-rooms-v0.2.0) — 2026-10-30


### Added

- **rooms**: Files in open rooms — serve rooms/records/put/0.4 and rooms/keys/act/0.9 ([#2348](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2348))

An open room could hold notes and nothing else: a file's manifest only
  travelled inside a sealed body, and its key could only be derived from a
  storage key an open room does not have. rooms/records/put/0.4
  (trust-tasks-tf #987) puts the manifest in cleartext.file, with the random
  key its blob is sealed under in fileKey; rooms/keys/act/0.9 ([#990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/990)) adds put
  0.4 to the closed table a member's VTA completes.

  Hosts (room-host, vtc-service, through vti-rooms):
  - Serve rooms/records/put/0.4 beside 0.3. The cleartext, file included, is
    stored and served as received (Host item 13).
  - On an open room, refuse as malformedRequest a record whose blobs is not
    exactly [cleartext.file.blobRef], or whose file has no fileKey — before
    blobNotFound and before anything changes (Host item 12). 0.3 is unchanged.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-rooms-v0.1.0) — 2026-10-30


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


