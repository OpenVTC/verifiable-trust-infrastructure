# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.10.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.10.0...vti-specs-core-v0.10.1) — 2026-12-08


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.9.0...vti-specs-core-v0.10.0) — 2026-12-05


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.8.0...vti-specs-core-v0.9.0) — 2026-12-01


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.2...vti-specs-core-v0.8.0) — 2026-11-28


### Added

- **vta**: Self-register the VTA's DID with a DID hosting service and keep the account alive ([#2848](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2848))

* feat(vta): self-register the VTA's DID with a third-party DID hosting service

  Pins did-management/account/{register,renew,status,expiry-notice}/0.1 and
  server/info/0.2 (vti-specs-core) and adds the VTA side of guest
  self-registration:

  - WebvhHostClient: server_info (and an anonymous, unsigned form for a VTA
    with no identity yet), register_account (invite admission + optional
    referral, over HTTPS only), renew_account, account_status, and
    for_server_offline. The account tasks' refusal codes map to statuses an
    operator can act on. The invite halves never reach a Debug string.
  - Outbound::rest_only: a reply to an issuer whose DID does not resolve yet
    can only come back as the HTTPS response.
  - register_did_with_server takes an optional admission: with one it sends
    account/register instead of did/register, keeping the record flip,
    concurrency check and audit.
  - Setup: create_webvh gains an optional [vta_did.hosting] block. Before
    minting, setup checks the host's server/info (the domain admits invites,
    the path is under one of its prefixes, matched on whole segments); after
    minting it registers the DID, so a bad invite fails setup immediately.
  - The stub webvh host serves server/info/0.2 and account/register, renew
    and status, schema-checked; a round-trip test drives the real client.



## [0.7.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.1...vti-specs-core-v0.7.2) — 2026-11-25


### Added

- **vtc**: Serve credential-exchange/present 0.2 beside 0.1 ([#2816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2816))

* feat(vtc): serve credential-exchange/present 0.2 beside 0.1

  Pins `credential-exchange/present` 0.2 (trustoverip/dtgwg-trust-tasks-tf#1358:
  OID4VP keyed `vp_token`, either Data Integrity nonce/audience placement) in
  `vti-specs-core` alongside 0.1, and routes both to the one present handler —
  the verifier already accepts the keyed map, the bare SD-JWT-VC string, and
  both placements.

  0.1 stays pinned and served while Eucalyptus is supported; the VTA keeps
  sending 0.1, since Eucalyptus VTCs route only 0.1 and its single-presentation
  map values are not yet arrays as 0.2 requires.

  The in-place registry edits to `credential-exchange/present/0.1` and
  `vtc/directory/card/present/0.1` (description text only) are refreshed in
  their bundles.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.7.0...vti-specs-core-v0.7.1) — 2026-11-24


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.6.0...vti-specs-core-v0.7.0) — 2026-11-24


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.5.1...vti-specs-core-v0.6.0) — 2026-11-15


### Build & CI

- **deps**: Affinidi-messaging-sdk 0.47, TDK 0.45, trust-tasks 0.39 and mediator 0.52, with delivery receipts and mediator wake ([#2741](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2741))

* build(deps)!: move to affinidi-messaging-sdk 0.47, affinidi-tdk 0.45 and trust-tasks 0.39

  affinidi-messaging-sdk 0.47.2 (-core 0.1.12, -delivery 0.2.0), affinidi-tdk
  0.45 with what it carries (affinidi-crypto 0.3, data-integrity 0.8.7,
  did-common 0.4.7, vc 0.3, sd-jwt 0.2, sd-jwt-vc 0.3, mdoc 0.6,
  oid4vc-core 0.1.11), trust-tasks-* 0.39 (the SDK's own copy, so one
  trust-tasks-rs across the boundary) and mediator 0.52 (test-mediator,
  -admin, -tui).

  affinidi-sd-jwt 0.2 builds the kb-jwt verifier from the credential's own
  cnf.jwk and requires aud, nonce and a fresh iat: the VTC's OpenID4VP
  verifier now checks the kb-jwt iat (600 s, RFC 9901 §7.3), which it did
  not before.

  SchemaValidator, so the private jsonschema 0.46 copy
  (jsonschema-trust-tasks) is gone. CompiledSchema is removed and
  SchemaError is trust_tasks_rs::validate::ValidationError.

  cargo deny: the fancy-regex skip goes; jsonschema and jsonwebtoken stay
  duplicated upstream (trust-tasks-rs 0.39 on jsonschema 0.49,
  trust-tasks-https 0.39 on jsonwebtoken 10).



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.5.0...vti-specs-core-v0.5.1) — 2026-11-14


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



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.2...vti-specs-core-v0.5.0) — 2026-11-10


### Added

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.1...vti-specs-core-v0.4.2) — 2026-11-09


### Added

- **vtc**: Hand a delegated key's step-up to the person's wallet (VTI-LNK-125 – VTI-LNK-131) ([#2490](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2490))

A key a person delegated, such as their assistant's over vtc-mcp, can
  redeem an operation-bound step-up but must never make one (VTI-APV-015).
  Until now, a step-up-gated act signed by such a key could only be finished
  in the console.

  Pins `auth/step-up/requests/show/0.1` (trustoverip/dtgwg-trust-tasks-tf#1056)
  and implements the `step-up` trigger-link flow (trustoverip/dtgwg-vti-spec#106).



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.4.0...vti-specs-core-v0.4.1) — 2026-11-04


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.3.0...vti-specs-core-v0.4.0) — 2026-11-04


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.2.0...vti-specs-core-v0.3.0) — 2026-11-03


### Added

- **git-ns**: The VTC speaks bridge job 0.7 and event 0.6 ([#2401](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2401))

* feat(git-ns): the VTC speaks bridge job 0.7 and event 0.6

  Pin git-ns/bridge/job 0.7 and git-ns/bridge/event 0.6 in vti-specs-core
  (replacing job 0.6 and event 0.5; test deployments only, no fallback).

  - Jobs go out as git-ns/bridge/job/0.7 only, and only to a bridge that
    lists 0.7 in trust-task-discovery (vgi-bridge v0.31.0 or later). The
    schema is unchanged from 0.6.
  - The VTC serves git-ns/bridge/event/0.6 only. A bindCompleted carrying
    supersedes records it in the namespace's audit history
    (gitNs.namespace.superseded, the bridge as actor); nothing is restored
    from those ids.
  - Orphaned namespaces, VTC step 1: git-ns:unknownNamespace is answered to
    an event only when the namespace's record is positively absent. A store
    read failure, or a record that exists but cannot be read, is answered
    with the framework's unavailable, since a 0.6 bridge stops acting in a
    namespace on unknownNamespace. A bridge result whose job record cannot
    be read is likewise unavailable, never unknownJob.

  The registry also republished git-ns/bridge/job/list 0.4 with a
  description-only change (JobKind now names job 0.7); its new digest is
  locked here.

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

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-core-v0.1.0...vti-specs-core-v0.2.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-core-v0.1.0) — 2026-10-30


### Added

- **vtc**: Move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1 ([#2347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2347))

* feat(vtc)!: move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1

  The community-role move (member, moderator, issuer, admin, custom roles) is
  now `vtc/members/role/set/0.1`; `acl/change-role/0.1` is no longer served,
  sent or pinned. `acl/change-role/0.2` still moves the administrative role.

  The handler makes the specification's checks 1-7 in order, each with its
  declared code: vtc.roles.assign (permissionDenied), no self-move in either
  direction (VTI-OPS-050, VTI-ACL-052), notFound, roleNotRecognized
  (details.offendingRole) / roleNotAssignable (`application` onto or off),
  stateMismatch (details.currentRole), the requester covering the entry
  (VTI-ACL-050), and fromRole == toRole answered `changed: false` with no
  gesture and no write (SPEC 7.2).

  The role-change ceremony carries items 8-18: authority follows the role
  only where it is exactly the one the current role implies;
  delegationExceedsGranter (axes); lastRoleAssigner checked before the policy
  and again under the write's lock (VTI-APV-009); the policy sees whether the
  move confers or withdraws authority and may not choose a different role
  (deniedByPolicy); the bound step-up and parked consent (VTI-OPS-051,
  VTI-APV-018/019); the compare-and-swap re-checked under LAST_ADMIN_LOCK
  (item 14); the role credential returned as roleVac; and a new
  CommunityRoleSet audit event (from/to, authority before/after, approval,
  action id, reason).

  The response is the generated type: subject, role, previousRole, changed,
  approval, entry (AclEntry 0.2) and roleVac. vtc-client's acl_change_role
  becomes members_role_set; `cnm access change-role` and the admin console
  send the new task. Approver summary templates are added for the new task
  (server and console pins); the 0.1 templates stay for history.

- **auth**: Answer step-ups with auth/step-up/approve-response/0.7, and stop serving 0.4 and 0.6 ([#2346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2346))

Every step-up answer moves to approve-response 0.7
  (trustoverip/dtgwg-trust-tasks-tf#983). A user-verified WebAuthn assertion
  by the approver's own registered passkey is evidence on its own, so the admin
  console answers unsigned. A delegated key's proof never counts as the
  approver's. A didSigned or approverSigned answer, and every denial, still
  needs the approver's own proof.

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


