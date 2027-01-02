# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.35.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.35.0...vtc-audit-v0.35.1) — 2027-01-02


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.34.0...vtc-audit-v0.35.0) — 2027-01-02


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.33.0...vtc-audit-v0.34.0) — 2026-12-31


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.30.0...vtc-audit-v0.33.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.29.0...vtc-audit-v0.30.0) — 2026-12-27


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.28.0...vtc-audit-v0.29.0) — 2026-12-26


### Added

- **vtc**: Carry out writer departure for entries, appointments and group bindings (VTI-VTC-055, VTI-ACL-074 – 079) ([#3522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3522))

* feat(vtc-audit): record a departed writer's dependant transferred, suspended, re-established or withdrawn



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.27.0...vtc-audit-v0.28.0) — 2026-12-23


### Fixed

- **vti-oob-server**: Tell a decline reason only after the approver approved ([#3477](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3477))

A console sign-in told the browser that started it why an identity was
  refused ("notAnAdmin") as soon as that identity proved its DID at prove,
  before the person had seen the requester and sameNetwork signals or
  approved anything. Relaying a console QR code to a chosen person showed
  whether they were a member but not an administrator (VTI-OPS-035;
  auth/oob CONVENTIONS §5 rule 7; redeem 0.7 service item 3b).

  - vti-oob-server: a decline reason reaches the starter only for a decline
    decided after the approver approved (an approving grant at respond, or
    redeem's re-check). A told refusal at prove is a plain refusal, and
    decline_telling drops any starter reason not made from the identified
    state, for every host.
  - The wallet's prove and respond notAuthorized are generic: no details and
    no host message; the reason stays in the audit row and the log.
  - vtc-service: prove checks membership only; the administrator check runs
    at an approving respond and again at redeem, both audited. The told value
    is notAdministrator, and the console says "This identity is not an
    administrator of this community."
  - redeem 0.2 still carries details.reason on declined, as dtgwg-vti-spec's
    register records, until browsers move to redeem 0.7.



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.26.0...vtc-audit-v0.27.0) — 2026-12-20


### Added

- **vtc-service**: Watch each election's ballot box and raise an action item when it needs an administrator (VTI-VOT-051) ([#3441](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3441))

A ballot box that stopped answering, or that lost its journal, was
  invisible to the community. A registration still pending was retried in
  silence. A failed or `electionUnknown` board-head read was thrown away. No
  request was sent at all before voting opened. Nothing reached an
  administrator.

  - Each election records what its ballot box last answered
    (`ElectionRecord::box_contact`): the last answer, when the current outage
    started, the failures and last error, and whether the box answered
    `electionUnknown`. Every head request writes it, and so does a new probe
    before voting opens (every 6 h, hourly while failing).
  - Logs: a WARN for each unanswered registration delivery and for the first
    unanswered request of an outage, an INFO when the box answers again, and
    a `security_alert` WARN when the box lost an election that cannot be
    registered again.
  - `electionUnknown` for a registered election: the community registers it
    again by itself only while nothing can have been cast or kept (voting not
    open, no head kept, no trustee key formed or decryption authorized). After
    that, a new board would not be consistent with the heads the community
    kept (VTI-VOT-050, VTI-VOT-051), so an administrator decides. Audited as
    `registeringAgain` / `ballotBoxLostElection`.
  - A new action-list queue item, `elections.ballotBox.review`
    (`vtc.elections.manage`), raised when a registration has gone unanswered
    for a day or was refused, when the box has not answered for a registered
    election for a day, or when it lost an election that cannot be registered
    again. Approving asks the box again; a refused registration is delivered
    again, where until now only a cancellation cleared it. Declining dismisses
    that trouble only, so a new outage raises a new item. The item closes by
    itself once the trouble clears, and names the usual causes. The admin
    console labels it.

  Not yet in `vtc/elections/show` or `list`: their response schemas forbid new
  fields, so exposing the record there needs a new task version upstream first.



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.25.0...vtc-audit-v0.26.0) — 2026-12-19


### Added

- **vtc-service**: Retire removed community rooms through rooms/owner/retire, with purge guardrails (remove/0.2, VTI-APV-025) ([#3410](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3410))

Purging a removed community room now has the community's VTA retire it as
  its owner through rooms/owner/retire/0.1 (VTI-VTA-021, VTI-KEY-064) instead of
  deleting its DID. The community verifies the deactivating did:webvh entry
  (did_log_install::check) before appending it to the log it keeps serving,
  idempotently. There is no fallback to DID delete for a VTA that lacks retire.
  Authority over the room is renewed until the retirement is recorded.

  Removal guardrails (vtc/rooms/community/remove/0.2, removal/cancel/0.2,
  removal/settings/{show,update}/0.1, get/0.7, list/0.5; VTI-APV-025):
  - A stored, backed-up removal minimum (default 7 days, 0 allowed for instant
    removal) and default grace (30 days). The minimum is stamped at a removal's
    first request; rescheduling later is free, earlier only down to it.
  - Sooner than the minimum takes another vtc.rooms.manage holder's agreement
    (a parked approval, tied to the removal by expediteActionId), or in
    single-administrator mode the requester's operation-bound step-up, audited
    Critical. With nobody else it is refused graceBelowMinimum. remove/0.1 is
    held to the minimum.
  - Lowering the minimum takes agreement, step-up in single-administrator mode,
    or waits out the old minimum (pendingMinimum). A change judged on a stale
    minimum is refused.
  - Every other holder is told of a removal scheduled, moved, cancelled or
    expedited, and any holder may cancel. An expedite is credited to its own
    requester.
  - Consent is spent only with the write it authorises, after the re-check under
    the room lock; the purge worker re-checks the removal before beginning a
    purge.

  Console and cnm (cancel-removal, removal-settings show|update) follow.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.24.0...vtc-audit-v0.25.0) — 2026-12-18


### Fixed

- Park unresolvable room DIDs at the VTA, retry and surface their retirement at the VTC ([#3179](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3179)) ([#3405](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3405))

A community room's DID stayed at the community's VTA after a purge: the VTA deletes a DID only for an administrator of its context, and the community's entry there is not one. With the served log gone, the VTA's collector retried a DID that 404s without limit, loading its keys and writing audit rows each attempt. On one staging stack that filled the volume and poisoned the store ([#3179](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3179)).

  VTA collector (vta-service/src/messaging/collector.rs):
  - an identifier is resolved before its keys are loaded, so one that does not resolve loads nothing;
  - after 6 failures to resolve in a row it is parked: tried every 6 hours, with one warning naming the delete command;
  - a pass where nothing resolves (two or more tried) counts as an outage, which counts only towards parking after 36 such passes;
  - a held session closes after 3 failed resolutions (or 36 outage passes), counted at most once per retry interval;
  - nothing deletes an identifier for not resolving.

  VTA delete: vta/webvh/dids/delete now answers its declared notFound code for a DID it does not hold. It keeps details.reason not_found.

  VTC room purge (vtc-service/src/rooms/community_lifecycle.rs):
  - the retirement of the room's DID is asked before the served log goes, and the outcome is recorded first; it never holds the purge;
  - notFound, in either the declared or the older form, counts as retired;
  - a pending retirement is retried by the lifecycle worker (5 minutes doubling to a day; daily after a refusal);
  - rooms removed earlier are picked up;
  - a new action-list item, rooms.didRetirement.review (vtc.rooms.manage), is raised on a refusal or a day without an answer. It carries the fix command; approve retries, decline dismisses, and it closes by itself on success.

  How a room's owner retires its identity in the end (rooms/owner/retire/0.1, VTI-KEY-064, VTI-VTA-021) follows separately.



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.21.0...vtc-audit-v0.24.0) — 2026-12-16


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.19.0...vtc-audit-v0.21.0) — 2026-12-14


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.18.0...vtc-audit-v0.19.0) — 2026-12-13


### Added

- **git-ns**: Serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters ([#3260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3260))

* feat(git-ns)!: serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.16.0...vtc-audit-v0.18.0) — 2026-12-08


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.15.0...vtc-audit-v0.16.0) — 2026-12-06


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.14.0...vtc-audit-v0.15.0) — 2026-12-05


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.12.0...vtc-audit-v0.14.0) — 2026-12-03


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.11.0...vtc-audit-v0.12.0) — 2026-12-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.8.0...vtc-audit-v0.11.0) — 2026-12-01


### Added

- **vtc**: Entering an opt-in room and posting anonymously to an event's board (VTI-EVT-246, 252) ([#2881](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2881))

Pins and serves the five tasks of trustoverip/dtgwg-trust-tasks-tf#1428, closing
  the two Appendix F.5d rows dtgwg-vti-spec#144 recorded.

  Opt-in rooms (vtc/events/attachments/{enter,leave}/0.1, VTI-EVT-244, 246): a
  registrant going on a hidden roster enters by their own signed request, as the
  identifier they registered by — the one they are a member by, or a persona's —
  naming the digest of the disclosure they were shown. Each entry is kept as the
  source of an admission the room bindings' reconciler offers to that identifier:
  an opt-in room is read as a binding of `event:<eventId>` whose members are its
  entries that still stand, so offers, sources and removals keep one owner. An
  entry ends on leaving, on its registration being withdrawn, removed or no longer
  going, or on the room being detached, and once ended it is gone for good — a
  registrant who registers again is not readmitted without asking. A persona whose
  entry stands lists and accepts its own offer (vtc/rooms/offers/*). Nothing about
  an entry is answered to anyone; it is audited by attachment only.

  Anonymous event boards (vtc/boards/anonymous/{propose,note,withdraw}/0.1,
  VTI-EVT-251, 252; vetting-pcs, under `[events] anonymous`): a one-time key, a
  fresh attestation to the event's identity bound to the document and recorded as
  carried, and a registration going that holds its tag. The post is kept by its
  tag, which holds the registration to the board's idea limit and note rate and
  lets only the same tag withdraw it; every reader sees the author as `{}`, and
  the tag is never shown. Audited by post, never by tag or member.

  Every declared refusal is driven and asserted (error-code census, no baseline
  growth); conformance witnesses for all five; `enter` and `note` classified as
  mutating in the MCP guard.



## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.7.0...vtc-audit-v0.8.0) — 2026-11-28


### Added

- **vtc**: Community events phase 2 — invitations, links, opt-outs, announcements, partners, the event notification ([#2846](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2846))

Implements VTI-EVT-100 – 135 and the `event` notification kind (VTI-NTF-064 – 067).

  - Pins vtc/events/{create,update,show,list,mine/list,registrations/*} at 0.2 (0.1 no longer
    served) and the new 0.1 tasks invitations/{send,list,respond}, invitations/links/{create,
    revoke,redeem}, optouts/{set,list}, announcements/{send,list}.
  - Invitations: one per member per event carrying the member's answer (going/maybe register,
    decline registers nothing); audience invitations under `invite: notify|expect` by the events
    sweeper; host and member invitations widen who may see the event; links with 256-bit codes
    kept only as their SHA-256 digest, answered once and not recorded for redelivery, every
    failure `linkInvalid`; opt-outs per event and per calendar.
  - The `event` notification: the notice row first, the events sweeper its only sender through
    the durable member push; a revision per sequence change, a withdrawal on cancel, revocation or
    leaving the audience; the invitee re-checked before each offering revision; membership,
    directory and group changes kick the sweeper. `vta_sdk::notifications::KIND_EVENT`.
  - Announcements: no sequence change, never in a notification, per-event daily limit.
  - Partners: audience.partners checked (partnerInvalid); a partner's member's presentation is
    verified before the event is looked up (elections::presentation, now built without `voting`);
    partner registrants keyed by DID and counted as othersGoing, never on the roster.
  - Console: invite mode, members-may-invite and partners in the editor; an Invitations tab
    (invitations, invite, links shown once, announcements). Portal: an Invitations tab, opt-outs,
    announcements on the event page, `#/events/join/<code>`.

  Known gaps against the specification, reported for the divergence register: publish/0.1 and
  cancel/0.1 answer the event without invite, membersMayInvite and audience.partners (no 0.2
  versions exist); a partner's member cannot withdraw (withdraw/0.2 carries no presentation,
  VTI-EVT-037/135); a host cannot revoke an invitation (VTI-EVT-103, no task).

- **vtc**: Community events, phase 1 — calendars, events, registrations, hosts ([#2840](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2840))

* wip(vtc): events phase 1 groundwork (capability, keyspace, domain module, pins)



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.2.0...vtc-audit-v0.7.0) — 2026-11-18


### Added

- **vtc-service**: Store and serve an uploaded community logo ([#2751](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2751))

* feat(vtc-service): store and serve an uploaded community logo

  A community can now upload its logo, and the VTC serves it from its own
  origin, so it shows in the console, the member portal, both sign-in
  pages and the default landing page wherever the VTC is hosted.

  Before this, the logo was only the profile's `logoUrl`. Those pages are
  served with `img-src 'self' data:`, so a logo at any other address was
  never drawn, and a deployment with nowhere on the VTC's own origin to
  put a file (a hosted VTC, say) had no logo at all: a filesystem website
  must have its own host, and `admin_ui.members_dir` is a snapshot that
  stops following the daemon on every upgrade.

  What it adds:
  - `vtc/community/logo/update/0.1` (pinned in `vti-specs-vtc`): an
    administrator (`vtc.surface.admin`) sends a PNG, JPEG or WebP, or
    `image: null` to remove the logo. The community re-encodes it as a PNG
    of at most 512 px (`directory::images::reencode_logo`, sharing the
    directory's decoding and its bounds), dropping all metadata and any
    bytes after the image data, and stores it in the `community` keyspace,
    which is backed up. 20 changes per administrator per hour, one
    re-encoding at a time, audited as `CommunityLogoUpdated` by digest.
  - `GET /v1/community/logo`: public, like `public-profile`. Served from
    memory against a small record read, with a fixed `Content-Type`,
    `nosniff`, `default-src 'none'; sandbox`, an `ETag` and `304`. Bytes
    that do not match their record are never served.
  - A `logo` member (`url`, `sha256`, `mediaType`, `width`, `height`) on
    the public profile and on `/v1/member/me`'s `community`. Every page
    draws it in preference to `logoUrl`, which is unchanged.
  - Console: a Logo card on the Community profile page. It rasterizes an
    SVG in the browser, from a `data:` URL inside an `<img>` where it runs
    no script, so no SVG is ever sent or stored. The Logo URL field now
    says when these pages will not draw the address it holds.

  Design note: docs/05-design-notes/vtc-community-logo.md.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-audit-v0.1.0...vtc-audit-v0.2.0) — 2026-11-15


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vtc-audit-v0.1.0) — 2026-11-14


### Changed

- **vtc**: Vtc-audit leaf crate, one regorus engine, typed error codes, trust_tasks split, AdminActor ([#2728](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2728))

* refactor(vti-common)!: move the VTC's audit-event vocabulary to a new vtc-audit leaf crate


