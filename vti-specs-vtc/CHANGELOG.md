# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.20.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.20.0...vti-specs-vtc-v0.20.1) — 2027-01-02


### Added

- **vtc**: Count a witness credential about a relationship DID, where the member proves it controls it ([#3689](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3689))

* feat(vtc): count a witness credential about a relationship DID with its proof of control

  Serve vtc/members/personhood/assert 0.3 beside 0.2. Its relationshipProofs let a witness credential about a relationship DID count where that DID signed for this community, member, challenge and credential. Neither the entry nor the link between the two DIDs is kept, and the shipped personhood policy says so.

  A missing or different challenge is answered with presentationInvalid, a challenge opened for another member with challengeExpired, and a refusal by the policy names the witness credentials that did not count and why.

- **vta-service**: Read an election at vta/pcs/voter/read/0.9, and keep what the member was shown ([#3659](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3659))

* feat(vta-service): read an election at vta/pcs/voter/read/0.9, and keep what the member was shown

  - `voter/read/0.9` signs `vtc/elections/show/0.9`, the first version that can
    say a vote is a small group vote and not secret (VTI-VOT-067). Every earlier
    version is served as before.
  - `voter/register/0.6`, `vote/0.6` and `vote-encrypted/0.6` refuse a manifest
    with a digest in place of a text: it has the digest of the whole one, and
    only the whole one says what the member votes on (VTI-VOT-014).
  - Registering keeps the crowd floor the member was shown, where the client says
    it, and refuses another later. `voter/receipts/list` answers the digest and
    the floor the ticket was taken for (VTI-VOT-011, VTI-VOT-066).

- **vtc**: Ask administrators to acknowledge a backup imported on the host ([#3641](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3641))

vtc admin import-backup replaces the whole access list with nobody's approval,
  and until now only the audit log said so. The import now raises an acknowledge
  item in the community it leaves behind, before it counts as complete, and every
  administrator of that community is asked (VTI-VTC-023).

  The record is vtc/operator/offline-write/0.3, which has a value for the command.
  All offline commands are recorded under it; an item stored under 0.1 or 0.2 is
  shown as 0.3.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.19.1...vti-specs-vtc-v0.20.0) — 2026-12-31


## [0.19.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.19.0...vti-specs-vtc-v0.19.1) — 2026-12-27


### Added

- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.18.0...vti-specs-vtc-v0.19.0) — 2026-12-23


### Added

- **vtc-service**: Show administrators whether an election's ballot box is answering (vtc/elections/show/0.7, list/0.6, VTI-VOT-051) ([#3445](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3445))

The community already watched each election's ballot box ([#3441](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3441)), but said so
  only in its logs and the action list: the election itself read `registered` or
  `voting` throughout. trust-tasks-tf #1649 adds the members that carry it, and
  this serves them.

  - Pins vtc/elections/show/0.7 and list/0.6; show/0.6 and list/0.5 stay served,
    answered without them.
  - show/0.7 carries `ballotBox` to a holder of vtc.elections.manage only
    (`store::ballot_box_view`): when the box last answered, the outage it is in
    (the registration's delivery while that is pending), when it said it holds
    no such election, the last probe, and under `attention` the trouble
    `store::box_trouble` finds — the same function the action list raises
    `elections.ballotBox.review` from, so the two cannot disagree. Text members
    are bounded to the schema.
  - list/0.6 carries `ballotBoxAttention` per election, for the same callers.
  - vtc-client moves to show/0.7 and list/0.6; cnm `elections show` prints the
    ballot box and what to do, `elections list` flags the election; vtc-mcp's
    workflow reads show/0.7.
  - The console shows a Ballot box card on the election (with the remedy per
    reason) and a warning in the list.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.17.0...vti-specs-vtc-v0.18.0) — 2026-12-19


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



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.16.0...vti-specs-vtc-v0.17.0) — 2026-12-18


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.15.0...vti-specs-vtc-v0.16.0) — 2026-12-17


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.14.1...vti-specs-vtc-v0.15.0) — 2026-12-16


### Added

- **sealed-transfer**: Trust Tasks carry the v3 ML-KEM-1024 recipient key ([#3327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3327))

The follow-ups to sealed transfer v3 (#3270, trust-tasks-tf #1558): every
  Trust Task that names a sealed-transfer recipient now carries an ML-KEM-1024
  key at its new version, so v3 is reachable end to end.

  - provision/integration/0.5: the holder's VP carries `mlKem1024Key` under its
    proof; the VTA seals v3 to it, and the holder refuses any other version. A
    VP naming both `kemKey` and `mlKem1024Key` is refused.
  - vta/attestation/mnemonic-export/1.3: a request may carry `mlKem1024Key`
    (at most one KEM key); the seed is sealed v3 to it.
  - keys/import-wrapping-key/0.3: the wrapping key publishes `mlKem1024Key`
    beside `kemKey`; the custodian opens v1, v2 and v3. Producers seal v3 when
    it is present (`Recipient::for_published_key`), and the DidSigned v3
    assertion binds the wrapping key's ML-KEM key.
  - vtc/storage/credentials/recipient/0.4: the community publishes an
    ML-KEM-1024 key derived from its signing seed and opens v3 blocks; `cnm`
    asks 0.4, then 0.3, then 0.2.
  - `RequestedSuite::V3`, and v3 in `open_bundle_by_version`.
  - `--suite v1|v2|v3` on `vta`/`pnm bootstrap provision-request` and
    `bootstrap request` (`cnm` too); `ProvisionRequestBuilder::sealed_transfer_v3`.
    Requests stay v2 by default: v3 is opt-in.
  - `[crypto] min_sealed_transfer_version = 3` is accepted, with a boot warning
    naming what it refuses (every external credential among them: no DID
    publishes an ML-KEM-1024 key to seal to).
  - Docs: the floor (security model, post-quantum design note), the suite
    choice in provision-integration, and the VTC note on storage credentials:
    the floor that matters for a `vta` config is the community's VTA's, which
    at 2 refuses a community whose DID publishes no X-Wing key.



## [0.14.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.14.0...vti-specs-vtc-v0.14.1) — 2026-12-13


### Added

- **vtc**: Serve vtc/storage/credentials/recipient/0.3 for long verification methods ([#3258](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3258))

Pins and serves `vtc/storage/credentials/recipient/0.3` (trust-tasks-tf
  #1552, under #1541's DID URL rule): 0.2's answer with `verificationMethod`
  bounded at 8,192 characters instead of 1,200.

  - 0.1 and 0.2 stay served. A verification method longer than 1,200
    characters is refused there (`taskFailed`, naming 0.3) rather than
    answered outside the version's own schema.
  - `cnm` asks 0.3 first, then 0.2 from a community that does not serve 0.3,
    then seals under v1 as before.
  - Conformance row (a 2,000-character method at 0.3), spine proof row, and
    `the_recipient_method_bounds_are_the_pinned_schemas`, which holds the
    handler's 1,200 to the 0.1 / 0.2 schemas and 8,192 to 0.3's.

  The console still asks 0.1 (`admin-ui/src/lib/storage-api.ts`); it moves
  with the next wire regeneration.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.13.1...vti-specs-vtc-v0.14.0) — 2026-12-12


### Added

- **sealed-transfer**: Trust Tasks carry the post-quantum v2 recipient key ([#3184](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3184))

* feat(sealed-transfer): Trust Tasks carry the post-quantum v2 recipient key

  Pins provision/integration/0.4, vta/attestation/mnemonic-export/1.2,
  keys/import-wrapping-key/0.2, keys/import/0.3 and
  vtc/storage/credentials/recipient/0.2 from trustoverip/dtgwg-trust-tasks-tf#1518's
  branch, and serves the VTA's four:

  - provision/integration/0.4: the holder's VP carries kemKey (derived from its
    seed), the VTA seals v2 to it, and the holder refuses a v1 bundle.
  - vta/attestation/mnemonic-export/1.2: a kemKey is sealed v2 to.
  - keys/import-wrapping-key/0.2: an X-Wing key pair is generated with every
    wrapping key and held like its private half; every opener opens v1 or v2
    by the armor's version, and clients seal v2 when kemKey is present.
  - keys/import/0.3: served without privateKeyJwe; 0.1/0.2 and their JWE
    opener stay until they are unpinned.



## [0.13.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.13.0...vti-specs-vtc-v0.13.1) — 2026-12-08


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.12.0...vti-specs-vtc-v0.13.0) — 2026-12-01


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.11.0...vti-specs-vtc-v0.12.0) — 2026-12-01


### Added

- **vtc**: An anonymous feedback form shows its verification key (VTI-EVT-313) ([#2919](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2919))

* feat(vtc): an anonymous feedback form shows its verification key (VTI-EVT-313)

  feedback/show/0.2 (tt-tf #1447) shows, in an anonymous form's anonymity
  and to every reader, the community's verification key for class
  credentials and its deployment label - read from the same issuer
  vtc/events/classes/show answers from - beside the form's identity, class
  and floor. A respondent's agent then enrols for the form's class and
  attests under it with nothing else, so a guest or a persona needs no
  credential of the period to learn the key.

  - Pin and serve feedback/show 0.2 beside 0.1; 0.1 is still answered,
    without the key, for the console and portal that send it.
  - The eventFeedback notification opens a form with show/0.2
    (vta_sdk::notifications::EVENT_FEEDBACK_OPEN_WITH).
  - Conformance witness for show 0.2; test
    vti_evt_313_an_anonymous_form_shows_its_verification_key enrols for the
    form's class from what 0.2 shows alone.

- Anonymous feedback answers and anonymous seats through the member's VTA (VTI-EVT-295, 309, VTI-CAL-083) ([#2917](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2917))

* feat: anonymous seats through the member's VTA (VTI-EVT-309)

  On an event whose roster is anonymous a registrant reserves and releases
  a seat in a session by a fresh attestation whose tag the registration
  holds, in a document signed by a key made for it alone.

  - vtc-service serves vtc/events/sessions/seats/anonymous/{reserve,release}
    0.1 (vetting-pcs, [events] anonymous): the attestation checked before
    any registration is read, a key the community knows refused
    signerKnown, then the same seat rules the identified task uses, now
    one shared hold_seat. The hosts see a count, never which registration
    holds a seat; the tag is never shown or audited (VTI-EVT-310, 311).
  - vta-service's vta/pcs/member/attest/0.2 makes seatReserve and
    seatRelease: the payload names the session, never the event, bound
    to the seat operation, the document id and a one-time key.
  - vtc-mcp names the attest 0.2 -> vtc_send_signed path for both.
  - Census: 20 error-code witnesses and 2 conformance witnesses.

- Event feedback forms (VTI-EVT-290 – 299) ([#2911](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2911))

Feedback forms after an event, at the community (vtc/events/feedback/* 0.1,
  VTI-EVT-290 – 299, VTI-NTF-076).

  - A form's respondents are the parties with a recorded check-in for what it
    is for (VTI-EVT-291): a member by directory entry, a persona, guest or
    partner's member by the identifier they registered as, and on an
    anonymous event the registration's tag. One answer each, changeable and
    withdrawable while the form is open.
  - The mode is fixed when the form is made (VTI-EVT-292): identified,
    hostsOnly (the respondent held only as the answer's key, never shown or
    audited) or anonymous; absent, anonymous where [events] anonymous is on
    in a vetting-pcs build, else hostsOnly.
  - A form opens when its event or occurrence ends and closes when its hosts
    close it or at closesAt, at most 30 days later (VTI-EVT-293). Opening is
    done only by feedback::ensure_opened, from every handler and the events
    sweeper, which also records and is the one sender of the eventFeedback
    notification (VTI-NTF-076): community, form id and opening task, nothing
    else; lapsed on answer or closesAt, withdrawn on close or when the
    check-in goes first; none on an anonymous event.
  - Results to hosts alone, withheld under hostsOnly and anonymous until
    closed, text answers ordered by digest, respondents only when identified
    (VTI-EVT-297). Answers, issuance records and notices are deleted on the
    retention schedule, counts kept (VTI-EVT-298). Audit by the form's
    reference alone, the community as actor unless identified (VTI-EVT-299).
  - Anonymous forms (vetting-pcs, experimental): the form's own PCS identity
    and class feedback/<formId> (VTI-EVT-295), opened only at the floor of
    check-ins (VTI-EVT-296); enrol issues the form's credential blind once
    per respondent - signed as the check-in's identifier, or on an anonymous
    event by an attestation whose tag a checked-in registration holds;
    anonymous/answer verifies an attestation to the form's identity under
    its class, by a key made for that document alone, held by tag.

- **vtc**: A resource's guest link (VTI-RES-013, 014) ([#2910](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2910))

A resource offering the `guests` tier now has a guest link, and the
  `guests` tier is reachable.

  - vtc/resources/create, update, show and list move to 0.2 (0.1 no longer
    served; nothing sent it). `Resource` gains `link`, answered to the
    resource's managers only.
  - The link (an https trigger link, a 256-bit code) is issued when an
    active resource first offers `guests`, and revoked when `guests` is
    withdrawn or the resource is retired (`Resource::settle_link`).
  - `update` with `rotateLink: true` issues a new link and revokes the old
    in the same change; refused `tiersInvalid` without `guests`
    (`Resource::rotate_link`).
  - Only the current link's code places a guest (`Resource::link_matches`):
    a stale or revoked code is answered as a resource the caller may not
    book (`notFound`) in show, list, slots/list and bookings/book, and
    `list` shows a guest the linked resource alone. Bookings made with a
    revoked code stand.
  - A change to the link is audited as linkIssued / linkRotated /
    linkRevoked, never with the link.

- **vtc**: Event sessions, speakers and seats (VTI-EVT-300 – 312) ([#2912](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2912))

An event may now be a programme: sessions held as child records of one
  event, the parties asked to speak at them, and the seats of a session
  whose room is limited (community_events::sessions, the
  vtc/events/sessions/* and vtc/events/speakers/* 0.1 tasks).

  - Sessions are minute offsets from the event's start and a duration,
    so they move with the event; vtc/events/update refuses a when that
    leaves one past the end (sessionOutsideEvent) and making an event with
    sessions a series (recurrenceInvalid). A series takes none; an event
    holds at most 200. Registration, tickets, check-in and attendance stay
    the event's (VTI-EVT-301).
  - A session may name an accepted resource booking held for its event as
    its room (no two overlapping sessions in one booking, never more seats
    than the room) and the event's own attachments (VTI-EVT-304). A change
    of time, place or access raises a published event's sequence; removing
    a published event's session cancels it and releases its seats.
  - Access details reach a registrant going (holding a seat where the
    session has seats) and accepted speakers, from the event's revealAt;
    the booking only the hosts (VTI-EVT-302).
  - Speakers are named only after accepting by a request signed as the
    identifier the hosts named - a membership, persona or guest DID, never
    a host's act or the portal key. The eventSpeaker notification
    (VTI-NTF-077) is recorded before it is sent, withdrawn when the hosts
    end the request or the session goes, and lapses on the party's own
    answer (sessions::notices, one sender on the events sweeper).
  - Seats are reserved under the events write lock and released by
    put_registration the moment a registration stops being going. Who holds
    one follows the roster setting (VTI-EVT-310). The anonymous seat tasks
    are not served yet: an anonymous event's seat requests answer
    anonymousEvent.
  - Audit by the session's reference only (VTI-EVT-311); nothing records
    who read the programme (VTI-EVT-312).

  vta-sdk gains KIND_EVENT_SPEAKER (recognised, never relayed). vtc-mcp
  labels the families and refuses speakers/accept|decline under a portal
  key with the signer path; the guard classifies reserve as mutating.

- Find-a-time — the member's VTA answers scheduling polls (VTI-EVT-274 – 276, VTI-CAL-062 – 066) ([#2907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2907))

Phase 9's first item (design note decision 19), against dtgwg-vti-spec
  #156 and trust-tasks-tf #1437.

  Community (vtc-service):
  - polls/answer and polls/show move to 0.2 (0.1 no longer served; the
    console and portal were the only senders and now send 0.2).
  - An answer carries `answeredBy` (`member` when absent), held on
    PollAnswers::answered_by and told only to that member: `answeredBy` in
    the answer's response, `myAnswersBy` in polls/show. Counts and the
    `voters` setting treat both alike (VTI-EVT-275).
  - An agent's answer replaces only the agent's earlier answers, and once
    the member has answered themselves it is refused with `memberAnswered`
    for good (VTI-EVT-276, polls::may_replace).
  - community_events::poll_notices is the one sender of the new
    `schedulingPoll` notification (VTI-EVT-274, VTI-NTF-075): a row per
    member the audience admits while the poll takes answers, recorded
    before it is pushed on the durable member push, withdrawn when the poll
    closes or the member leaves its audience; a never-queued withdrawal is
    dropped. It carries only the community, the poll's identifier and
    polls/show/0.2 — no period, never relayed. Run by the events sweeper
    and kicked on poll create and close.

  VTA (vta-service):
  - vta/calendar/polls/settings/set and show 0.1: the principal's choice,
    per community, to let the VTA answer that community's polls — off until
    made, `syncOff` without sync, `contextUnknown` for an `alsoCount`
    context the VTA does not hold or the caller has no standing in, audited
    (VTI-CAL-062, VTI-CAL-071).
  - operations::poll_answering::settle, after each sync pass (the one retry
    owner) and when the choice is turned on: learns of a poll only from a
    held `schedulingPoll` notification addressed to the membership
    identifier (VTI-CAL-063), reads it with polls/show/0.2 and answers with
    polls/answer/0.2, `answeredBy: agent`, both signed as that identifier.
    answers_for is VTI-CAL-064 (going / hosted -> no; maybe / pending /
    waitlisted -> ifNeedBe; else yes; notified-only, cancelled and action
    items never count); only one answer per time leaves the VTA
    (VTI-CAL-066). A poll is given up for good on `myAnswersBy: member`,
    `memberAnswered`, a closed poll or notFound.
  - The context purge takes the choices and per-poll records with it.

  SDK and CLI:
  - vta_sdk::notifications::KIND_SCHEDULING_POLL (recognised, never
    relayed), the two settings task constants, retry_safety rows,
    VtaClient::calendar_polls_settings_{set,show}, OpenAPI wrappers moved
    to polls 0.2.
  - pnm calendar polls show|set.

- **vtc**: Bookable resources (VTI-RES-001 – 063) ([#2908](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2908))

The community's rooms, equipment and vehicles, booked by its members — for
  an event or standalone — as the VTI Community Resources chapter requires
  (trustoverip/dtgwg-vti-spec#157), serving the ten vtc/resources/* 0.1 tasks
  of trustoverip/dtgwg-trust-tasks-tf#1438.

  A resource is a community-owned booking page (VTI-RES-010, 011): its
  availability, buffers, notice, horizon and the three proven tiers are read
  with the booking pages' own code (booking::read_availability,
  meeting_types_problem, rule_admits, needs_approval, now pub(crate) interval
  helpers); only a booking of any length within the resource's bounds,
  starting on its step, is its own (resources::Offer).

  - Authority: Capability::ResourcesManage (vtc.resources.manage) unqualified
    or qualified by ResourceQualifier::Resource (resource:<id>) (VTI-RES-002).
    Managers' acts and booking for an event take the signer's own key, never
    a member portal's (VTI-RES-063).
  - Bookings: for an event by its host, taking the event's span or one
    occurrence's (VTI-RES-012, 020); standalone by a booker the tiers admit. A
    member's standalone booking is an event of its own — a booking event with
    audience `parties`, roster hidden, unlisted, the member its only host and
    registered going — so it reaches their calendar (VTI-RES-023). Conflicts
    checked under the events' write lock, buffers around every live booking;
    a pending booking holds its slot (VTI-RES-021, 022).
  - A booking follows its event (VTI-RES-040, 041): vtc/events/update,
    occurrences/update and series/split move or carry it, refusing
    resourceTaken before any write when the resource is not free; cancel,
    delete and a cancelled occurrence release it; retire releases a
    resource's.
  - Capacity (VTI-RES-030): publish and a published event's capacity change
    refuse resourceCapacityExceeded; booking and approval capacityExceeded;
    lowering a room below an event booked into it capacityBelowBooked
    (VTI-RES-004).
  - Disclosure (VTI-RES-050 – 052): a booking is read by the resource's
    managers, its booker and its event's hosts, an event only by its id;
    everyone else sees merged, buffered booked intervals and free slots.
  - Retention (VTI-RES-061): resources::sweep, hourly in the events sweeper.
  - Stored in the events keyspace beside the events a booking follows, under
    the same lock (res:, rbk:, rbkr:, rbke:, rbkb:).

  Pins the ten tasks and refreshes the four events bundles that gained
  resource codes in place (update 0.4, publish 0.4, occurrences/update 0.1,
  series/split 0.1). Every declared code is witnessed by a test in
  tests/it/resources.rs; conformance witnesses for each task.

  Not built: console and portal screens for resources, and a guest link — the
  Resource wire carries no link, so the guests tier admits nobody yet.

- **vtc**: Team booking pages (VTI-BKG-060 – 067) ([#2893](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2893))

A booking page can now be a team page: its owner names up to seven other
  active members to host it with them, and a mode fixed when the page is
  created (tt-tf #1434, dtgwg-vti-spec #152).

  - A member hosts only by their own acceptance, signed as their membership
    identifier (`vtc/booking/pages/hosts/accept/0.1`). Until then nothing is
    offered or booked for them, no busy time is taken from their agent, and no
    booker sees them (VTI-BKG-061). A host or invitee leaves with
    `pages/hosts/leave/0.1`; the owner cannot, and deletes the page instead.
  - Each accepted host is free for a slot by their own buffers, events and
    busy time alone (VTI-BKG-062, 065). A `roundRobin` page offers a slot where
    one host is free, and the community picks the host: fewest bookings on the
    page not yet started, then the earliest acceptance, the owner first
    (VTI-BKG-063). A reschedule keeps the host where they are free. A
    `collective` page needs and books every accepted host (VTI-BKG-064).
  - A booking's hosts are the hosts it books and the owner. Each holds a
    `going` registration, so the booking reaches their agent, and each may
    read and cancel it; a team page's other hosts may not (VTI-BKG-067).
  - A host who leaves, is removed (`pages/update` `removeHosts`) or leaves the
    community has their busy time discarded. Their round-robin bookings that
    have not started move to another free host, keeping the event and raising
    its `sequence`, or are cancelled; they are dropped from collective
    bookings (VTI-BKG-066).
  - Only the owner changes or deletes a team page (VTI-BKG-060).

  `vtc/booking/pages/create`, `update`, `show` and `list` move to 0.2, and 0.1
  is no longer served: 0.1 is deprecated upstream. The console and portal pages
  from PR 2888, their vta-sdk OpenAPI wrappers (renamed `BookingPages*01` to
  `*02`, with `BookingPagesHosts{Accept,Leave}01` added) and the manifest and
  list-limit tests move with it. The booking `notFound` witnesses from PR 2889
  follow show and update to 0.2; the team tasks' own `notFound` codes are
  witnessed beside them.

  Inviting a member sends them no notification, because no notification kind
  carries one; the invitee finds the page with `pages/list` (`mine`).

- **vtc**: A booking's audience is its parties (VTI-BKG-050) ([#2884](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2884))

A booking admits only its page's host and its booker, but an event's
  audience could name only members, groups and roles, so a booking was
  answered with audience `members` — untrue to anyone reading the event.

  - Pin vtc/events/show and vtc/events/list 0.5 (trustoverip/dtgwg-trust-tasks-tf#1430)
    and serve them in place of 0.4; the console and portal send 0.5.
  - A booking's audience is stored and answered as `parties` (event_wire
    overrides any older record), and it is listed and shown to its parties
    alone; to anyone else show answers its declared `notFound`.
  - An `Event` older than _shared/0.5 cannot carry `parties`, so
    vtc/events/update, publish and cancel refuse a booking; it is
    rescheduled and cancelled with vtc/booking/bookings/* (VTI-BKG-052).
  - The console shows a booking as such instead of the event editor.

- **vtc**: Booking pages (VTI-BKG-001 – 053, VTI-CAL-060, 061) ([#2879](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2879))

* feat(vtc)!: booking pages (VTI-BKG-001 – 053)

  Phase 7 of the events plan, at the community: a member's page where others
  book time with them ("book a meeting with me"), on the eleven vtc/booking/*
  0.1 tasks, now pinned in vti-specs-vtc.

  - Pages (pages/create, update, delete, show, list): meeting types, weekly
    availability in the host's IANA zone with dated exceptions, and per meeting
    type a rule for each tier that may book it (VTI-BKG-001 – 004, 010, 011,
    020, 021, 030). The events policy is asked last, with input.operation
    bookingPageCreate / bookingPageUpdate (VTI-BKG-002, VTI-EVT-080). The page's
    link is a trigger link whose handle is the page's link code, shown to the
    host only (VTI-BKG-004).
  - Tiers are proven, never asserted (VTI-BKG-031): membership; else a partner's
    membership credential, verified before the page is read, or a relationship
    in force; else the page's link code. Guests need approval unless the host
    turned it off (VTI-BKG-032).
  - Slots (slots/list): within the tier's availability and the page's, the
    notice, horizon, daily cap and booker limit, clear of the buffers around
    every booking on the host's pages, the host's events and the busy time
    their agent supplied; nobody is told why a slot is not offered
    (VTI-BKG-021, 022, 041).
  - Bookings (bookings/book, reschedule, cancel, list): a booking is an
    unlisted meeting in the community calendar with a hidden roster, run by the
    page's host alone and admitted by nobody's audience; the booker is
    registered going (or pending), and the host too, so vtc/events/mine/list
    carries it to both agents. Booking holds the events write lock across the
    check and the write; a second booking of a slot is slotTaken with the next
    free slots. A reschedule moves the event and raises its sequence; a
    cancellation cancels it (VTI-BKG-050 – 053).
  - Busy time (busy/put): only from the host's membership identifier, merged,
    on quarter hours, at most ninety days ahead; it replaces the last, an empty
    supply withdraws it, and it is read only as an absence of slots
    (VTI-BKG-040, 041, VTI-CAL-061).
  - Deleting a page, or its host leaving the community, cancels every booking on
    it that has not started (VTI-BKG-003).

  Every declared refusal is witnessed in tests/it/booking.rs; each task has a
  conformance witness. vti-mcp-common classifies `book` and `reschedule` as
  mutating.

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

- **vtc**: Scheduling polls and public event pages (VTI-EVT-270 – 273, 280 – 282) ([#2878](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2878))

Phase 6, server side completed. Pins and serves vtc/events/polls/{create,show,answer,close}/0.1
  and vtc/events/publication/set/0.1 (tt-tf, already on trusttasks.org).

  - Polls: two to thirty candidate times put to an audience, answered yes / ifNeedBe / no. Opened
    by whoever runs the calendar (never a portal key); seen by its creator, the calendar's runners
    and the members its audience admits; answered only by those members, a later answer replacing
    the earlier. Who sees who answered what is `voters`, fixed at creation: visible, hostsOnly, or
    hidden (its creator included); counts and a member's own answers always shown (VTI-EVT-271).
  - Closing names the chosen time and, with createEvent, makes a draft of the poll's kind, in its
    calendar, at that time, with its audience, through the same `make_draft` that
    vtc/events/create now uses, so every create check applies (VTI-EVT-272). A closed poll's
    answers are deleted by the events sweeper after answers_retention_days, its counts kept
    (VTI-EVT-273).
  - Public pages: a calendar's runners or an event's hosts set publication. Public events are
    projected on every read to GET /v1/events/public.ics (RFC 5545) and
    GET /v1/events/public.jsonld (schema.org Event data for the website), unauthenticated and on
    the governed chain (per-IP limiter), listed in REST_EXCEPTIONS and GOVERNED_UNAUTH. Only
    published or cancelled, listed events whose audience is every member with no rule; cancelled
    shown as cancelled until it ends; never access details whatever their own `public`, never a
    registrant or host, no count (VTI-EVT-280, 281); gone from the next read once no longer public
    (VTI-EVT-282).

- **vtc**: Meetings — agenda, chair and secretary, quorum, motions, minutes, action items (VTI-EVT-255 – 268) ([#2876](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2876))

Phase 6, second part. Pins and serves the twelve vtc/events/meeting/*/0.1
  tasks (tt-tf, already on trusttasks.org). A meeting is an event of kind
  `meeting`; every meeting task refuses any other kind (notAMeeting).

  - Agenda (agenda/update): the ordered list, replaced whole; named items keep
    their identity. Chair, secretary or hosts; never once cancelled.
  - Chair and secretary (roles/appoint, roles/remove): appointments, a grant on
    the holder's entry of the new capabilities vtc.events.chair /
    vtc.events.secretary at `event:<id>`, appointed by a host and covered by the
    granter still hosting the meeting; reviewed in the eventGrants list with
    hosts. Read from the appointment only, never a role's ceiling.
  - Quorum (quorum/set, quorum/show): a count or a rounded-up percentage of the
    registrants going or of the active members holding a role, set before the
    meeting starts, read from the check-ins on every read (the roll call is the
    check-ins, VTI-EVT-258); a persona, guest, partner's member or anonymous
    registration never counts over a role (VTI-EVT-259). Counts only to hosts
    and registrants going.
  - Motions (motions/open): chair or host holding vtc.elections.manage, while
    the meeting runs and quorum is met; the election goes through the
    registrar's checks with roll rule `listed` (the members present at
    opening), voting open now and closing by the meeting's end, binding false.
    The motion is recorded naming its election before the election is created,
    and dropped if creation fails. Behind `voting`; without it, templateInvalid.
  - Minutes (minutes/record, minutes/approve): the secretary or chair records a
    room record where the meeting has a room, the text otherwise; only the chair
    approves, and approved minutes never change. Audited by reference only.
  - Action items (actions/add, update, list): assignee changes only the status
    (portal key allowed for that); the chair, secretary and hosts change
    anything; `assignedToMe` answers a member's own items across meetings.

  Depends on dtgwg-vti-spec#145, which registers vtc.events.chair and
  vtc.events.secretary in Appendix C.3.

- **vtc**: Event attachments and event boards (VTI-EVT-240 – 245, 250 – 251) ([#2872](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2872))

Phase 6, first part. An event's hosts attach things to it with
  vtc/events/attachments/{add,remove,list}/0.1:

  - room: a community room bound to the event's roster. The group-binding
    reconciler reads it as a binding of group `event:<eventId>`, covering the
    event's active member registrants going (and maybe, with goingAndMaybe) on
    a visible roster: offered admission, the attachment recorded as the
    admission's source, a withdrawal owing the removal of an admission nothing
    else covers (VTI-EVT-240 – 242, VTI-DIR-090 – 093). It stands for
    `[events] room_retention_days` (default 90) after the event ends.
  - optInRoom: on a hidden roster, with its disclosure (VTI-EVT-244). Nobody
    is admitted: no task for a registrant's own request to enter is pinned.
  - board (whose audience is the event), election (a link, VTI-EVT-245),
    material (answered only to hosts and registrants going, VTI-EVT-243).

  vtc/boards/{create,update,show,list} 0.2 are pinned and served beside 0.1:
  a board's audience may be an event — its registrants going and its hosts,
  read live (VTI-EVT-250). Under 0.1 such a board does not exist. An idea's
  election on it is enfranchised by roll rule `listed`. On a hidden roster
  authors are shown only to hosts and the author; on an anonymous one to
  nobody, and the board takes no post (VTI-EVT-251). vtc-client and the admin
  UI stay on boards 0.1 deliberately (allow(deprecated)).

  Also fixes board_wire writing `timetable: null` into a board without one.

- **vtc**: A visible roster names a persona by its identifier (VTI-EVT-230) ([#2870](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2870))

`vtc/events/registrations/list` moves to 0.4 (trustoverip/dtgwg-trust-tasks-tf#1426),
  whose roster item names a registrant by exactly one of `entryId` or `registrantDid`.
  A registration made under a persona is now marked `persona` and, on a `visible`
  roster, named by its persona identifier — never the member's entry — after those
  named by `entryId`. `othersGoing` counts only partners' members and guests
  (VTI-EVT-134, VTI-EVT-153); an anonymous registration is neither named nor counted
  (VTI-EVT-213). 0.3 is no longer served; the console and portal send 0.4, and the
  portal's roster shows a persona by its identifier.

  The OpenAPI renderer in vta-sdk dropped an object's properties when a `oneOf`
  stood beside them (the roster item, and three payloads before it); it now renders
  the object and the choice together as `allOf`.

  Closes the roster half of the Appendix F.5d row for VTI-EVT-230.

- **vtc**: The ticket door (VTI-EVT-173) ([#2868](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2868))

Door staff check tickets with the community's OpenID4VP verifier: vtc/events/checkin/ticket-session/{start,status}/0.1 (trustoverip/dtgwg-trust-tasks-tf#1418) are pinned and served. A door session asks for the event's EventTicketCredential with a nonce of its own; the wallet answers at the existing response_uri; the ticket is refused for the first reason that applies (ticketInvalid, wrongEvent, ticketRevoked, notGoing, ticketUsed) or admitted, recording a check-in with method ticket under the same lock as a used-ticket record, so a ticket admits once (once per occurrence on a series registered as a whole, VTI-EVT-195). Closes the Appendix F.5d divergence for VTI-EVT-173.

- **vtc**: Recurring event series and anonymous drafting (VTI-EVT-190 – 198, 210 – 217) ([#2863](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2863))

Phase 5 of community events. vtc/events create/update/publish/cancel/show/list
  move to 0.4, registrations/* and mine/list to 0.3, checkin/* and access/show to
  0.2; occurrences/update and series/split are new at 0.1. The superseded
  versions are no longer served.

  Series (VTI-EVT-190 – 198): one JSCalendar rule of the subset plus overrides
  keyed by original start, expanded on read only (at most 400 days) in the
  series' zone; one occurrence changed or cancelled without the others;
  registration for the whole series or per occurrence, fixed at publish, with
  capacity, waitlist, access details, door challenges, check-in and attendance
  per occurrence; a cancelled occurrence keeps its registrations and releases,
  admits and counts nothing; "this and following" ends the series with `until`
  and continues it as a linked series carrying registrations and hosts; a
  series' notification states only its next occurrence.

  Anonymous (VTI-EVT-210, 211, 216, 217): experimental, behind
  `[events] anonymous` (config file only, off by default). An audience that
  cannot be proven anonymously is refused first (audienceNotProvable), then the
  setting (anonymityUnavailable). Class credentials, anonymous and persona
  registration and the VTA member engine (VTI-EVT-212 – 215, 218, 230 – 232)
  are pinned but not served, so no member holds a class credential and
  publishing an anonymous event is refused anonymitySetTooSmall.



### Fixed

- Booking, badges, networks and webvh servers answer notFound as declared ([#2889](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2889))

trustoverip/dtgwg-trust-tasks-tf#1433 declared `<task>:notFound` in place
  in 22 task versions whose prose already required it. Each now answers that
  code for a thing the caller may not see, not a generic `taskFailed` with
  reason `not_found`; the `not_found` reason stays beside the code, as
  `task_error_to_reject` keeps it, so a client that does not know the code
  still recovers the typed variant.

  - vtc/booking (bookings/cancel, bookings/reschedule, busy/put,
    pages/delete, pages/show, pages/update) and vtc/badges (show, update,
    promote, retire, awards/offer, mine/accept, mine/decline, mine/show,
    mine/hide, kudos/list, kudos/give): every not-found path goes through
    `helpers::reject_declaring_not_found`, which reads the code off the
    pinned specification (the events module from #2886 now shares it).
  - vtc/badges/kudos/list: a named `badgeId` that is no kudos badge is
    `notFound`, as its specification says, not an empty list.
  - vtc/networks/show (0.2): a network the community holds no membership
    of answers `vtc/networks/show:notFound`.
  - vta/webvh/servers/{domains,reconcile,retire-orphan}: a server this VTA
    has no registration for answers the task's declared `notFound`.
  - Re-pins those 22 bundles from trusttasks.org (payload and response
    schemas unchanged). vtc/networks/show 0.1 is not pinned here.
  - Witnessed: one table test per family in booking.rs and badges.rs, one
    in networks.rs, and one dispatch test in vta-service's webvh module. No
    baseline growth.

- **vtc**: Event tasks answer notFound as their specifications declare ([#2886](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2886))

Every vtc/events/* task whose specification requires `notFound` for an
  event, calendar, registration, poll, occurrence or attachment the caller
  may not see now answers its declared `vtc/events/<task>:notFound`
  (trustoverip/dtgwg-trust-tasks-tf#1429), not a generic `taskFailed` with
  reason `not_found` (VTI-EVT-023). The shared not-found path reads the
  code off the pinned specification, so a task that declares none keeps
  the generic answer; a store-level NotFound is mapped the same way.

  - Re-pins the served vtc/events/* versions whose bundles gained the
    code in place (registry trusttasks.org; payload and response schemas
    unchanged).
  - `optouts/set` now answers `notFound` for an event or calendar the
    caller may not see; it used to record an opt-out against any
    identifier.
  - Witnessed: one table in community_events_not_found.rs drives 44 codes
    (show 0.5's was witnessed by #2884); anonymous/register's in the
    vetting-pcs test. No baseline growth.



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.10.0...vti-specs-vtc-v0.11.0) — 2026-11-28


### Added

- **vtc**: Community events phase 4 — event identity, guests, the door, tickets, attendance (VTI-EVT-140 – 186) ([#2856](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2856))

Pins vtc/events create/update/publish/cancel/show/list 0.3, calendars/* 0.2,
  invitations/links/create 0.2, and the new checkin/{challenge,record,list},
  tickets/show, attendance/show and guests/{register,withdraw} 0.1 (tt-tf #1413);
  the earlier versions are no longer served.

  - Event identity (VTI-EVT-140 – 145): minted from the new `vtc-event` DID
    template through the community's VTA with an `issue-tickets` authority
    credential, before the event is stored (Remote-First: noKeyHolder /
    keyHolderUnavailable store nothing); revoked on cancel and delete, renewed
    at half life.
  - Guests (VTI-EVT-150 – 154): parties who are not members, admitted only by the
    event's `guests` setting (`invited` via a link made `forGuests`, or `open`),
    held to the registration rules, never on the roster.
  - The door (VTI-EVT-160 – 166): 128-bit challenges accepted for 300 s, check-in
    over a challenge, by door staff (hosts or the new `vtc.events.checkin`
    capability at `event:<id>`), or by the registrant where the calendar's
    `selfCheckIn` allows it while the event runs.
  - Tickets (VTI-EVT-170 – 174): `EventTicketCredential` signed by the event's
    identity or the community via keys/sign-document, with a slot in the
    community's revocation list; issued and revoked by the events sweeper.
  - Attendance (VTI-EVT-180 – 186): a per-member, per-calendar monthly tally;
    `eventsAttended` (with `calendarId`, `withinDays`) for badge rules; the
    attendance badge offered as an award.
  - Console Door tab (QR code to the portal's check-in, check-in by name, live
    count), guest/ticket/identity/attendance settings; portal check-in, ticket
    and attendance views.
  - The `event` notification now opens with `vtc/events/show/0.3`.

  Recorded deviations: guests are bounded by an in-memory per-DID limiter
  (30/hour) because the VTC has no VTI-TRN-029 operation budget (VTI-EVT-154);
  the VTC does not check tickets by OpenID4VP at its own door (VTI-EVT-173).



### Fixed

- **vta**: Calendar reminders at the event's suggested offsets, places in feeds (VTI-CAL-041) ([#2857](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2857))


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.9.0...vti-specs-vtc-v0.10.0) — 2026-11-28


### Added

- **vtc**: Events publish/cancel 0.2, partner withdrawal, invitation revoke ([#2850](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2850))

Closes the three phase-2 gaps the divergence register records
  (dtgwg-vti-spec Appendix F.5b), served from trust-tasks-tf #1407:

  - vtc/events/publish/0.2 and cancel/0.2 answer the 0.2 Event, with its
    invitation mode, members-may-invite and partners (VTI-EVT-100, 130);
    0.1 is no longer served.
  - registrations/withdraw/0.2 accepts a partner member's presentation,
    verified before the event is looked up, as register does (VTI-EVT-037,
    135).
  - vtc/events/invitations/revoke/0.1: a host revokes an invitation; it
    stops widening the audience, the events sweeper withdraws its
    notification, a registration stands, and the kept record stops the
    invitation mode inviting them again (VTI-EVT-103). Console: Revoke.

  withdraw/0.2's in-place bundle change taken with trust-tasks update.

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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.8.2...vti-specs-vtc-v0.9.0) — 2026-11-27


### Added

- **vtc**: Vtc/directory/query/0.2 answers the member's entry ([#2827](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2827))

* feat(vtc): vtc/directory/query/0.2 answers the member's entry

  The portal names a room's authors by DID with vtc/directory/query, but every
  other directory read is addressed by entry: the member's picture
  (images/get), their entry with shared groups (entries/show), and their card
  page. Without the entry it could name an author but not show their picture
  or open their card.

  query/0.2 (dtgwg-trust-tasks-tf #1383) is served beside 0.1 by the same
  authority — any entry, or the member portal's delegated key as its member —
  and answers `entryId`, the member's directory entry
  (`directory::read::QueryAnswer`). It is answered only where 0.1 answers at
  all: where the projection shows the caller the member's DID, to the member,
  or to an administrator; everyone else gets the same notFound as no member,
  with no entry. 0.1 is unchanged.

  Pinned from a local build of the spec PR; re-pin from trusttasks.org once it
  publishes.

- **vtc**: Administrators set a community room's record members — replies and reactions ([#2824](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2824))

* feat(vtc): administrators set a community room's record members — replies and reactions

  A community-owned room's profile was written with its label and description
  only, so a room meant as a conversation started with replies and reactions
  off, and turning them on took a member holding `curate`. The community holds
  `admin` in every room it owns; its administrators now set them.

  Serves vtc/rooms/community create/0.6, update/0.5 and get/0.6 beside the
  earlier versions (trustoverip/dtgwg-trust-tasks-tf#1373):

  - create/0.6 `recordMembers` is written into the profile with the label and
    description (item 12), echoed and audited; absent is none.
  - update/0.5 `recordMembers` (the whole set) or `removeRecordMembers`; a set
    compares as a set, and a record-members-only change re-writes the profile.
    Neither given, the read-back's set is carried over as before.
  - get/0.6 answers what the profile listed at the community's last write —
    never a pending request's set (item 6).
  - `rooms::community_profile` keeps a requested set in a new
    `RecordMembersRecord` (`room-record-members:<room>`) until a write carries
    it; a set requested while a write is in flight keeps the room pending.
    Unknown values are never refused.

  The console's room form gains a "Replies and reactions" box beside Watch
  signals: ticked on create (sends kind, inReplyTo, writtenAt), shown and
  editable on a room's page, sent on edit only when it changed and keeping any
  other member a curator listed, with a note about members on an older reader.
  `cnm rooms create|update` take `--replies-and-reactions`, `--record-member`
  and (update) `--no-record-members`; `cnm rooms get` prints them.



## [0.8.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.8.1...vti-specs-vtc-v0.8.2) — 2026-11-25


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



## [0.8.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.8.0...vti-specs-vtc-v0.8.1) — 2026-11-24


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.7.1...vti-specs-vtc-v0.8.0) — 2026-11-24


## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.7.0...vti-specs-vtc-v0.7.1) — 2026-11-18


### Added

- **vtc-service**: Serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method ([#2762](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2762))

* feat(vtc-service): serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method

  The console sealed a storage credential to the key it read from the
  community's same-origin /.well-known/did.jsonl. A did:webs community
  serves no log, so sealing always failed and the console fell back to
  `cnm`. A did:webvh community on a DID host failed the same way.

  The community now answers vtc/storage/credentials/recipient/0.1
  (trustoverip/dtgwg-trust-tasks-tf#1329):
  - It returns the Ed25519 key it opens sealed blocks with, as a did:key,
    plus the verification method that publishes it (item 2).
  - When its own DID resolves, the answer is checked against that
    document. If the document publishes a different signing key, the
    answer is `notPublished` (retryable) and carries no key, so nothing
    is sealed to a key that has rotated away (item 3).
  - It requires `vtc.rooms.admin`, the same authority as credentials/set
    (item 1).

  The console asks this task instead of reading did.jsonl. It accepts the
  answer only when it names the community's own DID (item 4) and seals to
  it as given (item 5).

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



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.6.4...vti-specs-vtc-v0.7.0) — 2026-11-15


## [0.6.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.6.3...vti-specs-vtc-v0.6.4) — 2026-11-14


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



## [0.6.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.6.2...vti-specs-vtc-v0.6.3) — 2026-11-09


### Added

- **vtc**: A member can rotate onto a did:webs (VTI-MEM-041, VTI-KEY-003) ([#2517](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2517))

Member rotation accepted did:key, did:webvh and did:scid. It now accepts
  did:webs. A did:webs document has no `#key-0`: its keys are the KERI key
  state's, identified by their CESR encoding, all in `authentication`. The
  document resolves only when the key event log verifies (VTI-LNK-052), so the
  new-DID signature is accepted from any key the document authorises for
  authentication (at most 16 are tried), each through the same purpose and
  controller check as the did:webvh path (VTI-MEM-041). A ConditionalProof2022
  entry is skipped; it is not a key.

  Re-pins vtc/members/rotate/0.1, which gained `did:scid` and `did:webs` in
  its response `method` enum in place (trustoverip/dtgwg-trust-tasks-tf#1064).
  That also fixes rotation onto a did:scid, whose successful reply
  (`method: "did:scid"`) failed the published schema and reached the member
  as an internal error.

- **vtc**: Badge claim codes for events and the automatic badge counts (VTI-BDG-015, 025 – 027) ([#2494](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2494))

Phase 4 of member badges, from the chapter (dtgwg-vti-spec #108) and the wire
  (trust-tasks-tf #1059), pinned here.

  Claim codes (`vtc/badges/claims/{create,list,withdraw,redeem}/0.1`,
  `badges::claims`):
  - An owner (or `vtc.badges.admin`) issues a code for a community badge with a
    label, a time (at most 90 days ahead) and a claim limit. The code is 256 bits
    from the CSPRNG, answered once; the community keeps only its SHA-256 digest
    (`bcdig:`), the record (`bclaim:`, indexed by badge) and a marker per member
    who redeemed it.
  - A member redeeming it is admitted as on an approved request (VTI-BDG-024):
    the claim is reserved - counted and marked under the badges lock - before the
    credential is issued, and released if the key holder fails, so a limit is
    never exceeded; then `credential::issue_with_new_award` issues the badge
    credential with a new accepted award (giver = the code's issuer) as evidence,
    offers it, and records the membership. Unknown, expired, exhausted,
    withdrawn and retired-badge codes answer `codeInvalid` alike;
    `alreadyClaimed` and `alreadyHeld` refuse a second claim.
  - Withdrawing stops a code; claims made stand. Retiring a badge withdraws its
    codes. `claims/list` never answers a code.

  Rule counts (VTI-BDG-015): an automatic badge's rule may read
  `kudosReceived`, `ideasSelected` and `electionTickets` with `atLeast` and
  `count`. `groups::check_badge_rule` admits them; `check_rule` (any other group)
  refuses them. `badges::rule_counts` counts from the community's own records at
  each recompute - accepted kudos awards, selected ideas by proposer entry,
  tickets by the member's current DID (never whether a ballot was cast).
  Accepting kudos, selecting an idea and issuing a ticket kick the dynamic
  sweeper (VTI-DIR-072).

- **vtc**: A holder shows a badge award outside the community — share, unshare, the verification location and the baked picture (VTI-BDG-070, 071) ([#2489](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2489))

* feat(vtc): a holder shows a badge award outside the community — share, unshare, the verification location and the baked picture (VTI-BDG-070, 071)

  Serves `vtc/badges/awards/share/0.1` and `unshare/0.1` (pinned in #2487) and
  answers the holder's own awards on `vtc/badges/show/0.1` (`myAwards`,
  trust-tasks-tf #1057, refreshed here).

  Sharing is the holder's own choice, award by award, for a badge marked
  `shareableOutside`:

  - `badges::share`: a 256-bit token generated for the share and derived from
    nothing (`bshare:<token>` -> award, `Award.shared` with the locations and
    `since`); a repeat share answers the same locations; `unshare` discards the
    token, revokes nothing, and a later share answers new ones.
  - What is served is the holder's credential exactly as issued: each time
    `credential::issue` signs one in the outside regime it is kept at
    `bcred:<badge>:<entry>`, so a repeat award or a renewal is served at the same
    location (share item 10). A holder whose credential predates that is issued
    it again on their first share (outside the lock, as every issue is).
  - `GET /badges/shared/<token>`: the credential (`application/vc+ld+json`) to a
    verifier; to a browser, a page saying what the community verifies of it
    (issued by it, in its validity period, its slot in the community's
    revocation list clear), with its own CSP. `GET .../image.png`: the badge's
    picture as a PNG with the credential baked into an `iTXt` chunk
    (`openbadgecredential`, Open Badges 3.0 baking). Unauthenticated,
    parent-root, let through the host-surface gate; neither names another
    holder or a count (VTI-BDG-071).
  - A share ends with `unshare`, a take-back (`awards/revoke`), retiring the badge
    and the holder's departure (`badges::on_departure`); `share::resolve`
    re-checks the award, the token and the badge on every request, so a stopped
    share answers the same `404` as a token never issued.
  - Refusals as declared: `badgesOff`, `notFound` (unknown, another's and not
    accepted alike), `notShareable` (`insideOnly` | `kudos` | `retired`),
    `publicLocationUnavailable` (no `public_url`).
  - `settle_after_revoke`'s re-issue is factored out as `reissue`, which now
    re-reads each award under the badges lock before recording the credential on
    it, so it never writes back a stale award (and its share) over a newer one.

- **vti-specs-vtc**: Pin vtc/badges/awards/{share,unshare} 0.1 (badges shown outside, VTI-BDG-070) ([#2487](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2487))

* feat(vti-specs-vtc): pin vtc/badges/awards/{share,unshare} 0.1 (badges shown outside, VTI-BDG-070)

  Pins the two tasks from trust-tasks-tf #1054: a holder shows an accepted award
  of a badge marked shareableOutside at unguessable public locations (the
  credential as issued with a verification, and a baked image), and stops.

  #1054 also added `AwardShare` and the optional `Award.shared` to
  `vtc/badges/_shared/0.1`, changing eight pinned 0.1 drafts in place
  (awards/{list,offer,revoke,withdraw}, kudos/{give,list}, mine/{accept,decline,list});
  `trust-tasks update` takes their new bytes. Additive: no field VTI sends today
  changed.

  vti-mcp-common's guard census classifies `share` and `unshare` as mutating, as
  `publish` is: the holder's own reversible choice to have the community serve
  their credential; stopping revokes nothing.

  Nothing serves the two tasks yet; the handlers follow.

- **vti-specs-vtc**: Pin vtc/badges/* 0.1 (member badges, 24 tasks) ([#2473](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2473))

Pins the Trust Task family the Community Badges chapter (VTI-BDG-001 – 095)
  binds to, as trustoverip/dtgwg-trust-tasks-tf#1052 published it: settings
  (show, update), definitions (create, update, retire, promote, list, show),
  pictures (images/upload, images/get), awards (offer, withdraw, revoke, list),
  the holder's own (mine/list, accept, decline, hide, show, arrange), walls
  (wall/show, holders/list) and kudos (give, list).

  Nothing serves them yet: this is the pin phase 1 builds on
  (docs/05-design-notes/vtc-badges.md). The groups bundles are left at their
  pinned digests; the shared Group record's new optional `badgeId` arrives with
  their next update.



## [0.6.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.6.1...vti-specs-vtc-v0.6.2) — 2026-11-05


### Added

- **vtc-service**: Preview a network before joining it — vtc/networks/preview/0.1, the console's join form and cnm networks preview ([#2464](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2464))
- **boards**: Appoint a board's facilitators (VTI-BRD-090 – 093) ([#2459](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2459))

Serves vtc/boards/facilitators/{add,remove,list}/0.1. Any facilitator of a board
  appoints an active member to facilitate it: a resource grant of vtc.boards.manage
  at board:<boardId> on the member's own entry, beside their role, delegated by and
  bounded to the signer's own holding, so a member with no administrative role can
  run one board and nothing else. A facilitator steps down; only a holder of
  vtc.boards.manage unqualified ends someone else's appointment. When the appointer
  departs or stops facilitating the board, the appointment goes to an
  acl.grants.review item (boardGrants) and is withdrawn on decline or at the
  deadline; deleting the board withdraws every appointment to it. Every change is
  audited as BoardChanged by entry, never DID.

  The grant/review/withdraw machinery of group managers moves to
  acl::appointment and now serves both kinds; ResourceGrant::confers answers
  vtc.boards.manage for the exact board only.



## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.6.0...vti-specs-vtc-v0.6.1) — 2026-11-05


### Added

- **elections**: Read a deleted board's election tombstone (VTI-BRD-009) ([#2455](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2455))

A deleted board's elections each keep a tombstone (VTI-BRD-007/008),
  but nothing served it, so no voter could check a receipt against the
  community's kept heads once the board was gone (VTI-VOT-053).



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.5.0...vti-specs-vtc-v0.6.0) — 2026-11-04


### Added

- **vtc**: Vtc/networks 0.2, and broadcasts as vtc/networks/deliver ([#2450](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2450))

A community pins vtc/networks/* 0.2 (a registration is the signed
  vtn/groups/register request; a group's endpoint is the community's Trust
  Task endpoint) and takes a network's broadcasts as
  vtc/networks/deliver/0.1 at /v1/trust-tasks, signed by the delivering
  network, instead of the REST route /v1/networks/relay/{group_id}.



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.4.0...vti-specs-vtc-v0.5.0) — 2026-11-04


### Added

- **boards**: Closing a board ends its voting; delete closed boards, keeping tombstones for a set retention (VTI-BRD-005 – 008) ([#2444](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2444))

Closing a board (open → closed, or straight to archived) now ends the
  voting on it (VTI-BRD-006): each idea's election open for voting is
  closed early, so its count is final; one not yet open, or not yet
  registered, is cancelled and its idea not selected; one whose manifest
  does not allow closing early runs on, and the close answers which
  (`closing.runningToClose`). The board is stored closed first; each end
  is recorded on its election (`ElectionRecord::pending_end`) before the
  ballot box is asked, asked at once in the background, and retried by
  the elections sweeper — its one retry owner — until answered. The
  facilitator's request never waits for the ballot box. A closed board
  opens no election (VTI-BRD-005). Every board election is opened with
  `allowEarlyClose: true`, and a template stating `false` is
  `templateInvalid` (VTI-BRD-030); the console and `cnm boards init`
  starter templates allow it.

  `vtc/boards/delete/0.1` (VTI-BRD-007, VTI-BRD-008): vtc.boards.manage
  unqualified and a step-up bound to the request, spent only after every
  check passed; a board that is open is `notClosed`, one with an election
  still running `electionsRunning`. Audited before anything goes. Removes
  the board, its ideas and notes, and each election's record and ticket
  rows; each election keeps a `Tombstone` — identifier, manifest digest,
  kept board heads, never title, roll or tickets — for
  `[boards] tombstone_retention` (days, default 365; 0 keeps none;
  "forever"). The sweeper removes tombstones past their retention.

  - cnm: `boards delete <id> --reason`, `boards close` prints how the
    voting ended; refusals print the fix (close first, which elections
    run, the passkey gesture).
  - console: "Close and end voting", the closing summary in the toast,
    and "Delete board" (closed boards, board managers only) with the
    title typed, a reason, and the bound passkey gesture.
  - vtc-client: `boards_delete`. vta-sdk: the delete schemas in OpenAPI.
  - Pins vtc/boards/delete/0.1 and the updated vtc/boards/update/0.1.
  - docs/03-vtc/boards.md: closing, archiving, deleting, retention.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.3.0...vti-specs-vtc-v0.4.0) — 2026-11-04


### Added

- **vtc-service**: Community boards — members propose ideas and leave notes, each accepted idea is its own election (VTI-BRD-001 – VTI-BRD-080) ([#2420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2420))

* build(vti-specs-vtc): pin vtc/boards/*/0.1

  The thirteen Community Boards tasks (VTI-BRD-001 – VTI-BRD-080): create, update, list and show a board; propose, update, withdraw, decide and select ideas; add, list, withdraw and hide notes. Resolved against a local build of dtgwg-trust-tasks-tf feat/vtc-boards — re-pin against trusttasks.org once that publishes.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.2.0...vti-specs-vtc-v0.3.0) — 2026-11-03


### Added

- **vetting**: Recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset, vta/pcs/vetter/recover) ([#2406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2406))

* feat(vtc): recover or reset a lost hidden-vetting key (pcs-binding/show, pcs-binding/reset)

  A vetter is bound to the PCS identifier of their first enrolment, and a
  second identifier is refused with pcs-root:identifierRebound. The binding
  was never cleared, so a vetter whose key was lost was locked out of hidden
  vetting for as long as they stayed a member; revoking and re-granting the
  role did not help.

  - vtc/vetting/vetters/pcs-binding/show/0.1: a member reads their own
    binding (identifier, enrolled labels, any pending reset), so their client
    can recover the matching key. Membership is the entitlement;
    notAMember otherwise.
  - vtc/vetting/vetters/pcs-binding/reset/0.1: an administrator holding
    vtc.vetting.manage (as vetters/grant) resets a member's binding with a
    reason. Idempotent; notBound for a member who never enrolled. Audited as
    HiddenVetterBindingReset, never with the identifier.
  - Enrolment after a reset: the recorded identifier cancels it
    (HiddenVetterResetCancelled); a new one is refused (identifierRebound)
    while any label the old one enrolled under is live, judged at each
    request against the caller's configuration and the stored one under the
    enrolment lock, and bound once none is (HiddenVetterRebound) with its
    labels afresh. The old labels are retired on the record.
  - vtc/vetting/hidden/publish refuses to make a retired label live again,
    checked before the consent gate and again under the enrolment lock
    before the write. publish/0.1 declares no code for it, so it is a
    validation refusal.
  - Admin console: a "Reset a hidden-vetting key" card under Vetting ->
    Vetters, shown when discovery lists the task.
  - EnrolmentRecord gains optional reset and retiredLabels members; rows
    without them read and write as before.

  The two specifications are pinned from a locally built registry ahead of
  their publication; trust-tasks.lock records that registry until they are
  re-pinned against trusttasks.org.

- **notifications**: Deposit to the VTA, a community's received notifications and relay decision, and four fixes (VTI-NTF-005, 034, 041, 047, 054 – 056, 070 – 074) ([#2405](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2405))

* feat(vti-specs): pin vta/notifications/deposit 0.1 and vtc/notifications/{list,show,relay} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1017: the client's hand-over of a
  notification received for a persona DID (vti-specs-vta), and a
  community's administrators' view and relay decision (vti-specs-vtc).
  notifications/notify and relay 0.1 changed in prose only; their pinned
  digests are unchanged.

- **vtc**: A community's side of Verifiable Trust Network membership ([#2399](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2399))

* feat(vti-specs-vtc): pin vtc/networks/* 0.1

  list, show, join, repudiate, leave, groups/register, notice and evidence
  (trustoverip/dtgwg-trust-tasks-tf#1014): a community's side of
  Verifiable Trust Network membership.

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.1.1...vti-specs-vtc-v0.2.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.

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



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-vtc-v0.1.0...vti-specs-vtc-v0.1.1) — 2026-11-01


### Added

- **vtc**: List the trusted ballot boxes, and choose one in the manifest builder ([#2370](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2370))

Pins and serves vtc/elections/ballot-boxes/list/0.1 (trustoverip/dtgwg-trust-tasks-tf#998):
  an elections manager reads the voting services the community trusts (VTI-VOT-082), each
  with the operator and sameOperator that members are told when an election names it
  (VTI-VOT-090). The answer is read from the same live [voting] configuration create checks
  ballotBox against, so the two cannot disagree; a holder without vtc.elections.manage is
  refused with permissionDenied (VTI-VOT-080).

  - vtc-service: the handler (behind `voting`), the spine registration, a conformance
    witness, and the proof census entry (the specification recommends a proof; the
    capability check refuses an unsigned caller regardless).
  - vtc-client: `elections_ballot_boxes`.
  - cnm: `cnm elections ballot-boxes`, and the ballotBoxNotTrusted fix now points at it.
  - Console: the manifest builder's ballot-box field is a choice from the list, noting when
    the community's own operator runs the box; "Another DID…" keeps typing available, and a
    VTC that does not serve the task falls back to the typed field. A typed DID the list
    does not hold is flagged before create, since create would refuse it.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-vtc-v0.1.0) — 2026-10-30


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

- **vtc**: Passkey admin invites from the console, vtc/admin/invites/{create,list}/0.2 ([#2345](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2345))

vtc/admin/invites/create/0.1 required `did`, so the console could issue only
  wallet invitations; a passkey invitation needed `vtc admin invite` on the host.
  trust-tasks-tf #989 adds create and list 0.2, which VTI now serves and sends in
  place of 0.1 (nothing outside VTI sent 0.1).

  Wire changes:
  - create 0.2: `did` optional. Present → wallet invitation (claimed with
    vtc/install/claim/{start,finish}/0.3); absent → passkey invitation (claimed
    with vtc/install/claim/passkey/{start,finish}/0.1). The response gains a
    required `kind` (`wallet` | `passkey`); `aclEntryCreated` is false for a
    passkey invitation.
  - list 0.2: every entry gains a required `kind`; a passkey invitation's
    `targetDid` is absent until consumed, then the derived DID.
  - revoke stays at 0.1.

  Behaviour (create 0.2 items 3-4): a passkey invitation records an
  install::InvitedAuthority — community administrator with the full ceiling,
  delegated by the inviter, labelled with `label` — and writes nothing to the
  ACL; passkey/finish item 9 writes it for the derived DID. Since nobody is
  present to authorise it at the claim, issuing one always costs the inviter's
  bound gesture and another unrestricted administrator's consent, parked under
  the stable subject `urn:openvtc:vtc:admin-invite:passkey`. A consumed row now
  remembers it was a passkey invitation (`Consumed.passkey`) so list can report
  its kind.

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


