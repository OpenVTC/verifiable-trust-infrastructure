# Community events

A community runs **events** — a meetup, a workshop, a social, an AGM — in **calendars**:
the community's own, and one per group that wants one. Members see the events their
audience admits, register, change or withdraw their registration, and the community answers
each change with a signed reply the member's own agent keeps as a receipt. Events carry no
authority: nothing about an event, a registration or an attendance is read by an
authorization decision.

Specification: the VTI Community Events chapter (VTI-EVT-001 – 198, 210 – 218) and the `event`
notification kind (VTI-NTF-064 – 067). Wire: the `vtc/events/*` Trust Tasks — `create`,
`update`, `publish`, `cancel`, `show` and `list` at 0.4; `mine/list` and `registrations/*` at
0.3; `calendars/*`, `invitations/links/create`, `checkin/*` and `access/show` at 0.2; the rest
(including `occurrences/update` and `series/split`) at 0.1. Earlier versions are no longer
served. Design: [`vtc-events.md`](../05-design-notes/vtc-events.md),
which also describes the later phases (the member's calendar across communities in their VTA,
meetings, booking pages).

## Who runs what

| | Authority |
|---|---|
| The community's calendars and every event | `vtc.events.manage` (unqualified) |
| A group's calendar and its events | `vtc.events.manage` at `group:<groupId>`, or managing that group (`vtc.groups.manage` at `group:<groupId>`) |
| One event | its **hosts**: whoever runs its calendar, and members appointed with `vtc/events/hosts/appoint` (`vtc.events.manage` at `event:<eventId>`) |

The member who creates an event is its first host. Hosts are peers: any host may appoint
another active member or remove a host, but a published event always keeps one. A host's
appointment is reviewed on the action list when the member who appointed them leaves or
loses the authority they appointed with, as group managers' and board facilitators' are.

## An event's life

`draft` → `published` → (`cancelled`). A draft is seen only by its hosts and takes no
registrations; publishing makes it visible to its audience; a published event is cancelled,
never deleted, and a draft is deleted, never cancelled. Whether an event has ended is read
from its time.

**Time** is local time in an IANA zone plus a duration, as JSCalendar states it
(`"start": "2026-11-30T18:30:00", "timeZone": "Europe/London", "duration": "PT1H30M"`). A
change in a zone's daylight-saving rules moves nothing a host chose. A change of time,
place, status or kind after publication raises the event's `sequence`, which registrants'
agents compare against their own copy.

**Audience** is `members`, a list of groups (a badge is a group, so badges work here), or a
list of roles, optionally narrowed by a rule in the dynamic-group language (tenure,
credential-sourced fields, personhood). It is checked live on every read and registration.
An unlisted event is shown only to someone who names it.

## Registration

| Setting | Effect |
|---|---|
| `mode: open` | a registrant is going at once, or waitlisted when full |
| `mode: approval` | each registration waits for a host (`vtc/events/registrations/decide`); `maybe` is not offered |
| `mode: closed` | for information only |
| `capacity`, `waitlist` | places count plus-ones; with a waitlist, the first waitlisted that fits becomes going when a place frees |
| `plusOnes` | guests each registrant may bring |
| `opensAt`, `closesAt` | the window; withdrawal is always allowed |
| `questions` | dietary, access needs…; answers are read by the hosts only and deleted `answers_retention_days` after the event |
| `codeOfConduct` | `url` + `sha256`; registration needs the acknowledgement of exactly that text |

A member **withdraws** whenever they like (`vtc/events/registrations/withdraw`), even after
registrations close. A registration a host declined or removed is not re-opened by the
registrant.

## Privacy

The **roster setting** is chosen when the event is created and **fixed when it is
published**: `visible` (registrants going or maybe see each other) or `hidden` (only hosts
see who is coming). Every registration records the setting it was made under. A count is
shown to non-hosts only with `showCount`, and below `countThreshold` (default 5) as "fewer
than". **Where it happens** — places, join links, door codes — is released by
`vtc/events/access/show` only to registrants who are going, from `revealAt` if set, unless
the host marks it public. The community sends no reminders: the hosts suggest them, and the
member's own agent fires them.

## Pages

**The console** (*Events*, shown to holders of `vtc.events.manage` at any qualifier): every
event the viewer runs, filtered by calendar, status and range; *Calendars* to make, change and
archive the community's and groups' calendars; the editor (time with an IANA zone picker,
place summary, access details with *public* and *release from*, audience by members, groups or
badges, or roles with an optional rule, registration settings, questions, code of conduct,
accessibility, the roster setting — offered on a draft with a warning that publishing locks it,
and shown fixed after — the count, listing and suggested reminders); *Publish*, *Cancel* with a
reason, *Delete draft*; *Registrations* (approve or decline pending, remove, waitlist positions,
guests and answers); *Invitations* (who is invited and how they answered, revoke an
invitation, invite a member,
make and revoke links — the link is shown once, when made — and post announcements); *Hosts*
(appoint, remove). The editor also sets the invite mode, whether members may invite, and partner
communities. A meeting has a *Meeting* tab (chair and secretary appointed by member search,
the agenda with timeboxes and done marks, the quorum rule before the meeting starts and the
quorum as counted, motions opened as a yes / no / abstain election in a trusted ballot box and
linked to the election, minutes recorded and approved, action items added and their status
changed); every event but a booking has *Attachments* (a room — or, on a hidden roster, an
opt-in room with the text entering discloses — a board, an election, a material) and a
*Public page* card (on or off; it says when an event cannot be public). *Polls* makes a
scheduling poll in a calendar, reads its counts (and who answered, where the poll lets its
runners see), copies the portal link, and closes it into a draft at the chosen time — there is
no listing task, so the console remembers the polls this browser made. *My booking pages* keeps
the operator's own pages: weekly windows in their zone, meeting types with length, notice, a
day's cap and, per tier, approval, partner communities, relationships and a limit per booker;
the guest link and when the operator's agent last supplied busy time; the bookings on a page,
cancelled from there and decided from the booking event's *Registrations*. Every event but a
booking or a series has *Programme*: sessions as minutes after the event's start and a length,
kept within the event, with a track, a place, optional seats and a resource booking held for
the event; speakers asked by identifier and shown as asked or accepted; a session's seats as a
count, and their holders on a visible roster only. Every event but a booking has *Feedback*:
make a form (a title, rating, text, choice and yes/no questions, its mode fixed once made or
left to the community), see its state, close it, and read its results exactly as the community
answers them — under `hostsOnly` and `anonymous` only once it closes. *Speaking* lists the
requests to speak made to the identifier the console signs as, accepted under a name on the
programme or declined (stepping down once accepted). Signed with the console key only.

**The member portal** (`#/events`, a home tile and attention lines for registrations waiting on
the hosts or a place, and the next event within a week): *Upcoming*, *Mine* and *Month*, with
calendar chips, and *Invitations* (answer going, maybe or decline; undo an opt-out); each event in the viewer's own zone with the event's beside it, the roster
setting and the count as the event shows it. One event: register (going or maybe, guests,
answers, the code of conduct), change or withdraw, where it happens once going (or when it will
be released), who else is going on a visible roster only, *Add to calendar* (an `.ics` file
built in the browser from what the community answered — no route), the hosts' announcements,
*Don't invite me to this*, and *Report this event*. `#/events/join/<code>` redeems an invitation
link and offers the event. A meeting shows its chair and secretary, agenda, quorum, motions
(each linking to its election) and minutes, read only; what the hosts attached is listed, and
a registrant going by membership on a hidden roster enters or leaves an opt-in room after
reading what it discloses (a persona's registration enters from the wallet — the portal signs
only as the membership). *Action items* lists the member's own items across meetings and
changes their status. `#/events/polls/<pollId>` answers a poll, a new answer replacing the
last. `#/book` lists the pages the member may book and their own bookings (reschedule to an
open slot, cancel); `#/book/<pageId>` shows a page's meeting types and open slots over the next
two weeks and books one, with the type's questions, read by the host only. A guest without a
membership books from the link with their own agent, not the portal.
An event with sessions shows its programme — times, tracks, places and accepted speakers only —
and a registrant going by membership reserves or releases a seat; on an anonymous event, or for
a persona's registration, the seat is reserved from the wallet. A speaker answers a request to
speak in the console or their wallet, never here. An event's feedback form is answered here
when it is `identified` or `hostsOnly` (changed or withdrawn while open); an `anonymous` form
is answered from the wallet.
Signed with the portal key the member delegated `vtc/events` to.

## Invitations

An invitation tells a member about an event; it never registers them. Each member has at most
one invitation per event, which carries their **answer** — `going` and `maybe` register them
(through the same checks as `registrations/register`), `decline` registers nothing, and a later
answer replaces an earlier one (`vtc/events/invitations/respond`, VTI-EVT-104).

- **The audience** (VTI-EVT-100 – 102): an event's `invite` is `none` (the default), `notify`
  or `expect` (a reply is expected). Once the event is published, the events sweeper invites
  every active member of the audience who is not registered, not yet invited and has not opted
  out, and keeps going as the audience grows.
- **Hosts and members** (`vtc/events/invitations/send`, VTI-EVT-103): a host invites any
  active member, even one outside the audience — the invitation lets them see the event and
  register. With `membersMayInvite`, a registered member may invite members of the audience.
  Within `[events] invitations_per_day` per inviter. A host **revokes** an invitation
  (`vtc/events/invitations/revoke`): it stops admitting its invitee, its notification is
  withdrawn, a registration they made stands, and the audience is never re-invited from it
  (`invitationNotFound`, `alreadyRevoked`).
- **Links** (`vtc/events/invitations/links/*`, VTI-EVT-107): a host makes a link with a use
  limit and an expiry. Its code (256 random bits) is answered once by `create` and never again —
  the community keeps only its SHA-256 digest, and the response is not kept for a redelivery.
  An active member who redeems it is invited as a host would invite them. Every reason a code
  does not work (unknown, expired, used up, revoked, already used by this member) is the one
  `linkInvalid`. The portal's page for a link is `#/events/join/<code>`.
- **Opt-outs** (`vtc/events/optouts/{set,list}`, VTI-EVT-110): a member stops invitations to
  one event or from one calendar; the sweeper and members' invitations skip them. A host's
  invitation is not stopped by an opt-out from the audience.

Every invitation is delivered as an `event` **notification** to the member's DID (below).

## Notifications

The community originates the `event` kind (VTI-NTF-064 – 067), as it does `election`: the
notice row is written first, and the events sweeper is its only sender, through the durable
member push (`notifications::push_signed`). A notification names the community, the event id,
`vtc/events/show/0.5`, the audience (one member's DID, or a partner community's DID) and the
event's period — never its title, place, text or an announcement. A change of time or place
(the event's `sequence`) sends a new revision; cancelling, an invitation revoked, or the member
leaving the audience sends a withdrawal. Before each offering revision the sweeper re-checks
that the invitee is still an active member who may see the event. Membership, directory and
group changes kick the sweeper.

**In the member portal.** The notifications the member's agent holds of the events programme's
kinds — `event`, `bookingHost`, `schedulingPoll`, `eventFeedback`, `eventSpeaker` — reach the
portal only through the member's wallet (`window.vtaWallet.notifications`), and only as their
reference: a kind and an identifier. The home page lists the standing ones under *Needs your
attention*; the Events page's *Invitations* tab shows those the community's own invitation list
does not already carry, with polls, feedback forms (`#/events/feedback/<formId>`, read by
`feedback/show` once opened) and requests to speak. A request to speak is accepted or declined
in the wallet's own window, which signs as the member, or in the console — never with the
portal's key (VTI-EVT-305). Without a wallet that passes them on, nothing of this is shown.

## Announcements

A host posts an announcement to an event's registrants (`vtc/events/announcements/send`,
VTI-EVT-120 – 122), within `[events] announcements_per_day` per event. Announcements never
change the time or place — the event's `sequence` is unchanged — but mark it changed, so a
member's agent reading `show` sees something new. Their text is never in a notification.
Hosts and live registrants read them with `announcements/list`; anyone else is
`notRegistered`.

## Partners

An event's audience may name **partner communities** (`audience.partners`, VTI-EVT-130 – 135):
each must be an active member party of this community holding a current membership credential,
or a counterparty in a relationship in force — else `partnerInvalid`. A partner community gets
one `event` notification at its own DID, to relay to its members as it decides. A partner's
member shows the event and registers by carrying a presentation of their membership of that
partner; it is verified **before** the event is looked up (the check `vtc/elections` uses), and
an unobtainable DID document or status list is the standard `indeterminate`, the same whatever
the event. A partner's member registers under their DID, is never on the roster (the roster
says only how many others are going), and receives no access detail they are not otherwise
entitled to. They **withdraw** the same way, carrying the presentation in
`registrations/withdraw` (VTI-EVT-037, 135); without one a party who is not a member has no
standing at all.

## An event's own identity

An event may be given a DID of its own when it is made (`create` with `identity: true`,
VTI-EVT-140 – 145) — never later. The community's VTA mints it from the `vtc-event` template,
exactly as it mints a group's identity, and the community issues it an authority credential
granting `issue-tickets`, with a slot in the community's revocation list. The VTC never holds
its keys. Nothing is stored until both exist: with no VTA link the create is `noKeyHolder`, and
a mint or credential the VTA does not complete is `keyHolderUnavailable` (naming the DID if one
was minted) — either way no event is kept. Hosts see when the authority expires; everyone else
sees only the DID. Cancelling or deleting the event revokes the authority, and the events
sweeper renews it at half its life. The identity needs the `[groups]` configuration (the
context at the VTA its keys are minted in).

## Guests

An event's `guests` setting admits parties who are **not members** (VTI-EVT-150 – 154):
`none` (the default), `invited` — a guest holding a link made `forGuests`, which a member can
never redeem, as a member's link admits no guest — or `open`. The audience never admits a
guest. A guest registers and withdraws with `vtc/events/guests/register` and
`guests/withdraw`, signing with their own DID; a member is refused (`alreadyMember`). A guest is
held to the event's registration rules as a member is (capacity, window, plus-ones, questions,
code of conduct, approval), is named by their DID, is never on the roster, and sees only the
event they registered for. A guest holds no access-control entry, so every guest operation is
charged to the community's operation budget for signers without standing (VTI-EVT-154,
VTI-TRN-029; `[server] operation_rate_limit_unauthenticated_per_sec`, see
[Rate limiting](../02-vta/rate-limiting.md#on-a-community-vtc)).

## The door

**Door staff** are an event's hosts and anyone holding `vtc.events.checkin` at `event:<id>`
(VTI-EVT-160). The console's *Door* tab, on a published event:

- shows a **door challenge** (`checkin/challenge`): 128 random bits, accepted for five minutes,
  replaced before it runs out. The QR code is a link to the member portal's check-in for the
  event; a registrant scans it with their phone and the portal checks them in with the
  challenge, signed by their portal key. A photo of an old code admits nobody.
- checks a registrant in **by name** (`checkin/record` with a `registrationId`).
- lists who has arrived, and how many (`checkin/list`), refreshed every ten seconds.

Only a registrant who is going is checked in, once (`notGoing`, `alreadyCheckedIn`). A
registrant may check in **without a challenge** only where the event's calendar allows it
(`selfCheckIn`: `none`, `allowed`, `counting`) and only while the event runs
(`selfCheckInNotAllowed`, `notDuringEvent`). Nothing is recorded about anyone who did not come.

## Tickets

An event may issue **tickets** (`tickets: true`, VTI-EVT-170 – 174): a W3C credential
(`EventTicketCredential`) for each registrant who is going, signed by the event's identity
where it has one and by the community otherwise, with a slot in the community's revocation
list. The events sweeper issues them, and revokes a ticket when its registrant withdraws, is
removed or the event is cancelled; `tickets/show` answers the registrant their own ticket,
issuing it at once if it is owed. The portal shows it and saves it for the member's wallet.

### The ticket door

Door staff may check tickets with the community's OpenID4VP verifier (VTI-EVT-173):
`checkin/ticket-session/start` opens a **door session** for the event (on a series, for one
occurrence, named as a door challenge names it) and answers a `walletUri` for the door to show
as a QR code; the registrant's wallet fetches the signed request, which asks for the event's
ticket with a nonce made for that session alone, and presents it to `response_uri`; the door
reads the outcome with `checkin/ticket-session/status` — `pending`, `admitted` with the
check-in it recorded (method `ticket`, counted as a check-in over a challenge is), `refused`
with the first reason that applied, or `expired`. The reasons, in the order they are checked:
`ticketInvalid` (the presentation or the ticket does not verify, its holder is not its
subject, or neither the community nor the event's identity issued it), `wrongEvent` (another
event, or on a series registered by occurrence another occurrence), `ticketRevoked` (its slot
in the community's list is set, or the event was cancelled), `notGoing`, and `ticketUsed`.
A **used-ticket record** in `events` (`tkused:<event>:<occurrence>:<sha256 of the ticket id>`),
written under the lock every check-in takes, makes a ticket admit once — once per occurrence
for a ticket to a series registered as a whole. A session needs an installed verifier identity
and an `https` `public_url` (`verifierNotConfigured` otherwise); it is answered once, kept in
`oid4vp_sessions` like a join's wallet session, and nothing of the presentation is kept beyond
the outcome.

## Attendance

A check-in **counts** toward the member's attendance where the event counts
(`countsAttendance` on the event, else its calendar's, else yes) and the check-in was over a
challenge, by door staff, or by themselves on a calendar whose `selfCheckIn` is `counting`
(VTI-EVT-180 – 183). A guest's or a partner's member's never counts. The community keeps only a
tally per member, calendar and month (VTI-EVT-185), which the member reads with
`attendance/show` (the portal's *Attendance* tab), and a badge group's rule reads as
`eventsAttended` with `atLeast`, optionally one `calendarId` and a `withinDays` window
(VTI-EVT-184). An event's **attendance badge** — an active community badge
(`badgeNotFound` otherwise) — is offered to each member checked in, as an award they accept or
decline (VTI-EVT-186).

## Recurring series

An event becomes a **series** by carrying a `recurrence` (VTI-EVT-190 – 198): one JSCalendar
rule — `frequency` daily, weekly, monthly or yearly, an `interval`, `byDay` (with
`nthOfPeriod` on a monthly or yearly series, such as the second Tuesday), `byMonthDay`, and
exactly one of `count` and `until` — and `recurrenceOverrides`, the changes to single
occurrences. Any other rule part, both ends or neither, or a rule that gives no occurrence is
`recurrenceInvalid`. The series' own `when` is its first occurrence.

- **Occurrences are named by their original start** — the local date-time the rule gives, in
  the series' zone, before any change. They are expanded only when read, never stored ahead:
  `show` with `from` and `to` returns `occurrences`, and `list` with both returns one item per
  occurrence in the window. A window must be both ends, `to` after `from`, at most 400 days
  (`rangeInvalid`). Expansion keeps the local time across a daylight-saving change and
  resolves a skipped or repeated local time as every event's does.
- **One occurrence** is changed or cancelled with `vtc/events/occurrences/update` — start,
  duration, title, description, place summary, access details, or `cancelled` (false
  restores it). The change is kept against the original start and raises the series'
  `sequence` where it moves the time, the access details or the status. An ended occurrence
  never changes (`occurrenceEnded`).
- **Registration scope** (`registrationScope`, fixed at publish — `registrationScopeLocked`):
  `series` (the default) registers for every occurrence not yet ended; `occurrence`
  registers for one, named by `occurrence` on `registrations/register`, `withdraw`,
  `access/show` and the door tasks (`occurrenceRequired`, `occurrenceUnknown`). Capacity, the
  waitlist, access details, check-in and attendance are each occurrence's own: a
  registration for the whole series holds a place in each, and every occurrence checked into
  is one event attended.
- **A cancelled occurrence** keeps its registrations and shows them cancelled; it releases
  no access details, opens no door, takes no registration or check-in
  (`occurrenceCancelled`), counts no attendance, and a withdrawal from it changes nothing.
- **This and following** is `vtc/events/series/split` from an occurrence (never the first —
  `firstOccurrence`): the series ends before it (`until` set to the occurrence before) and
  the change becomes a new series starting there, linked both ways in `relatedTo`
  (`continues` / `continuedBy`). Without a new `recurrence` the continuation keeps the rule
  (with `count` reduced by the occurrences before); without a new `when` it keeps the time of
  day and duration. Registrations concerning the continuation are carried with their state,
  guests and answers — one for the whole series is copied (it still holds the earlier
  occurrences), one for an occurrence from there on is moved — and its hosts are appointed to
  the continuation as they were. The continuation has no identity of its own and no ticket
  is carried; the sweeper issues tickets where they are owed.
- **A published series' rule and start** change only by `series/split`; `update` refuses them
  `recurrenceLocked`.
- **Notifications** of a series state no period beyond its next occurrence, and are revised
  when that occurrence ends, moves or is cancelled.

`identified` (fixed at publish — `identifiedLocked`) records that registration must be
identified: persona registration (below) is then refused `identifiedRequired` (VTI-EVT-231).

## Anonymous registration (experimental)

An event may have the roster setting `anonymous` (VTI-EVT-210 – 218), but only where the
community runs its predicate credential system for its members — `[events] anonymous = true`,
off by default. Its audience must be provable anonymously: the community's members or named
groups, no roles, rule, partners or guests, and no approval, questions, tickets or attendance
badge (`audienceNotProvable`, asked first); with the setting off, `anonymityUnavailable`.
`registrations/register` refuses an anonymous event `anonymousEvent`.

The cryptography (`vti_vetting_pcs::events`) is **new protocol code over the audited PCS
primitives, and is itself unaudited**; it is built only with the `vetting-pcs` feature. A
build without it answers every task below `unsupportedType`, and an anonymous event is never
published there (`anonymitySetTooSmall`).

### Class credentials (`vtc/events/classes/{show,enrol}/0.1`, VTI-EVT-212)

The community issues each active member, **blind**, a class credential for the membership
(`member/<period>`) and one for each group they belong to (`group/<groupId>/<period>`) —
labels every holder shares, never one per member. A period is a calendar month (UTC);
`classes/show` states it and when it ends. `classes/enrol` takes the member's PCS identifier
and one blinded request per class, signed by the member's own key (the member's agent, never
the portal's key), and answers the pre-credentials. It refuses a class the member does not
hold now (`classNotHeld`), a second credential for a class this period (`alreadyIssued`),
another period (`periodNotCurrent`), and a request that does not verify for the identifier —
or an identifier other than the one the membership is bound to for life (`requestInvalid`):
one member is one key, so one member is one tag. The class key is HKDF from the credential
signer's derivation root (`vtc-events-pcs-secret/v1`), unrelated to hidden vetting's and
voting's.

One answer of `classes/show` names at most 33 classes, the specification's limit: the
membership's and the first 32 groups' by identifier. A member of more groups is told how many
are left out, in the answer's `ext`: `{"org.openvtc.events": {"classesOmitted": 3}}`. The
member's agent cannot get a credential for those: it enrols only for classes the answer names.
So the member cannot register anonymously for an event whose audience is one of those groups
alone.

**Revocation is the period running out**: a member who leaves keeps their credential until
the period ends, and every anonymous event says so (VTI-EVT-218).

### Publishing (VTI-EVT-213, 217)

An anonymous event is published only when the members holding a credential for a live class of
its audience this period reach the floor (`[events] anonymity_floor`, never below 10);
publishing makes it an identity of its own in the PCS (`anonymity.pcsIdentity`), derived from
the community's secret and the event. Every read of the event shows `anonymity` — the
identity, the live classes, the holder count, the period and when it ends — computed when
read, never stored.

### Registering, withdrawing, checking in (`vtc/events/anonymous/*/0.1`, VTI-EVT-213 – 216)

Each document carries an attestation made by the member's agent with a class credential, to
the event's identity, **bound to the document**: the event, the Trust Task type, the
document's `id` and its signer (and at the door, the challenge). It is signed by a key made for
that document alone — a key the community knows (an access-control entry) or the portal's
delegated key is refused — and the spine charges it to the budget for signers without standing
(VTI-TRN-029). The community verifies the attestation under its own key and that its class is a
live class of the audience (`attestationInvalid`, `classNotInAudience`), refuses one it has seen
before (`attestationReplayed` — a resend of a refused document included), and keeps **one
registration per tag**: the registration's only identifier, the same for one member at one
event and unlinkable between events. A second attestation from the same member changes the
same registration; withdraw and check in take a fresh one with the same tag. The hosts see a
count only; nothing is audited but the tag. Check-in is bound to a door challenge and accepted
only while the event runs; it never counts toward anyone's attendance.

### Persona registration (`vtc/events/personas/{register,withdraw}/0.1`, VTI-EVT-230 – 232)

On an event that is not `identified` and whose audience is provable, a member may register
under any other identifier of theirs: the persona signs, and the attestation (as above) proves
it a member of the audience without saying whose. Its tag stops one member taking two places
under two personas (`alreadyRegistered`). The hosts see the persona's DID (`registrantDid`);
the roster counts it as others going. It never counts toward attendance, and no attendance
badge is offered for it. Refused `identifiedRequired` on an identified event and
`audienceNotProvable` where the audience names roles, a rule or partners (or the community does
not run anonymous registration); otherwise held to every rule of `registrations/register`.
`personas/withdraw` needs no attestation.

The persona reads its own registrations with `vtc/events/mine/list/0.3` signed as itself
(VTI-EVT-233) — the member's agent does so to keep the event in their calendar, apart from the
member's own read (VTI-CAL-011, 015). It is answered its persona registrations alone and nothing
of the member; a signer holding none is refused as any stranger is.

### The member's side

The member's VTA holds the key and makes the documents (`vta/pcs/member/*`,
[`docs/02-vta/pcs-engine.md`](../02-vta/pcs-engine.md#the-members-events-round)); the client
carries them, from a connection that does not name the member, after a pause. The portal shows
an anonymous event and the persona choice but registers for neither: its key is one the
community knows.

## Attachments and event boards

An event's hosts attach things to it with `vtc/events/attachments/{add,remove,list}/0.1`
(VTI-EVT-240 – 245):

- **A room** (`room`) — a community room bound to the event's roster, exactly as a group's
  room binding binds one: each registrant who is `going` (and, with `admits: goingAndMaybe`,
  `maybe`) is offered admission, accepts with their own key package, and the attachment is
  recorded as a source of the admission. A withdrawal or removal owes the removal of an
  admission nothing else covers; not checking in never does. Only on a `visible` roster
  (`rosterNotVisible`), and the signer must also hold `vtc.rooms.manage` for a room the
  community owns (`roomNotManaged`). The binding stands for `[events] room_retention_days`
  after the event ends, then goes as a detached one does.
- **An opt-in room** (`optInRoom`) — on a `hidden` roster only (`optInNotAllowed`), with a
  disclosure that those in it see each other. The community admits nobody to it of its own
  accord (VTI-EVT-244): a registrant who is `going` enters by their own signed request,
  `vtc/events/attachments/enter/0.1`, signing as the identifier they registered by — the one
  they are a member by (their own key, or the portal's for their live session) or a persona's
  (VTI-EVT-230) — and naming the SHA-256 digest of the disclosure they were shown
  (`disclosureChanged` when it is not the room's current one; `notGoing` without a registration
  going by that identifier; `notOptIn` for any other attachment). The entry is recorded as the
  source of an admission the room bindings' reconciler offers to that identifier, accepted with
  `vtc/rooms/offers/accept` as any offer is — a persona whose entry stands lists and accepts its
  own offer as the member it is a persona of (VTI-EVT-246). A registrant leaves with
  `attachments/leave/0.1`, which leaves their registration as it is. The entry ends — and the
  removal of its admission is owed where nothing else admits them — on leaving, on the
  registration being withdrawn or removed or ceasing to be `going`, and on the room being
  detached; once ended it is gone for good, so registering again does not readmit anyone who
  did not ask again. Nobody is told who entered — not the hosts, not `attachments/list` — beyond
  what the room shows its members; the entry is audited by attachment only.
- **A board** (`board`) whose audience is the event (`boardAudienceMismatch` otherwise).
- **An election** (`election`) — a link; its roll, secrecy and result are its own.
- **A material** (`material`) — a name and an `https` address, answered by `attachments/list`
  only to the hosts and registrants going, as access details are (VTI-EVT-243). On a hidden
  roster this is how slides and files reach attendees.

`maybe` is admitted only on a `visible` roster (`maybeNotAdmitted`); the same room, board or
election is attached once (`alreadyAttached`).

**A board whose audience is an event** (`vtc/boards/{create,update,show,list}/0.2`, audience
`{ "kind": "event", "eventId": … }`, VTI-EVT-250) is seen and used by the event's registrants
who are `going` and its hosts, as the records stand at each read; a board facilitator always
sees it. Under 0.1 such a board does not exist (0.1 cannot state its audience); the idea and
note tasks serve it at 0.1. An idea's election is enfranchised by roll rule `listed`, naming the
registrants going when the idea is accepted. On a `hidden` roster ideas and notes are shown
without their authors to everyone but the event's hosts and the author; on an `anonymous` one to
nobody, the hosts included (VTI-EVT-251).

**Posting to an anonymous event's board** (`vtc/boards/anonymous/{propose,note,withdraw}/0.1`,
VTI-EVT-252; built with `vetting-pcs`, served under `[events] anonymous`) takes the board's
ordinary tasks' place there, which refuse every post on such a board. Each document is signed by
a key made for it alone — never one the community knows, never the portal's — and carries a
fresh attestation to the event's identity, bound to the document as anonymous registration's is
(`attestationInvalid`, `attestationReplayed`), whose tag a registration `going` must hold
(`notGoing`). The post is kept with its tag in place of a directory entry: the tag holds one
registration to the board's `maxIdeasPerMember` (`limitReached`) and its note rate
(`rateLimited`), and only a fresh attestation carrying the same tag withdraws the post
(`notAuthor`) — even after the registration is withdrawn. The tag is never shown, nor which posts
share one: every reader, the hosts and facilitators included, sees the author as `{}`. A proposer
changes such an idea by withdrawing it and proposing another. Each post is audited by post
(`anonymousIdeaProposed`, `anonymousNoteAdded`, `anonymousIdeaWithdrawn`,
`anonymousNoteWithdrawn`), never by tag or member. A board whose event is not anonymous answers
`notAnonymous`; one whose audience is no event, `notFound`.

## Meetings

A **meeting** is an event of kind `meeting` with governance attached
(`vtc/events/meeting/*/0.1`, VTI-EVT-255 – 268). Every meeting task refuses an event of any
other kind (`notAMeeting`), and nothing a meeting records confers authority.

- **Agenda** (`meeting/agenda/update`) — the ordered list of items, each with an optional
  owner (an active member), a time box and links (a board idea, an election, a record in the
  meeting's room, an `https` page). The update replaces the whole agenda: an item naming its
  `itemId` keeps its identity, one without gets a new one (`agendaInvalid` for an identifier the
  agenda does not hold, one named twice, or an owner who is not an active member). Changed by
  the chair, the secretary or the hosts, never once the meeting is cancelled.
- **Chair and secretary** (`meeting/roles/{appoint,remove}`) — each appointed by a host from the
  active members as a grant on the holder's own access-control entry: `vtc.events.chair` or
  `vtc.events.secretary` qualified `event:<id>`, naming the host, reviewed when that host departs
  or stops hosting, as a host's appointment is. One holder each (`roleHeld`); a holder may end
  their own. The roles are read from the appointment alone — an administrator chairs no meeting
  they were not appointed to — and the chair and secretary see the meeting they run even where
  its audience does not admit them.
- **Quorum** (`meeting/quorum/{set,show}`) — a count, or a percentage rounded up, of the
  registrants going or of the active members holding a role; set by a host before the meeting
  starts (`meetingStarted`). Where it stands is read from the **roll call, which is the
  meeting's check-ins** — nothing else is kept — and shown, as counts only, to its hosts and its
  registrants going. A rule over a role counts only members registered by their membership:
  never a persona, a guest, a partner's member or an anonymous registration.
- **Motions** (`meeting/motions/open`) — the chair or a host, holding `vtc.elections.manage`
  (the registrar's own authority over a stated template), opens a motion while the meeting runs
  and quorum is met. The motion's election goes through the community's registrar with every
  check it makes: roll rule `listed` naming the members present at opening, voting open now
  and closing by the meeting's end, `binding: false`. The motion is recorded naming its
  election before the election is created, and carries none of its state; a later check-in is
  not added to its roll. Without the `voting` feature no motion can be opened
  (`templateInvalid`).
- **Minutes** (`meeting/minutes/{record,approve}`) — recorded by the secretary or the chair: a
  record in the meeting's room where it has one (the community holds no room key and writes
  nothing there), the text otherwise; approved only by the chair, after which they never change.
  The audit names the minutes by reference, never their text.
- **Action items** (`meeting/actions/{add,update,list}`) — a title, an assignee (an active
  member), an optional due date and links, recorded by the chair, the secretary or a host. The
  assignee changes only the status (and may do so through the portal); the others change
  anything. A meeting's items are shown to those who run it and, on a `visible` roster, to its
  registrants going; anyone else sees only their own. `assignedToMe` answers a member's own
  items across every meeting, for their agent's calendar.

## Scheduling polls

A **poll** finds a time (`vtc/events/polls/{create,close}/0.1`, `polls/{show,answer}/0.2`,
VTI-EVT-270 – 276): two to thirty candidate times put to an audience, each answered `yes`,
`ifNeedBe` or `no`. It confers nothing.

- **Opening** (`polls/create`) — by whoever runs the calendar, never through the portal. The
  audience is checked as an event's is (absent: as an event in that calendar would be for);
  the candidate times as an event's `when` is (`slotsInvalid` for one malformed, in a zone the
  community does not know, or named twice); an archived calendar takes none
  (`calendarArchived`).
- **Who sees who answered what** is the poll's `voters` setting, fixed when it is opened:
  `visible` — everyone who may see the poll; `hostsOnly` — its creator and those who run its
  calendar; `hidden` — nobody, its creator included. Every reader sees the counts, and a member
  their own answers, whatever the setting.
- **Seeing and answering** (`polls/show`, `polls/answer`) — a poll is seen by its creator, by
  those who run its calendar and by the members its audience admits, and answered only by those
  members (through the portal too). An answer replaces the member's earlier ones. A closed poll,
  or one past `closesAt`, takes none (`pollClosed`); an answer for a time the poll does not hold
  is `slotUnknown`.
- **Find-a-time: answered by the member's agent** (VTI-EVT-274 – 276) — when a poll opens, the
  community records a `schedulingPoll` notification for each member its audience admits and
  sends it on the durable member push (`community_events::poll_notices`, the one sender, run by
  the events sweeper); it carries only the community, the poll's identifier and
  `vtc/events/polls/show/0.2`, and is withdrawn when the poll closes or the member leaves its
  audience. A member's VTA, where the member chose, answers from the member's calendar with
  `answeredBy: agent` (`docs/02-vta/calendar.md`). Who gave a member's answers is held beside
  them and told only to that member (`answeredBy` in the answer's response, `myAnswersBy` in
  `polls/show`); counts and `voters` treat both alike. The agent's answer replaces only the
  agent's earlier answers, and once the member answers themselves the agent is refused for good
  (`memberAnswered`).
- **Closing** (`polls/close`) — by its creator or whoever runs its calendar. It may name the
  time chosen, and with `createEvent` make a **draft** of the poll's kind, in its calendar, at
  that time, with the poll's audience — exactly as `vtc/events/create` makes one, with every
  check it makes (a refusal there fails the close, in words). The closer becomes its first host.
- **Retention** — a closed poll's answers are deleted on the same schedule as registration
  answers (`answers_retention_days` after it closed); its counts stay, and nobody is named any
  more.

## Sessions, speakers and seats

An event may be a **programme**: a keynote, two tracks of talks, a workshop that needs a seat,
all on one day (`vtc/events/sessions/*`, `vtc/events/speakers/*`,
`vtc/events/sessions/seats/*`, VTI-EVT-300 – 312). Each is a **session** of the one event:
registration, tickets, check-in and attendance stay the event's, and attendance counts the
event once however many sessions a registrant went to.

- **Keeping the programme** (`sessions/{create,update,remove}`) — the event's hosts only, never
  through the portal. A session is held as minutes after the event's start and a duration
  (5 minutes to a day), so it **moves with its event**; it must lie wholly within it
  (`outsideEvent`), and `vtc/events/update` refuses a `when` that would leave one running past
  the end (`sessionOutsideEvent`) or making an event with sessions a series
  (`recurrenceInvalid`). A series takes none (`seriesUnsupported`); an event holds at most 200
  (`tooManySessions`). A session may name an accepted booking of a resource held for its event
  as its room (`resourceBookingUnknown`), never two scheduled sessions overlapping in one
  booking (`roomTaken`) nor more seats than the room (`capacityExceedsRoom`), and the event's
  own attachments (`attachmentUnknown`). On a published event a change of time, place or access
  raises the event's `sequence`. Removing a draft's session deletes it; removing a published
  event's cancels it — kept, shown as cancelled — releasing its seats and ending every request
  to speak at it.
- **Reading it** (`sessions/{list,show}`) — whoever may see the event (a draft: its hosts);
  nothing is recorded of who read it. A session's own access details reach only a registrant
  who is `going` — and, where it has seats, holds one — and its accepted speakers, from the
  event's `revealAt`; the resource booking only its hosts.
- **Speakers** (`speakers/*`) — the hosts ask a party to speak by the identifier they are to
  speak as (a membership identifier, a persona's or a guest's). The party is told by an
  `eventSpeaker` notification that carries only the request's identifier (VTI-NTF-077: written
  before it is sent, withdrawn if the hosts end the request or the session goes before the party
  answers, lapsing on the party's own answer). They are named on the programme only after they
  **accept by a request signed as that identifier** — never a host's act, never the portal's
  key — and may decline or step down; `speakers/list` with `mine` answers the signer's own
  requests. A session holds at most ten requests. A speaker is not a host and holds no
  authority; they see the session they were asked to speak at, and its access details (or the
  event's, where it has none).
- **Seats** (`sessions/seats/{reserve,release}`) — only where a session has a number of seats: a
  registrant going holds one per session, refused when full, ended, cancelled, seatless or
  overlapping a session they already hold a seat in, under the events write lock so the last
  seat goes to one registration. A seat goes the moment its registration stops being `going`
  (`community_events::put_registration` releases it). On a `visible` roster the hosts see which
  registrations hold seats; on a `hidden` one only how many; anyone else a count under the
  event's threshold, and a registrant whether they hold one. An anonymous event's seats take the
  anonymous tasks (`anonymousEvent` points at them).
- **Anonymous seats** (`sessions/seats/anonymous/{reserve,release}`, VTI-EVT-309; built with
  `vetting-pcs`, served under `[events] anonymous`) — on an `anonymous` event, a fresh
  attestation to the event whose tag the registration holds, in a document signed by a key made
  for it alone (a key the community knows is refused `signerKnown`); the same seat rules as
  above. The member's VTA makes the document (`vta/pcs/member/attest/0.2`, `seatReserve` /
  `seatRelease`) and the client sends it. The hosts see a count, never which registration holds
  a seat, and the tag is never shown or audited.
- **Audit** — every change, request, answer and seat by the session's reference alone: never a
  registration, never a tag.

## Feedback forms

A **feedback form** asks those who came how it went (`vtc/events/feedback/*/0.1`, and
`show/0.2`; VTI-EVT-290 – 299, 313). It confers nothing.

- **Making** (`feedback/create`) — by the event's hosts, never through the portal: up to twenty
  questions of the registration question kinds or a `rating` on a scale of 2 to 10, for the
  event or one occurrence of a series (`occurrenceUnknown`), never for a cancelled event
  (`eventCancelled`). It **opens when its event (or occurrence) ends** and closes when its hosts
  close it or at `closesAt` — after the end and at most 30 days later (`closesAtInvalid`);
  absent, 7 days.
- **Respondents** are the parties with a **recorded check-in** for what the form is for: a member
  by their directory entry, a persona, a guest or a partner's member by the identifier they
  registered as. Nobody else answers (`notRespondent`).
- **Mode**, fixed when the form is made: `identified` — the hosts see each answer with its
  respondent; `hostsOnly` — the hosts see the answers without respondents, and the community holds
  who answered only to keep one answer each and let them change or withdraw it; `anonymous` —
  nobody, the community included, can link an answer to anyone (below). Absent, `anonymous` where
  `[events] anonymous` is on (in a `vetting-pcs` build), else `hostsOnly`; `anonymous` without it
  is `anonymityUnavailable`.
- **Answering** (`feedback/answer`, through the portal too) — one answer per respondent: a later
  one replaces it, `withdraw` deletes it (`notAnswered` when there is none). Each is checked
  against the questions (`answerInvalid`); a form not open takes none (`formNotOpen`). A
  respondent is shown whether they answered and, while it is open, their own answer — never
  anyone else's.
- **Results** (`feedback/results`) — to the hosts alone, never through the portal: each
  question's counts and its text answers, with respondents only on an `identified` form. A
  `hostsOnly` or `anonymous` form shows them only once closed (`resultsWithheld`), its text
  answers in an order that follows neither arrival nor respondent.
- **Notifications** — when a form opens, each respondent the community can address is sent an
  `eventFeedback` notification (VTI-NTF-076): the community, the form's identifier and the task
  that opens it, nothing else. It lapses when they answer or the form reaches `closesAt`, and is
  withdrawn when the hosts close the form or the respondent's check-in is removed first. None is
  sent on an `anonymous` event, whose registrations have no identifier.
- **Retention** — `answers_retention_days` after a form closes its answers, the records of who
  enrolled and its notifications are deleted; its counts stay (`answersDeleted`).
- **Audit** — the form's making, closing and each answer, by the form's reference alone: never an
  answer's content, and under `hostsOnly` or `anonymous` never its respondent or tag (the
  community is the actor).

### Anonymous forms (experimental, `vetting-pcs`)

An `anonymous` form has its own identity in the predicate credential system and its own class,
`feedback/<formId>` (VTI-EVT-295). It opens only when at least the community's floor of parties
checked in (VTI-EVT-296); below it the form stays `belowFloor` and its hosts may close it and make
another in another mode.

`feedback/show/0.2` (VTI-EVT-313) shows, in the form's `anonymity` and to every reader, the
community's verification key for class credentials and its deployment label — the values
`vtc/events/classes/show` answers — beside the form's identity, class and floor: what a
respondent's agent enrols for the form's class and attests under, so a guest or a persona needs
no credential of the period to learn them. `show/0.1` is still answered, without them; the
`eventFeedback` notification opens a form with 0.2.

1. **Enrol** (`feedback/enrol`) — the respondent's agent asks for the form's credential, blind:
   signed as the identifier the check-in was recorded under (never the portal's key), or on an
   `anonymous` event with an attestation to the event's identity whose tag a checked-in
   registration holds. Once per respondent (`alreadyIssued`); recorded before the answer.
2. **Answer** (`feedback/anonymous/answer`) — signed by a key made for that document alone, with
   an attestation to the form's identity under its class, bound as an anonymous registration's is
   (the form's identifier stands for the event's: `Binding { eventIdentity: <the form's
   pcsIdentity>, eventId: <formId>, operation: <this task>, documentId, signer }`). The tag is the
   answer's only identifier; a carried attestation is refused (`attestationReplayed`), and a key
   the community knows is refused outright.

The member's VTA makes both documents (`vta/pcs/member/enrol-request` 0.2 with the form, and
`vta/pcs/member/attest` 0.2 operation `feedbackAnswer`); that half is not served by the VTA yet.

## Public pages

A calendar's runners may make the calendar public, and an event's hosts the event
(`vtc/events/publication/set/0.1`, VTI-EVT-280 – 282). Public events are projected, read
without a Trust Task, behind the per-address rate limit:

| URL | What |
|---|---|
| `GET /v1/events/public.ics` | the public calendar feed (iCalendar, RFC 5545) |
| `GET /v1/events/public.jsonld` | schema.org `Event` data, for the community's website |

Only an event that is published, `listed`, and whose audience is every active member with no
rule is projected; a cancelled one is shown as cancelled until it ends. The projection carries
the title, the description, the time and the coarse place summary — **never the access
details, whatever their own `public` setting**, never a registrant or a host, and no count.
It is computed on every read, so an event made private again, or no longer meeting those
conditions, is gone from the next read. Nothing is projected while events are turned off.

## Configuration

```toml
[events]
enabled = true                # off: every event read is notFound, every change eventsOff
reports_per_day = 10          # vtc/events/report, per member
invitations_per_day = 20      # vtc/events/invitations/send, per inviter
announcements_per_day = 10    # vtc/events/announcements/send, per event
answers_retention_days = 30   # registration answers kept after an event ends
anonymous = false             # EXPERIMENTAL: allow the `anonymous` roster (see below)
anonymity_floor = 10          # fewest class-credential holders to publish one; never below 10
room_retention_days = 90      # days a room bound to an event's roster stays bound after it ends
```

`anonymous` and `anonymity_floor` are read from the configuration file only; nothing patches
them at runtime.

The community's `events` policy (Rego, purpose `events`, package `vtc.events`) is asked on
create, update and publish, after the community's own checks, and may only refuse. The
shipped default allows; see `vtc-service/policies/default/events.rego` for its input.

## Reports

Any member of an event's audience may report it once (`vtc/events/report`), within the
daily limit. Each reported event appears once on the administrators' action list (kind
`events.report.review`, decided by holders of `vtc.events.manage`), never naming who
reported it. **Cancel the event** upholds the reports: the event is cancelled as its hosts
would cancel it, and its registrants see it cancelled. **Dismiss report** closes them and
leaves the event. A later report raises a new item. The events sweeper re-raises any report
whose item was lost.

## Departure

When a member leaves, their registrations still in play are removed (freeing places for the
waitlist), and a purge erases their answers. Their host appointments go with their
access-control entry.
