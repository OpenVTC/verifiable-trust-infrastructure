# Events hosted by a person

A member wants six friends round for dinner on Friday. No community is involved: the people
are the member's own contacts, and the event is the member's own. The member's VTA holds the
event under one of the member's persona identifiers — the **host** — in that persona's trust
context.

This is the VTA side of the specification's *Events Hosted by a Person* chapter
(VTI-PEV-001 – 043) and the `vta/events/*` Trust Tasks. The design is decision 24 and phase 8
of the [VTC events design note](../05-design-notes/vtc-events.md).

## What is served

| Task | What it does |
|---|---|
| `vta/events/create/0.1` | Creates a draft under a host the VTA holds in `contextId` (`hostUnknown` otherwise) |
| `vta/events/update/0.1` | Changes an event; a published event's roster setting is fixed (`rosterLocked`), a cancelled one changes no more (`eventCancelled`) |
| `vta/events/publish/0.1` | Publishes a draft whose end is still to come (`notDraft`, `eventEnded`) |
| `vta/events/cancel/0.1` | Cancels a published event that has not ended, keeping it (`notPublished`, `eventEnded`) |
| `vta/events/delete/0.1` | Deletes a draft, with nothing left of it (`notDraft`) |
| `vta/events/list/0.1` | The events in the contexts the caller has standing in, without access details |
| `vta/events/show/0.1` | One event, with its access details, invitations and counts |
| `vta/events/invitations/send/0.1` | Invites contacts of the host (`notContact` names any that are not, and nobody is invited); a repeat answers the invitation held |
| `vta/events/invitations/revoke/0.1` | Revokes an invitation and withdraws its notification; the registration stays |
| `vta/events/registrations/list/0.1` | The event's registrations with their answers, oldest first, the waitlist in order |
| `vta/events/registrations/decide/0.1` | Accepts (`going` where it fits, else waitlisted, else `full`), declines or removes a registration; freed places move the waitlist |

An invitee's own operations reach the host through [collection](collection.md) — never the
ordinary dispatch spine:

| Task | What it does |
|---|---|
| `vta/events/invitee/show/0.1` | The event as the invitee sees it: no access details, counts or other invitee; the roster only under `visible`, to a registrant `going` or `maybe`, by display name |
| `vta/events/invitee/register/0.1` | Registers or changes a registration; the answer, signed as the host, is the invitee's receipt (VTI-PEV-022) |
| `vta/events/invitee/withdraw/0.1` | Withdraws, whatever became of the invitation or the event (VTI-PEV-023) |
| `vta/events/invitee/access/show/0.1` | The access details, to a registrant who is `going`, from `revealAt` |
| `vta/events/invitee/mine/list/0.1` | The signer's registrations at this host (VTI-PEV-031) |

The principal's client's tasks act only in a trust context the caller
has standing in (VTI-PEV-003). An event held in a context the caller has no standing in is
answered exactly as one that does not exist (VTI-PEV-001), and a listing never indicates
that another context holds events.

The rules are the community events chapter's, read for a person: the time is a local start,
an IANA time zone and a duration of at most 31 days (VTI-EVT-005); a draft is `sequence` 0;
a published event's `sequence` rises when its time, access details or kind change (VTI-EVT-006,
VTI-EVT-063), and when it is cancelled; the roster is `visible` or `hidden`, never `anonymous`
(VTI-PEV-002), and fixed from publication (VTI-EVT-051).

Creation, publication, cancellation and deletion are audited by reference — event, context,
host — never a title or access details (VTI-PEV-043).

## Invitations and their notifications

An invitation goes only to a **contact** of the host in its context — a party filed as a
contact known by the host, or one with which the principal holds a relationship credential in
that context (VTI-PEV-010) — and only on a request of a party with standing (VTI-PEV-013).

Each invitation is **recorded before anything is sent** (VTI-PEV-011), with the `event`
notification it carries: its identifier, the revision the invitee should hold, whether it is
withdrawn, and the revision the first hop last accepted. One sender settles them: every change
that may move one (inviting, revoking, updating, publishing, cancelling) begins settling the
event at once, and the calendar sweeper settles every event each minute. The task is answered
without waiting for that, and nothing else waits while an invitee is slow to answer, so its
answer does not say that anyone was told yet. A new revision is issued on
every change of the event's `sequence`; the notification is withdrawn when the event is
cancelled or the invitation revoked (VTI-PEV-012). A revision the first hop did not accept stays
unsent and is sent again on the next pass (R1.1); nothing is sent once the event has ended.
A revision may be sent twice, when the VTA stops between sending it and recording that; the
invitee's VTA keeps one record per notification and changes nothing for a revision it holds.

Inviting a revoked invitee again makes a fresh notification. A withdrawal of the earlier one
that is not sent yet is kept with the invitation, at most eight of them. Beyond that the
invitee cannot be invited again (`conflict`, and nobody named in the request is invited) until
one withdrawal is sent.

The notification is `notifications/notify/0.1`, kind `event`, naming the host as the thing's
holder, the invitee as the audience, `vta/events/invitee/show/0.1` as the task that opens it and
the event's period — never its title, place or anyone else invited (VTI-NTF-003). It is signed
**as the host** with a key the host's document lists for `authentication` (VTI-NTF-006,
VTI-NTF-021), under an authority confined to the event's context, and sent as the host
([sending as an identifier](collection.md#sending-as-an-identifier), VTI-TRN-023, 024).

## Invitees

An invitee operation arrives at the host's collected identifier. The collector proves the
sender, binds the document's proof to it, and charges the request to the budget for senders
**without** standing whatever the invitee's relationship with the principal (VTI-PEV-021).
It is accepted only from the identifier an `active` invitation of the event names, for an event
held under that host and published or cancelled; every other request is answered `notFound`,
exactly as for an event that does not exist (VTI-PEV-020, VTI-PEV-040). A withdrawal is accepted
from the registrant even after the invitation is revoked. The answer is signed as the host.

Registrations follow the community events chapter: `open` makes a registration `going` where it
fits, `waitlisted` where the event keeps a waitlist, else `full`; `approval` makes it `pending`
for the principal to decide (and refuses `maybe`); guests, answers and the code of conduct are
checked before anything changes; a declined or removed registration is not re-opened by its
registrant. An invitee's operations are audited by registration, never by the invitee's
identifier, which is often pairwise with the host.

## Storage

The events live in the `calendar` keyspace beside the principal's other events
(`pev:<contextId>\0<eventId>`, indexed by `pevid:<eventId>`), with their invitations
(`pevinv:<contextId>\0<eventId>\0<invitationId>`) and registrations
(`pevreg:<contextId>\0<eventId>\0<registrationId>`). The keyspace is backed up, and deleting a
trust context deletes everything held in it.

## Answering an invitation: the invitee's side

`vta/events/invited/*/0.1` (VTI-PEV-032 – 036) is how the principal's own client answers an
invitation **its** VTA holds. Every task acts in a trust context the caller has standing in; an
invitation held anywhere else is answered `notFound`.

| Task | What it does |
|---|---|
| `vta/events/invited/list/0.1` | The invitations held: one per host and event, at the notification's latest revision, `inForce` unless `states` asks otherwise, each with whether it was `opened` and the status the latest receipt states. **Sends nothing to any host.** |
| `vta/events/invited/show/0.1` | Opens one: sends `vta/events/invitee/show` to the host **as the invited identifier** (sending as an identifier, VTI-TRN-023) and marks it opened — the host learns it was opened |
| `vta/events/invited/respond/0.1` | `going` or `maybe` sends `vta/events/invitee/register`, `withdraw` sends `invitee/withdraw`, as the invited identifier; the host's signed reply is kept as a receipt beside the communities' (VTI-PEV-035) and answered with the registration and the event |

- **A retry sends the same document** (VTI-PEV-034). The signed document is kept under the
  request's `idempotencyKey` (or, with none, its `id`) before it is sent, and the host's reply
  beside it once it comes: a retry resends that document, or is answered from the reply kept
  and sends nothing.
- **A refusal is the host's own.** `hostRefused` carries the host's code and message
  unchanged in `details`; `noMatchingProtocol` means the identifier's document and the host's
  share no transport, and nothing was sent; `hostUnreachable` (retryable) means no reply came.
- **The event `respond` answers** is the invitee's view: the host's reply to
  `invitee/register` and `withdraw` states the event only as a receipt does, so `respond`
  reads the event first, as `show` does, and lays the reply's status, title, time and sequence
  over it.
- **Audit** by reference: the host and the event's identifier, never what was answered.
- **Records** (`calendar` keyspace): `invited:open:<ctx>\0<host>\0<eventId>` and
  `invited:out:<ctx>\0<request>`, cleared with the context.
- **CLI**: `pnm calendar invited {list,show,respond}`.

## Finding a time with contacts

`vta/findtime/*/0.1` (VTI-PEV-050 – 063) is a scheduling poll a person holds: the host's VTA
proposes candidate times to named contacts, and each invitee — or the invitee's agent — answers
each one `yes`, `ifNeedBe` or `no`. It works across whatever communities the parties share, or
none.

**The host's side.**

| Task | What it does |
|---|---|
| `vta/findtime/create/0.1` | Holds a request in the host persona's context: 2 – 30 candidate times (each resolving, none repeated), at most 64 invitees (contacts of the host only, each once, never the host), and a voters setting — `visible`, `hostsOnly` or `hidden` — fixed when made. Each invitee is told by a `findTime` notification sent as the host, recorded before it is sent |
| `vta/findtime/show/0.1`, `list/0.1` | The request with every invitee's answers under `visible` and `hostsOnly`, only the count of each answer under `hidden`; never who gave an answer, agent or invitee (VTI-PEV-055) |
| `vta/findtime/close/0.1` | Takes no further answer and withdraws every invitee's notification; `chosenSlotId` makes a **draft** event of that time held by the host — a `meeting`, open registration, `hidden` roster — and invites nobody (VTI-PEV-056) |
| `vta/findtime/delete/0.1` | Removes the request at once, and withdraws any notification still standing. Only what that needs is kept — the host, the request's identifier, and each invitee with the notification's identifier and revision — until it is sent, for at most 7 days and at most 256 deleted requests per context, the oldest given up first and logged |

- **Create, close and delete are answered before the invitees are told**, as an event's changes
  are. An invitee whose notification had begun to be sent counts as perhaps told, so a deletion
  or a close at that moment, or after a restart, still withdraws it.
- **Invitees reach the host through collection**, as an event's do: `vta/findtime/invitee/show`
  and `invitee/answer` are accepted only from an invitee the request names, for that request —
  every other sender is answered `notFound` — charged to the budget for senders without standing,
  and answered as the host (VTI-PEV-052).
- **Who answered is kept and told to that invitee alone** (VTI-PEV-054). Once an invitee has
  answered themselves, an answer stated as their agent's is refused `inviteeAnswered`.
- **An invitee sees** the title, the times, the voters setting and the counts; their own answers
  and who gave them; others' answers only under `visible`, by the display name they answered
  with, never by an identifier (VTI-PEV-053).
- **A request past `closesAt` is closed** by the calendar sweeper, and a closed request's answers
  are deleted 30 days after it closed, keeping only the counts (VTI-PEV-057).
- **The notification** (`findTime`, VTI-NTF-078) names the host, the request and
  `vta/findtime/invitee/show`; it states no period, carries nothing else and is never relayed.
- **Audit** by reference — creation, each invitation, closing — never a title, a time or an answer.

**The invitee's side.**

| Task | What it does |
|---|---|
| `vta/findtime/invited/list/0.1` | The requests whose `findTime` notifications are held, from the notifications alone, with who answered (`none`, `invitee`, `agent`). **Sends nothing to any host.** |
| `vta/findtime/invited/show/0.1` | Reads one from its host with `invitee/show`, signed **as the invited identifier** (VTI-PEV-061) — the host learns it was read |
| `vta/findtime/invited/answer/0.1` | Sends the principal's answers with `invitee/answer`, stated as the principal's, the same document on a resend (VTI-PEV-063); from then on the agent answers that request no more |
| `vta/findtime/settings/set/0.1`, `show/0.1` | The principal's choice, per host and context, to let the VTA answer that host's requests from the calendar (VTI-PEV-060): off until chosen, refused `syncOff` while the context's calendar is not synced; `alsoCount` names other contexts whose entries count as busy |

- **The agent answers** each time as a community's poll is answered (VTI-CAL-064): `no` where it
  overlaps something the principal is going to, hosts or booked; `ifNeedBe` where it overlaps
  something they are `maybe`, pending or waitlisted for; otherwise `yes`. One word per time and
  nothing else leaves the VTA (VTI-CAL-066). It runs after each calendar sync pass and when the
  choice is turned on, and stops for good once the principal answered, the request closed or the
  host no longer shows it. Withdrawing the choice leaves answers already given as they stand.
- **Records** (`calendar` keyspace, cleared with the context): `ftreq:<ctx>\0<requestId>`
  and `ftgone:<ctx>\0<requestId>` (host), `ftset:<ctx>\0<host>`, `ftrun:<ctx>\0<host>\0<requestId>` and
  `ftout:<ctx>\0<key>` (invitee).
- **CLI**: `pnm findtime {create,show,list,close,delete,invited,read,answer,auto}`.

## Not served yet

- **A host the VTA does not collect for.** Invitee operations reach the VTA only through its
  collection for the host; where a client claims the host's identifier, that client receives
  them.
- **Reading a host that is not collected for.** An invitee VTA reads a host's events
  (`vta/events/invitee/mine/list`, VTI-PEV-030) over TSP or DIDComm only where it collects for
  the invited identifier, since the reply comes back to that identifier.

The principal's calendar shows the events it hosts and the events a person invited it to
(`vta/calendar/list/0.3`, VTI-CAL-025, VTI-PEV-030) — see [the calendar](calendar.md).

## Code

`vta-service/src/operations/hosted_events.rs` (the records and their rules),
`vta-service/src/operations/hosted_invitations.rs` (invitations, registrations, the sender),
`vta-service/src/trust_tasks/hosted_events.rs` and `hosted_invitations.rs` (+ `_tests.rs`),
`vta-service/src/trust_tasks/collection.rs` (`answer_invitee`, the route in);
`vta-service/src/operations/invited_events.rs` and
`vta-service/src/trust_tasks/invited_events.rs` (+ `_tests.rs`) for the invitee's side.
`vta-service/src/operations/findtime.rs` and `vta-service/src/trust_tasks/findtime.rs`
(+ `_tests.rs`) for finding a time.
