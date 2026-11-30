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
that may move one (inviting, revoking, updating, publishing, cancelling) settles the event at
once, and the calendar sweeper settles every event each minute. A new revision is issued on
every change of the event's `sequence`; the notification is withdrawn when the event is
cancelled or the invitation revoked (VTI-PEV-012). A revision the first hop did not accept stays
unsent and is sent again on the next pass (R1.1); nothing is sent once the event has ended.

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
