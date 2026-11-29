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
| `vta/events/show/0.1` | One event, with its access details and invitations |

Every task is sent by the principal's own client and acts only in a trust context the caller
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

## Storage

The events live in the `calendar` keyspace beside the principal's other events
(`pev:<contextId>\0<eventId>`, indexed by `pevid:<eventId>`). The keyspace is backed up, and
deleting a trust context deletes the events held in it.

## Not served yet

- **Invitations** (`vta/events/invitations/*`, VTI-PEV-010 – 013). An invitation is an `event`
  notification signed as the host. This VTA sends nothing as a persona over DIDComm or TSP yet,
  and a persona-signed document travels only over HTTPS, which an invitee's persona identifier
  rarely advertises.
- **Invitee operations** (`vta/events/invitee/*`, VTI-PEV-020 – 031). They are addressed to
  the host, a persona identifier, and so arrive through
  [collection](collection.md). VTI-NTF-087 requires a VTA to refuse every operation it collects
  for an identifier other than a notification, so the two requirements cannot both be met until
  the specification says how an invitee's operation reaches the host.
- **Registrations** (`vta/events/registrations/*`): they come only from invitees.
- **The host's own calendar**: a hosted event is not listed by `vta/calendar/list`, whose
  entries the calendar chapter defines as a community's events.

`vta/events/show` answers `invitations: []` until invitations are served.

## Code

`vta-service/src/operations/hosted_events.rs` (the records and their rules),
`vta-service/src/trust_tasks/hosted_events.rs` (+ `_tests.rs`).
