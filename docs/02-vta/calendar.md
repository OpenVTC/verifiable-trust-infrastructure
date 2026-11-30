# The member's calendar

The VTA keeps its principal's calendar across every trust context: the events they registered
for at their communities, read from each community as the membership identifier they hold
there, and the events they hold only a notification of. It fires reminders on their devices,
serves private iCalendar feeds to calendar applications, and keeps each community's signed
reply about a registration as a receipt. The rules are the *Member's calendar* chapter of the
[VTI specification](https://trustoverip.github.io/dtgwg-vti-spec/) (VTI-CAL-001 – 071,
VTI-OPS-111 – 113); the design is [`docs/05-design-notes/vtc-events.md`](../05-design-notes/vtc-events.md)
(phase 3).

| Task | What it does |
|---|---|
| `vta/calendar/list/0.3` | The calendar, earliest first, across the contexts the caller has standing in — with the events the principal hosts, events a person invited them to, and their action items |
| `vta/calendar/list/0.1` | Still served; leaves out every entry it cannot state (a host's event, an action item) |
| `vta/calendar/sync/0.1` | Read the communities now, where each context's setting allows |
| `vta/calendar/settings/show/0.1`, `settings/update/0.1` | One context's settings: reading on or off, default reminders, quiet hours |
| `vta/calendar/alerts/set/0.1`, `alerts/clear/0.1` | One event's own reminders |
| `vta/calendar/feeds/create/0.1`, `feeds/list/0.1`, `feeds/revoke/0.1` | Private iCalendar feeds |
| `vta/calendar/export/0.1` | The calendar as iCalendar, and the receipts kept |
| `vta/calendar/receipts/list/0.1`, `receipts/deposit/0.1` | The communities' signed replies, kept as received |
| `vta/calendar/busy/share/0.1` | The choice to share busy times with one booking page |
| `vta/calendar/polls/settings/set/0.1`, `polls/settings/show/0.1` | Find-a-time: the choice to let the VTA answer one community's scheduling polls |

`pnm calendar list|sync|settings|alerts|feeds|polls|export` drives them; the SDK methods are
`VtaClient::calendar_*`.

## Two tiers, kept per context

A **`mine`** entry is an event the principal registered for. The VTA reads it with
`vtc/events/mine/list/0.3`, signed as the membership identifier its context holds a
`MembershipCredential` for (the smallest, when there are several), over HTTPS only — a
persona-signed document travels only there. It reads only what changed since the last read
(the read mark is kept per community and identifier; a changed identifier starts afresh), and
a reminder already fired stays fired until the event's `sequence` changes (VTI-CAL-013).

**A persona's registrations** (VTI-CAL-011, 015, VTI-EVT-233) are read as that persona alone.
When `vta/pcs/member/attest` builds a `personaRegister` document, the VTA notes the persona for
that community (`pread:` in the `calendar` keyspace). The sweeper then reads each noted persona
with `vtc/events/mine/list/0.3` signed as the persona, in a pass of its own — seven minutes off
the membership's read and the agenda refresh beside it, and one persona per community per pass
— never two identities in one read. What it answers is a `mine` entry attributed to the persona
(`identifier`), and a read as another identity never takes that entry over: one member holds one
place at an event. A persona the community refuses holds no registration it answers, and is read
no more.

A **`notified`** entry is an `event` notification held in the context
([Notifications](notifications.md)): the community, the event, and the period the notification
states — nothing read from the event itself (VTI-CAL-020 – 022). A withdrawn notification is
listed as withdrawn.

### What only 0.3 carries

- **Events the principal hosts** (VTI-CAL-025, [Events hosted by a person](hosted-events.md)):
  each published one is a `mine` entry of the host's context, as the VTA holds it, named by
  `host` and marked `hosting`, never with access details, reminded at its suggested reminders
  (VTI-CAL-040 – 041; what has fired is kept per event under `hfired:`).
- **Events a person invited the principal to** (VTI-PEV-030): for each held `event`
  notification that opens with `vta/events/invitee/show`, the sync pass reads that host with
  `vta/events/invitee/mine/list`, signed as the invited identifier and sent **as** it
  (`operations::send_as::send_as_and_wait`). The reply comes back to the identifier, so it is
  received only where this VTA collects for it; the collected reply goes to the waiter before it
  could be dispatched as a request. The answers are held as entries named by `host`.
- **Action items** (VTI-CAL-024): the same pass reads each community with
  `vtc/events/meeting/actions/list` (`assignedToMe`), as the membership identifier, and holds
  the items with a due date (`act:`), replacing what was held for that community. Each is a
  `mine` entry at its due date, held by its community and naming its meeting; never reminded.

A 0.1 answer can name only a community and carries no action item, so it leaves all of these
out. Hosts and action items are read only where the context's reading is on (VTI-CAL-010).

Everything is kept per trust context (VTI-CAL-001). A listing answers only for the contexts
the caller has standing in, and naming another context is not an error — it is simply not
answered for, so a client cannot learn that another context holds anything (VTI-CAL-002).
Overlaps are marked among the entries the caller may see (VTI-CAL-023). Deleting a context
deletes its calendar and takes it out of every feed.

**Reading is off until turned on**, per context:
`pnm calendar settings update --context <id> --sync on`. A context whose reading is off is
answered `notSyncing` and its communities are not read.

## Reminders

An entry is reminded at the principal's own alert for it, else the context's default
(`--default-reminders 60,10`). Each offset fires once per event `sequence`; during quiet hours
nothing fires. A reminder reaches the principal's devices as a content-free wake through
their wake channel — the push service and the mediator learn nothing about the event, its
community or the principal (VTI-CAL-043) — and the device reads what is due from the VTA.

## Feeds

`pnm calendar feeds create --context <id> --expires 90d` returns an address once:

```
https://vta.example/calendar/feeds/<64 hex characters>.ics
```

The address is the credential (VTI-CAL-051). The VTA keeps only its SHA-256 digest, never logs
it, and answers an unknown, revoked or expired address with the same bare `404`
(VTI-CAL-052). Each read records when and how often the feed was read (VTI-CAL-054;
`pnm calendar feeds list`). A feed carries titles and times only — `busy` carries times alone
— never access details, registrants, receipts or an identifier of the principal, and its event
UIDs differ from every other feed's (VTI-CAL-053). It covers a context only while its creator
keeps standing there (VTI-CAL-055). It expires within a year; a VTA keeps at most 32 live
feeds.

The route `GET /calendar/feeds/{token}` is a declared REST exception (protocol *iCalendar
subscription*, VTI-OPS-111): a calendar application subscribes by URL and can sign nothing. It
is unauthenticated, on its own per-IP limiter (`calendar-feed`, the `did-log` quota in a bucket
of its own), with the unauthenticated body cap. A feed needs the VTA's `public_url`.

## Receipts

A community answers a registration, a change or withdrawal, a host's decision, and an answer
to an invitation with a signed reply. The client that receives one for a persona DID hands it
to the VTA **exactly as received** (VTI-CAL-031):

```rust
client.calendar_receipts_deposit_json("personal", received_json).await?;
```

The VTA refuses a document that is not such a reply (`notAReply`), one addressed to an
identifier it does not hold in the context (`notAddressed`), and one whose proof is not the
issuer's (`proofInvalid`); it keeps the rest once each (a repeat answers `alreadyKept: true`),
as received, until the principal deletes them (VTI-CAL-030 – 032). `export --receipts` writes
them out.

## Audit

Feed creation and revocation, settings changes, sharing choices, alert changes and reads of
the communities are audited — by reference, never an entry's title, a receipt's content or a
reminder (VTI-CAL-071).

## Busy times for a booking page

`busy/share` records the principal's choice to share busy times with one booking page
(VTI-CAL-060), and needs `sync` on: busy time comes from the synced calendar. While the
choice stands the VTA supplies the page with `vtc/booking/busy/put/0.1`, signed as the
membership identifier held in that community: the principal's own events they are going to,
may go to or wait on, from every community but the page's own (which reads its member's
events itself), merged, widened to whole quarter hours, at most ninety days ahead, and
nothing else — no title, no place, no community (VTI-CAL-061, VTI-BKG-040). Each supply
replaces the last. When the choice is withdrawn the VTA sends one empty supply, so the page
discards what it held. The page is supplied when the choice is made and after every sync pass;
a page that does not answer is supplied again on the next pass.

## Find-a-time: answering a community's scheduling polls

`polls/settings/set` records the principal's choice, per community and in the context the
membership is held in, to let the VTA answer that community's scheduling polls
(`vtc/events/polls/*`) from the calendar (VTI-CAL-062). It is off until made, needs `sync` on,
and may name other contexts whose events count too (`alsoCount`, each one the caller has
standing in). Withdrawing it stops the VTA at once; answers already given stand.
`pnm calendar polls set --context <ctx> --community <did> --on` makes it.

- **Learning of a poll.** Only from a held `schedulingPoll` notification addressed to the
  membership identifier (VTI-CAL-063, VTI-NTF-075) — the VTA never asks a community to list its
  polls. The poll is read with `vtc/events/polls/show/0.2`, signed as that identifier.
- **The answer** per candidate time (VTI-CAL-064): `no` where it overlaps an event the
  principal is `going` to, hosts or booked; otherwise `ifNeedBe` where it overlaps one they are
  `maybe`, `pending` or waitlisted for; otherwise `yes`. Notified-only entries, cancelled ones
  and action items never count.
- **Sending** it with `vtc/events/polls/answer/0.2`, `answeredBy: agent` — one answer per time
  and nothing else (VTI-CAL-065, 066) — and again after a sync pass changes it, while the poll
  is open and the choice stands. The VTA stops for good once the principal answers the poll
  themselves (the community then refuses the agent with `memberAnswered`, VTI-EVT-276), the
  poll closes, or the community no longer shows it.

Answering runs after every sync pass (the one retry owner) and when the choice is turned on.
The choice's changes are audited (VTI-CAL-071).

## The personal agenda

A principal going to an event with a programme (VTI-EVT-300) may put its sessions on a
**personal agenda** (`vta/calendar/agenda/{add,remove,list}/0.1`, VTI-CAL-080 – 084;
`operations::agenda`). The agenda is **held by this VTA alone** and never sent anywhere: which
talks someone means to go to stays with them.

- **Adding** (`agenda/add`) — the context must be held (`contextUnknown`) and read
  (`syncOff`). The VTA reads the session from its community with
  `vtc/events/sessions/show/0.1`, as the identity the calendar holds the event under — the
  membership identifier, or the persona a persona registration was read as (VTI-CAL-015) —
  (`notFound` where the community answers so, or where no membership is held), and
  adds it only for an event the principal is `going` to (`notGoing`). A repeat answers the item
  unchanged. Nothing else reaches the community: reading a programme records nothing there
  (VTI-EVT-312).
- **Seats** — only where the principal asks (`reserveSeat`) and only where the session has
  seats (`noSeats`): the VTA reserves with `vtc/events/sessions/seats/reserve/0.1`, signed as
  the same identifier. A community's refusal is answered `communityRefused`, its own code
  carried in `details.code`, and nothing is kept; no answer is `communityUnreachable`. Removing
  an item (`agenda/remove`) releases a held seat unless `keepSeat`. A seat reserved or released
  is audited by the session's reference; the agenda itself never is (VTI-CAL-084).
- **In the calendar** — each item is a `mine` entry of `vta/calendar/list/0.4` carrying
  `session` (title, track, seat, whether cancelled), for the session's own time, held by its
  community and carrying its event as last read; reminded of as the event is, before the
  session's start (what has fired is kept on the item). It lies within its event, which the
  calendar already counts, so it adds no busy time and is never marked as overlapping its own
  event. 0.1 and 0.3 answers leave it out. Each sync pass reads the agenda's sessions again
  (VTI-CAL-084): a session cancelled, its event cancelled or the registration no longer
  `going` shows as cancelled, and a seat the community no longer holds is shown as none.
- **An anonymous event** (VTI-CAL-083, VTI-EVT-309) — an anonymous registration is never named
  by the community, so the calendar holds no `going` entry for it: where none is held, `add`
  reads the event (`vtc/events/show/0.5`) and, for an `anonymous` roster, adds the session and
  leaves whether the tag's registration is `going` to the community. A seat is made by the
  member's events engine (`vta/pcs/member/attest` 0.2, `seatReserve` / `seatRelease`): a
  document signed by a key made for it alone, carrying an attestation under the registration's
  tag, returned as `document` for the client to send from a connection that does not name the
  member — never sent from the VTA. The item holds the seat as `requested`; `remove` returns
  the release the same way.

## Not yet

- **Reminders on devices without a wake channel** are seen at the device's next read.

## Code

`vta-service/src/operations/calendar.rs` (storage, sync, reminders, feeds, receipts, sweeper),
`vta-service/src/operations/poll_answering.rs` (find-a-time),
`vta-service/src/operations/agenda.rs` (the personal agenda;
`trust_tasks/calendar_agenda.rs`),
`vta-service/src/trust_tasks/calendar.rs` (+ `calendar_tests.rs`),
`vta-service/src/routes/calendar_feed.rs`, `vta-sdk/src/client/calendar.rs`,
`vta-cli-common/src/commands/calendar.rs`.
