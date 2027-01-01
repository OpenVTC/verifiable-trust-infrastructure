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
| `vta/calendar/settings/show/0.1`, `settings/update/0.1` | One context's settings: reading on or off, default reminders, quiet hours; `updatedBy` is left out where that DID is longer than the version carries (2,048 characters) |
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

## Calendar connectors: Google, Microsoft, CalDAV, a private iCal address

A **connector** (`vta/calendar/connectors/*`, VTI-CAL-100 – 132) is a calendar at a
provider the VTA writes the principal's events into, and optionally reads busy time back from —
or, for busy time alone, a private iCalendar address the VTA reads and never writes (`icsBusy`).
The connection lives in the VTA — the grant, the refresh token or app password, the outbox —
never in a browser extension or a phone: a client only starts it and relays the code.

`create`, `list`, `show`, `update` and `remove` are served at **0.3** (one connector for several
contexts, below), **0.2** (the ways in below) and still at **0.1**, which the browser extension
sends; `providers/list` at **0.2** (why a provider or way in is not offered) and **0.1**. A 0.1 or
0.2 answer carries neither `calendars` nor `calendarName`.

At 0.1: a 0.1 caller never sees an `icsBusy` connector (and
cannot remove one — `remove/0.1` answers it `notFound`), reads
an open device authorization as `authorizing`, and reads the new fault classes as the nearest 0.1
has (`authorizationDenied` / `authorizationExpired` → `grantRevoked`, `addressRejected` →
`providerRefused`). `authorize/complete` has one version.

| Task | What it does |
|---|---|
| `providers/list` | What this VTA offers (VTI-CAL-125): each provider, whether it is available (and if not, why — `notConfigured`, `disabledByOperator`), its ways in in the order recommended, with the redirect kinds an authorization code accepts and whether a built-in client stands behind each; CalDAV's allowed hosts; how many connectors are held and allowed. Never a client id or secret. |
| `create` | A connector in one context: provider, label, what to write per context and community (`coverage`), whether to read busy time (`busy`). For Google / Microsoft it answers an `authorization` (URL + `state`) — or, with `flow: deviceCode` (Microsoft), a `deviceAuthorization` (user code + address); for CalDAV it takes the password sealed, and for `icsBusy` the address sealed, and goes `active` at once. |
| `authorize/complete` | The client relays the code the provider redirected back with, and the `state`. The VTA redeems it with a PKCE verifier only it holds. |
| `list` / `show` | Connectors the caller has standing for — never a credential, a code, the provider account's name or address, or an iCal address. 0.2 adds the `flow` a grant was taken by. |
| `update` | Change label, coverage or busy reading; `reauthorize` asks the provider again, by either flow; `caldavPassword` replaces a CalDAV password, `icsAddress` an iCal address (each checked before the old one is dropped). |
| `remove` | Goes `removing` and closes any open device authorization at once; the sweeper deletes the VTA's calendar at the provider (unless `keepCalendar`), revokes the grant, erases the credential and everything written or read, and forgets the connector. An `icsBusy` connector holds no calendar and no grant: removing it erases the address and the busy time read from it. |

### One connector, several contexts (VTI-CAL-127 – 131)

A principal signs in to a provider **once**, and that connector serves every trust context its
`coverage` names. Each context it writes gets **a calendar of its own** in that account — named
by the context's `calendarName`, or `VTI — <context name>` — so it can be shown, hidden or
coloured there, and each context's entries are written only into its own calendar. Every
answer at 0.3 carries `calendars[]`: per context its name and state — `creating` (recorded, not
yet made), `active`, `removing` (no longer served: being deleted with what was written there)
or `missing` (deleted at the provider: made again by the next pass). The provider's identifier
for a calendar is never answered.

- **Adding a context** (`update` with a longer `coverage`) needs the caller's standing in it —
  `permissionDenied` at 0.3, `coverageInvalid` at 0.2 — and is answered `creating`; the next
  pass makes the calendar before anything is written into it.
- **Dropping a context** — taken off `coverage`, its write mode `off` everywhere, or the
  configuring party losing standing there — stops writing it at once, deletes its calendar
  with everything written there, and stops its busy time counting there in the same moment.
- **Renaming**: a changed `calendarName` is renamed at the provider (Google `PATCH`, Graph
  `PATCH`, CalDAV `PROPPATCH`).
- **`list`** without a context answers each connector once, however many contexts it serves —
  and nothing of one serving a context the caller has no standing in. With `contextId` at 0.3 it
  answers those serving that context (0.2: those homed there).
- **`remove`** deletes every context's calendar, one still `removing` included, unless
  `keepCalendar`.
- **Before 0.3**: a connector made by an earlier release has one calendar. Its next pass adopts
  it as its home context's (renamed `VTI — <context>`), moves what was written into it, and makes
  a calendar for each other context written.

**What the provider sees** (VTI-CAL-131). The contexts are in **one account**: the provider can
relate them to one another and to everything else it holds there. `pnm` says so before a context
is added; to keep two contexts apart at the provider, connect them through separate accounts.

```sh
pnm calendar connect --provider google --context work --also-context home   # one sign-in, two calendars
pnm calendar connectors contexts add <connector-id> --context home --write titles --calendar-name "Family"
pnm calendar connectors contexts set <connector-id> --context home --calendar-name "Home (VTI)"
pnm calendar connectors contexts remove <connector-id> --context home      # deletes its calendar
pnm calendar connectors list                                                 # each once, across contexts
```

### Why a provider is not offered (VTI-CAL-132)

`providers/list/0.2` answers, for a provider not offered, `reason` — `noClient` (none configured,
none shipped), `builtinOff` (shipped, but `builtin_clients = false` and none configured),
`disabledByOperator`, `unreachable` — and for an OAuth provider `notOffered[]`, each way in not
offered and why: `authorizationCode` for a `redirectKind` (`loopback`, `extension`) no client
admits (`redirectNotRegistered`), `deviceCode` where no client has `device_code = true`
(`deviceCodeDisabled`) or always for Google (`deviceCodeUnsupported`). Nothing more of the
configuration is answered. `pnm calendar connect --help-operator` prints, for each, the
operator's exact fix — the Google Cloud or Entra steps and the TOML below — ready to copy.

### Connecting: `pnm calendar connect`

The guided way in. It asks the VTA what it offers, shows only that, and connects with the
defaults most people want — **write busy time (no titles)** and **read busy time back**:

```console
$ pnm calendar connect
? Which calendar?
> Apple iCloud
  Google Calendar
  Microsoft (Outlook.com, Microsoft 365)
  Busy time only, from a private iCal address (any calendar)
  Another CalDAV server (Fastmail, Nextcloud, …)
```

- **Apple iCloud** asks for your Apple ID and an **app-specific password** (account.apple.com →
  Sign-In and Security → App-Specific Passwords) — never your Apple ID password — and seals it
  to the VTA.
- **Google** prints Google's sign-in address and waits on a loopback port for it to redirect
  back. Google has no device code for calendars, so this is the only way (VTI-CAL-119).
- **Microsoft** recommends a **device code** where the VTA offers one: it shows a short code and
  `https://microsoft.com/devicelogin`; you enter the code there, on any device, and the **VTA
  polls Microsoft for the grant itself** — nothing passes through `pnm`, and nothing needs to run
  on the machine the VTA runs on. The code is shown once, never stored or logged (VTI-CAL-121):
  enter it only because your own terminal is showing it to you. If your organisation forbids
  signing in with a code, Microsoft refuses it and `pnm` offers the browser instead
  (VTI-CAL-122).
- **Busy time only** takes a calendar's private address in iCal format (Google: Settings → your
  calendar → *Secret address in iCal format*; Outlook: Settings → Calendar → Shared calendars →
  *Publish a calendar* → ICS; iCloud: a calendar shared publicly), read without echo and sealed.
  The VTA reads it hourly for busy time and writes nothing.

Every question has a flag, and without a terminal (or with `--non-interactive`) nothing is
asked: a missing value is refused with the flag that gives it. A password or address is read
from stdin when piped.

```sh
pnm calendar connect --provider microsoft --context work                 # device code if offered
pnm calendar connect --provider microsoft --flow authorization-code --context work
pnm calendar connect --provider apple --username ada@icloud.com --context personal --write titles
pnm calendar connect --provider ics-busy --context work < address.txt
pnm calendar connect --provider google --context personal --no-busy
```

**The device code** (VTI-CAL-120 – 122). The VTA asks Microsoft for a device authorization for
the connector's scopes alone, only for a party with standing, and answers the user code to that
party only — the replay record never holds it (`BEARER_RESPONSES`). The device code is wrapped
like a credential (`cconn-device:<id>` in `external_secrets`, excluded from backups). The
connector shows `awaitingUser` while the VTA polls Microsoft's token endpoint itself — no sooner
than Microsoft's interval, five seconds slower after each `slow_down` — from a watcher per
connector and from the sweeper's minute, so an authorization survives a restart. It stops on the
grant (`active`, `flow: deviceCode`), a refusal or the code's expiry: a first grant then needs
granting again (`reauthorizationRequired`, `lastFault` `authorizationDenied` or
`authorizationExpired`); a **renewal** refused or lapsed leaves the earlier grant in use, the
connector back in its state before with the `lastFault` recorded. While a renewal is open the
connector writes nothing (its earlier busy time still counts). At most one device authorization
is open per connector; a new one, or an authorization code, replaces it.

**A private iCal address** (`icsBusy`, VTI-CAL-123, 124). The address is a credential — whoever
holds it reads the calendar — so it reaches the VTA only sealed
(`SealedPayloadV1::CalendarIcsAddress`), is kept like a password, and is never answered, logged,
audited, exported or backed up. It must be HTTPS at a public host (`webcal://` reads as
`https://`); up to three redirects are followed, each checked the same way (iCloud answers from
another `pNN` host). An address that does not answer with an iCalendar object is refused
(`addressRejected`) — at `create`, at `update`, and in a later read, which stops the connector at
`reauthorizationRequired` until a new address is given. Of each event only its start, end and
whether it is free or cancelled is kept; recurring events are expanded within the 90-day window
in their own time zone (`FREQ` daily / weekly / monthly / yearly with `INTERVAL`, `COUNT`,
`UNTIL`, `BYDAY` — an ordinal in a monthly rule — `BYMONTHDAY`, `EXDATE` and overridden
instances); a rule using anything else counts its first instance only, so busy time is
under-counted, never invented. `[calendar.connectors] ics_busy = false` turns these off.

**Audit** (VTI-CAL-126): `calendar.connector.device.open` and `calendar.connector.device.outcome`
(`granted`, `authorizationDenied`, `authorizationExpired`), and
`calendar.connector.address.replace` — by connector id and provider, never a code or an address;
and (VTI-CAL-127 – 129) `calendar.connector.calendar.created` and
`calendar.connector.calendar.removed`, by connector and context, never the provider's id.

**What is written** (VTI-CAL-103, 104, 109, 127). Only into the calendar the VTA creates for
each context the connector writes (`VTI — <context>` unless named; on a CalDAV server at
`vti-<id>-<context digest>`), never the principal's own. Per
context and community the principal picks `off`, `busy` (start and end only) or `titles` (start,
end and the event's title). Nothing else ever leaves: no description, place, attendee, link or
community. Each entry's UID is `sha256(connector ‖ community ‖ event)` truncated, so it is stable
for one connector and unlinkable across connectors. `notified` entries are written busy-only;
declined, withdrawn and cancelled ones are removed. The window is 7 days back to 400 days ahead.

**The outbox** (VTI-CAL-108). The calendar sweeper (`operations::calendar::sweep_loop`) runs
`calendar_connectors::settle_all` every minute; a task that changes a connector kicks one pass at
once. A pass diffs what the calendar should hold against what was written (kept as a digest per
entry) and puts or deletes the difference, one pass per connector at a time. A provider fault
backs off exponentially (honouring `Retry-After`) up to 6 hours; `grantRevoked` or
`credentialRejected` stops the connector at `reauthorizationRequired` until the principal grants
access again. A calendar deleted at the provider is created again and rewritten.

**Never made twice** (VTI-CAL-108). The VTA finds a context's calendar again rather than making
a second one when an answer is lost: a CalDAV calendar by its fixed address, a Google one by a
marker of the connector and context in its description, a Microsoft one by that marker in an
extended property (`String {00020329-0000-0000-C000-000000000046} Name vtiCalendarMarker`). A CalDAV connector is
recorded — answered to no one while it is being made — before its calendar is created; a
creation that is refused or interrupted is undone by the sweeper, which deletes the calendar
at that address and forgets the connector. Microsoft names its events itself: the VTA keeps
the id it answers and creates each entry with its UID as `transactionId`, which Graph uses to
refuse a duplicate.

**Busy time read back** (VTI-CAL-110 – 113). With `busy.enabled`, a pass reads free/busy at
most every hour: Google's `freeBusy` (the primary calendar, or the ones named); each
Microsoft calendar's `calendarView` asking only `start`, `end`, `showAs` and `isCancelled`
(every calendar but the VTA's own, or the ones named — `getSchedule` would answer for the
whole mailbox, the VTA's own calendar included); a CalDAV
`free-busy-query`, falling back — where the server refuses it, as iCloud does — to a
`calendar-query` that asks for `DTSTART`, `DTEND`, `DURATION`, `TRANSP` and `STATUS` only, read
and discarded in memory. Only the intervals are kept, widened to quarter hours; never a title,
never logged. They count as busy in the connector's own context, or in the contexts the
principal named (`busy.contextIds`), for booking-page busy shares, poll answers and find-a-time.
None of the connector's own calendars is ever read back.

**Credentials** (VTI-CAL-106). A refresh token, a CalDAV password, or a pending grant's PKCE
verifier is wrapped under the seed-derived imported-secret KEK and kept in `external_secrets`,
which is **excluded from backups**: a restored VTA holds the connectors but not their
credentials, and each goes `reauthorizationRequired` until the principal reconnects. Access
tokens are held in memory only. A CalDAV password reaches the VTA only sealed
(`SealedPayloadV1::CalendarCredential`) to a single-use wrapping key from
`keys/import-wrapping-key`, naming the server and account inside the seal; a bundle sealed for
another account is refused. Audit records name the connector, never the account.

**The grant** (VTI-CAL-101, 102). PKCE `S256`; a `state` of 256 bits, kept only as its digest,
single use, 10 minutes. The redirect is the client's — a loopback address on any port
(`http://127.0.0.1:<port>/…`, RFC 8252 §7.3) or a redirect the operator registered — and the
VTA never receives it. A grant that comes back with fewer scopes than asked is revoked and
refused (`scopeInsufficient`).

The lower-level commands, one per task:

```sh
pnm calendar connectors create --context personal --provider google --label Work --write titles --read-busy
pnm calendar connectors create --context personal --provider caldav \
    --endpoint https://caldav.icloud.com/ --username ada@icloud.com --read-busy   # asks for the app-specific password
pnm calendar connectors create --context work --provider microsoft --device-code --read-busy
pnm calendar connectors create --context work --provider icsBusy --label "Work (busy)"   # asks for the address
pnm calendar connectors list
pnm calendar connectors update <connector-id> --write busy
pnm calendar connectors update <connector-id> --reauthorize [--device-code]
pnm calendar connectors update <connector-id> --ics-address
pnm calendar connectors remove <connector-id>
```

For an OAuth provider `create` listens on a loopback port, prints the provider's address to
open, and relays the code itself; a client that catches the redirect elsewhere uses
`--redirect-uri` and `pnm calendar connectors complete <id> --state … --code …`. At most 8
connectors per VTA (`[calendar.connectors] limit`, `limitReached`).

### Built-in clients: signing in with nothing to register

The VTA ships the OAuth clients **OpenVTC publishes** for Google and Microsoft, the way a desktop
mail or calendar application ships its publisher's client (`vta-config/src/builtin_oauth_clients.rs`).
Where they are present, a principal connects by signing in — nobody registers an application.
They are **empty until OpenVTC registers them** (the maintainer checklist is
[`openvtc-oauth-clients.md`](../04-reference/openvtc-oauth-clients.md)); until then a provider is
offered only through the operator's own clients, as below.

- Google's built-in client is a *Desktop app* client for `pnm`'s loopback redirect. A built-in
  Google *Web application* client for the browser extension is shipped only if the maintainers
  accept publishing its secret, which Google treats as confidential; without one, the extension
  signs in to Google through an operator's own Web client. Microsoft's built-in app serves both
  redirects.
- The operator's own clients always come **first**: where both admit a redirect, the operator's is
  used, and an operator registering a built-in id itself overrides it.
- `[calendar.connectors] builtin_clients = false` turns them off. A connector made through a
  built-in client records that (`clientBuiltin` on its record), so its refreshes keep using it;
  once turned off, such a connector needs connecting again through the operator's client.
- The config attestation view lists the built-in client ids in use (`builtin_in_use`) — ids are
  public — and never a secret.

An operator configures its own clients to show its **own name and privacy policy** on the
provider's consent screen, to have its **own API quota** rather than sharing OpenVTC's, or because
it prefers no shared client identity across VTAs.

### Operator setup

An operator may register its **own** OAuth clients with each provider and name them in the VTA's
config. A provider with neither an operator's client nor a built-in one answers
`providerUnavailable`, whose message says the operator must configure one; CalDAV needs none.

A provider may need **several clients**, one per kind of redirect: Google issues a *Desktop app*
client for `pnm`'s loopback redirect and a separate *Web application* client, with its own id,
for the browser extension's redirect. A grant uses the client whose `redirect_uris` admit the
redirect it names — exactly, or a loopback address listed there on any port — and a redirect no
client lists is `redirectInvalid`. The connector keeps that client's id, so its refreshes use the
client its credential was issued to; a reauthorization through another client takes over only
once it completes.

The browser extension's redirect is

```
https://<extension-id>.chromiumapp.org/connectors
```

— for the plugin built from its committed key, `https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors`.
Check the id against the extension's Chrome Web Store item id: a store key that differs gives a
different id.

```toml
[calendar.connectors]
limit = 8
caldav = true                       # allow CalDAV connectors
ics_busy = true                     # allow busy time from a private iCal address
caldav_hosts = []                   # empty: any public HTTPS host; or e.g. ["caldav.icloud.com", "caldav.fastmail.com"]
builtin_clients = true              # offer OpenVTC's built-in clients after the operator's own

# Optional — the operator's own clients, tried before the built-in ones.
# Google: a "Desktop app" client for pnm …
[[calendar.connectors.google.clients]]
client_id = "1234-desktop.apps.googleusercontent.com"
client_secret = "GOCSPX-…"          # a Desktop client's secret is not confidential, but is sent
redirect_uris = ["http://127.0.0.1/callback"]                  # any port

# … and a "Web application" client for the browser extension.
[[calendar.connectors.google.clients]]
client_id = "1234-web.apps.googleusercontent.com"
client_secret = "GOCSPX-…"
redirect_uris = ["https://<extension-id>.chromiumapp.org/connectors"]

# Microsoft: one registration serves both redirects — and, with "Allow public client
# flows" enabled on it, a device code too.
[[calendar.connectors.microsoft.clients]]
client_id = "00000000-0000-0000-0000-000000000000"
tenant = "common"
redirect_uris = ["http://127.0.0.1/callback", "https://<extension-id>.chromiumapp.org/connectors"]
device_code = true                  # only after enabling "Allow public client flows" (below)
```

The original one-client shape — `client_id`, `client_secret`, `redirect_uris` and `tenant`
written directly in `[calendar.connectors.google]` — is still read, as the provider's first
client. Every `client_secret` is stripped from the config attestation view and never logged.

**Google** — in the Google Cloud console: create a project; enable the *Google Calendar API*;
configure the OAuth consent screen (External; add the scopes
`https://www.googleapis.com/auth/calendar.app.created` and, for busy reading,
`https://www.googleapis.com/auth/calendar.freebusy`; publish it, or add test users); create an
OAuth client ID of type **Desktop app** for `pnm` (loopback redirects on any port), and — for the
browser extension — a second client of type **Web application** whose authorised redirect URI is
`https://<extension-id>.chromiumapp.org/connectors`. List each as its own
`[[calendar.connectors.google.clients]]` entry.
`calendar.app.created` lets the VTA see only calendars it created, which is why it is asked
instead of `calendar`.

**Microsoft** — in Microsoft Entra ID → App registrations: a new registration (accounts in any
organisational directory and personal Microsoft accounts, for `tenant = "common"`); a *Mobile and
desktop applications* platform with redirect `http://localhost` (loopback ports are matched
loosely) for `pnm`, and — under the same *Mobile and desktop applications* platform, *Add a
custom redirect URI* — `https://<extension-id>.chromiumapp.org/connectors` for the browser
extension: a public client, no secret, PKCE. Not *Single-page application*: Entra lets an SPA
code be redeemed only by a cross-origin browser request (AADSTS9002327), and the VTA redeems it
server-side; not *Web*, which needs a client secret. One registration, one client id, both
redirects listed in its `redirect_uris` — or, needing no redirect, sign in with a code
(`--flow device-code`, below); API permissions `Calendars.ReadWrite` and `offline_access` (delegated). Microsoft has
no narrower calendar permission: **`Calendars.ReadWrite` lets the VTA read and change every
calendar in the account**, and the connect flow says so. The VTA writes only to the calendar it
creates and reads only start, end and free/busy status. Microsoft rotates refresh tokens; the
VTA keeps each new one in place of the old. Microsoft offers no revocation of a single grant,
so removing a connector deletes the VTA's calendar and erases the token, and the principal
removes the app under their account's permissions to end the grant there.

**Microsoft device code** — for a principal signing in from a device with no browser, or with no
loopback port to catch a redirect (a VTA in the cloud, a phone), the VTA can take the grant by a
device code (RFC 8628). In Entra ID → App registrations → your app → **Authentication** →
*Advanced settings*, set **Allow public client flows** to **Yes**, save, and add
`device_code = true` to that client. Without the setting Microsoft refuses the request, which the
VTA answers as `flowUnavailable`; `providers/list` offers a device code only for a client with
`device_code = true`. The device flow sends no client secret. A tenant can forbid the device flow
for its accounts (Conditional Access → *Authentication flows*); Microsoft then refuses the code at
sign-in, the connector shows `authorizationDenied`, and the principal signs in through the
browser instead. Google has no device flow for calendar scopes, so none is offered for it.

**CalDAV** — nothing to register. The principal makes an app-specific password (Apple ID →
Sign-In and Security → App-Specific Passwords; Fastmail → Settings → Privacy & Security →
Integrations). `caldav_hosts` narrows which servers may be named.

**Egress** (an enclave's allowlist, or any egress proxy): `accounts.google.com` is opened only by
the principal's browser; the VTA itself reaches `oauth2.googleapis.com` and `www.googleapis.com`
for Google, `login.microsoftonline.com` and `graph.microsoft.com` for Microsoft, and each CalDAV
host in `caldav_hosts` (`caldav.icloud.com` and the `pNN-caldav.icloud.com` partition hosts it
redirects to — the VTA follows no CalDAV redirects, so name the partition host as the endpoint if
iCloud answers with one). A private iCal address is fetched from whatever host it names
(`calendar.google.com`, `outlook.office365.com`, `pNN-caldav.icloud.com`, …), so an allowlist
that should admit `icsBusy` connectors names those hosts. Every fetch goes through the
foreign-fetch client: public addresses only, no redirects (bar an iCal address's three, each
checked), capped bodies.

## Not yet

- **Reminders on devices without a wake channel** are seen at the device's next read.

## Code

`vta-service/src/operations/calendar.rs` (storage, sync, reminders, feeds, receipts, sweeper),
`vta-service/src/operations/poll_answering.rs` (find-a-time),
`vta-service/src/operations/agenda.rs` (the personal agenda;
`trust_tasks/calendar_agenda.rs`),
`vta-service/src/trust_tasks/calendar.rs` (+ `calendar_tests.rs`),
`vta-service/src/routes/calendar_feed.rs`, `vta-sdk/src/client/calendar.rs`,
`vta-cli-common/src/commands/calendar.rs`; connectors:
`vta-service/src/operations/calendar_connectors/{mod,provider,ics}.rs`,
`vta-service/src/trust_tasks/calendar_connectors.rs` (+ `calendar_connectors_tests.rs`, against a
fake Google, Microsoft, CalDAV server and published calendar on a loopback port),
`vta-sdk/src/sealed_transfer/calendar.rs`,
`vta-cli-common/src/commands/{calendar_connect,calendar_connectors}.rs`.
