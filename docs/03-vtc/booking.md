# Booking pages

A member can offer a **booking page**: "book a meeting with me". They publish half-hour
calls on Tuesday and Thursday afternoons in their own time zone, with a day's notice and no
more than three a day. Members of the community book straight in; members of a partner
community book once they show they belong to it, and their calls wait for the host to
accept; anyone else asks through the page's link, and their requests always wait.

Specification: the VTI Community Booking Pages chapter (VTI-BKG-001 – 053), which builds on
Community Events. Wire: the `vtc/booking/*` Trust Tasks at 0.1. Design:
[`vtc-events.md`](../05-design-notes/vtc-events.md), decision 28.

## Turning it on and off

Booking pages are on wherever events are. `[events] booking_pages = false` turns them off:
creating, changing or deleting a page is then refused `bookingOff`, and every other booking
task answers as if no page existed.

```toml
[events]
booking_pages = true   # the default
```

The community's `events` policy (VTI-EVT-080) is asked last when a page is created or
changed, and may refuse it. Its input names the page instead of a calendar and an event:

| `input.operation` | `input.page` |
|---|---|
| `bookingPageCreate`, `bookingPageUpdate` | `{ pageId, tiers, meetingTypes }` — `tiers` is every tier any meeting type offers |

A community that refuses pages open to guests uploads, for example:

```rego
decision := {"effect": "deny", "with": {"reason": "no pages for guests here"}} if {
    startswith(input.operation, "bookingPage")
    "guests" in input.page.tiers
}
```

## Who may do what

| | |
|---|---|
| Keep a page | any active member, for themselves only (`pages/create`, `update`, `delete`) |
| See a page | its host; a booker in a tier one of its meeting types offers them. Anyone else is told it does not exist |
| List pages | active members: the pages a tier admits them to, and their own |
| Book, reschedule, cancel | the booker; the host cancels any booking on their page at any time |
| Supply busy time | the page's host, signed as their membership identifier — in practice their own agent |

A host's acts take the host's own key, never the member portal's delegated sign-in key.

## Tiers

Each meeting type says which of three tiers may book it, and for each: the windows it is
offered (within the page's), its notice, whether it needs the host's approval and a limit per
booker.

| Tier | Who | Proven by |
|---|---|---|
| `members` | active members, optionally narrowed by an audience rule | membership |
| `known` | members of the partner communities the rule names, or (with `relationships`) any party with a relationship in force with the community | a partner's membership credential presented with the request, or the community's relationship records |
| `guests` | anyone else | the page's link code |

A booker is placed in the **most trusted tier they prove** — never the one they claim. A
presentation that does not verify, or names no partner the page admits, is refused
`presentationInvalid`. `guests` bookings need the host's approval unless the host turned it
off; every request from a signer the community holds no entry for is charged to the bounds
for senders without standing.

## The page's link

The host sees the page's link — a trigger link from the community, whose handle is the page's
link code: `https://link.trustoverip.org/t#_from=<community DID>&_id=<code>` (the host is
`admin_ui.sign_in_link_host`). A guest presents the code as `linkCode`. Nobody but the host is
shown the link.

## Slots

A slot is offered only where it fits wholly inside the availability, after the notice and
before the horizon (60 days unless the meeting type says otherwise), under the day's cap and
the booker's limit, and clear of:

- the buffers around every booking on the host's pages in the community;
- the host's events in the community — those they host and those they are going to;
- the busy time the host's agent supplied.

Slots start at each window's start and step by the meeting's length. Nobody is told why a
slot is not offered.

## Busy time

The host's agent — the VTA, while its principal's choice to share busy time with the page
stands ([`calendar.md`](../02-vta/calendar.md)) — supplies the host's busy time with `vtc/booking/busy/put`: merged intervals
on whole quarter hours, at most ninety days ahead, and nothing else — no title, no place, no
community. Each supply replaces the last; an empty one withdraws it. The community reads it
only as the absence of slots, and records only that it was supplied, never what.

## A booking is an event

Booking a slot makes an unlisted `meeting` in the community calendar, with a hidden roster.
Only its two parties see it: the host runs it — no calendar runner, appointed host or
invitation reaches it — and the booker holds a registration (`going`, or `pending` until the
host decides it with `vtc/events/registrations/decide`). The host holds a registration too,
so the booking reaches both parties' agents through `vtc/events/mine/list`, and both are
reminded by their own agents. The meeting type's place is the event's access details,
released only to the parties of an accepted booking; the booker's answers are read by the host
only and deleted on the events' retention schedule.

A reschedule moves the event and raises its `sequence`; the booker may reschedule or cancel
only while the tier's notice allows. Cancelling a booking cancels its event. Deleting a page,
or its host leaving the community, cancels every booking on it that has not started.

## Not yet

- Team pages (round-robin and collective bookings).
- A guest's booking from the page's link in a browser: a guest books with their own agent.

The pages are in the console (*Events → My booking pages*, kept with the operator's own console
key) and the member portal (`#/book`, booking as a member); see
[`events.md`](events.md#pages).
