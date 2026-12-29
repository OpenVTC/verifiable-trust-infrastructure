# Booking pages

A member can offer a **booking page**: "book a meeting with me". They publish half-hour
calls on Tuesday and Thursday afternoons in their own time zone, with a day's notice and no
more than three a day. Members of the community book straight in; members of a partner
community book once they show they belong to it, and their calls wait for the host to
accept; anyone else asks through the page's link, and their requests always wait.

Specification: the VTI Community Booking Pages chapter (VTI-BKG-001 – 067), which builds on
Community Events. Wire: the `vtc/booking/*` Trust Tasks — `pages/create`, `update`, `show` and
`list` at 0.2, `pages/hosts/accept` and `leave` and the rest at 0.1. Design:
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
| Keep a page | any active member, for themselves only (`pages/create`, `update`, `delete`). On a team page only its owner changes or deletes it |
| Host a team page | an active member the owner invited, from their own acceptance (`pages/hosts/accept`) until they leave (`pages/hosts/leave`) |
| See a page | its hosts — owner, accepted and invited — in the hosts' view; a booker in a tier one of its meeting types offers them. Anyone else is told it does not exist |
| List pages | active members: the pages a tier admits them to, and with `mine` those they own, host or are invited to |
| Book, reschedule, cancel | the booker; each host of a booking cancels it at any time |
| Supply busy time | a host of the page — its owner or an accepted host — signed as their membership identifier, for themselves alone; in practice their own agent |

A host's acts, accepting and leaving included, take the host's own key, never the member
portal's delegated sign-in key.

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
the booker's limit, and clear — for a host — of:

- the buffers around every booking that takes their time, on every page they host in the
  community;
- their events in the community — those they host and those they are going to;
- the busy time their own agent supplied for the page.

Slots start at each window's start and step by the meeting's length. Nobody is told why a
slot is not offered.

## Team pages

A page can be a **team page** (VTI-BKG-060 – 067): its owner names up to seven other active
members to host it with them, and a mode fixed when the page is created. A page created
without a team never gains one.

```json
"team": { "mode": "roundRobin", "invite": ["dir_SamOkafor0000000"] }
```

- **Hosting is the member's own choice.** An invitee is offered nothing, booked for nothing and
  shown to no booker until they accept with `pages/hosts/accept`, signed as their membership
  identifier. A host or an invitee leaves with `pages/hosts/leave`; the owner deletes the page
  instead. The owner invites more hosts, or removes them, with `pages/update` (`invite`,
  `removeHosts`).
- **`roundRobin`** books one host. A slot is offered where at least one accepted host is free,
  each by their own time. The community picks the host — the one with the fewest bookings on the
  page that have not started, then whoever accepted first, the owner before every other host —
  and the booker never chooses or learns in advance whom they will meet. A reschedule keeps the
  host where they are free, and otherwise picks again.
- **`collective`** books every accepted host at once, so a slot is offered only where all of them
  are free. A booker may see a collective page's accepted hosts; nobody sees an invitee.
- **A booking's hosts** are the hosts it books and the owner, who hosts every booking on the
  page. Each of them sees it, holds a `going` registration so it reaches their own agent, and may
  cancel it; another host of the page does not.
- **A host who leaves**, is removed, or leaves the community has their busy time for the page
  discarded. Each round-robin booking of theirs that has not started moves to another accepted
  host free for its slot — the same event, its `sequence` raised — or is cancelled where none is.
  A collective booking drops them from its hosts, its `sequence` raised. `pages/hosts/leave` and
  `pages/update` answer how many bookings were moved and how many cancelled.

Each invitee is told by a `bookingHost` notification (VTI-BKG-068, VTI-NTF-069), and no other
way: when a page is created naming them, or the owner invites them with `pages/update`. It
names the community, the page's identifier and `vtc/booking/pages/show/0.2` to open it, with
the member as its audience — never the owner, the meeting types, the mode or the other hosts;
it states no period and is never relayed. It is withdrawn (a higher revision, `withdrawn`) when
the owner removes the invitee before they accept, the page is deleted, or the invitee stops
being an active member before accepting; it lapses, with nothing withdrawn, when they accept or
leave. The notice is recorded before it is sent (`bknote:` in the `events` keyspace) and the
events sweeper is its only sender, through the durable member push. An invitee also finds the
page with `pages/list` (`mine`).

## Busy time

The host's agent — the VTA, while its principal's choice to share busy time with the page
stands ([`calendar.md`](../02-vta/calendar.md)) — supplies the host's busy time with `vtc/booking/busy/put`: merged intervals
on whole quarter hours, at most ninety days ahead, and nothing else — no title, no place, no
community. Each supply replaces that host's last, leaving every other host's as it was; an empty one
withdraws it. The community reads it
only as the absence of slots, and records only that it was supplied, never what.

## A booking is an event

Booking a slot makes an unlisted `meeting` in the community calendar, with a hidden roster.
Only its parties see it: its hosts run it — no calendar runner, appointed host or invitation
reaches it — and the booker holds a registration (`going`, or `pending` until a host decides it
with `vtc/events/registrations/decide`). Each host holds a registration too, so the booking
reaches every party's agent through `vtc/events/mine/list`, and each is reminded by their own
agent. The meeting type's place is the event's access details,
released only to the parties of an accepted booking; the booker's answers are read by the host
only and deleted on the events' retention schedule.

A reschedule moves the event and raises its `sequence`; the booker may reschedule or cancel
only while the tier's notice allows. Cancelling a booking cancels its event. Deleting a page,
or its owner leaving the community, cancels every booking on it that has not started.

## Not yet

- A guest's booking from the page's link in a browser: a guest books with their own agent.

The pages are in the console (*Events → My booking pages*, kept with the operator's own console
key) and the member portal (`#/book`, booking as a member); see
[`events.md`](events.md#pages).

### Team pages on screen

- **Console.** A new page may be made a team page: its mode (*Round robin* or *Everyone
  together*), fixed from then on, and up to seven members invited to host (VTI-BKG-060). On a
  saved team page its owner sees every host and their state and busy-time supply, invites more
  and removes hosts; both are sent with *Save page* (`invite`, `removeHosts`). A page the
  operator hosts or is invited to host but does not own opens read only, with *Accept*,
  *Decline* or *Stop hosting* (`pages/hosts/accept`, `pages/hosts/leave`), signed with the
  console key — the member's own (VTI-BKG-061, 066). *My booking pages* lists invitations to
  host first. Which pages are the operator's is read from their own directory card
  (`vtc/directory/card/show`).
- **Portal.** `#/book` lists the member's invitations to host by the page's identifier alone,
  until they open the page (VTI-BKG-069), read from `pages/list` with `mine` and from the
  `bookingHost` notifications the member's agent holds, which the wallet passes on
  (`window.vtaWallet.notifications`). Where the wallet can answer one, *Accept* and *Decline*
  ask it: the member decides in the wallet's own window and the wallet signs as them and sends
  `pages/hosts/accept` or `leave`. Otherwise *Answer in the console* sends them to the console's
  page. Accepting is never signed with the portal's key (VTI-BKG-061). A page's booker sees its
  mode and, on a collective page, the hosts who
  accepted — exactly as the community answers it, never an invitee (VTI-BKG-064).
