# Bookable resources

A community's shared things — a workshop that seats twenty, a projector, a van — booked by its
members, either for an event the community holds or on their own. This is the VTI Community
Resources chapter (VTI-RES-001 – 063), served as the `vtc/resources/*` Trust Tasks.

## What a resource is

A resource is a booking page whose host is the community rather than a member
([Booking pages](booking.md)). It offers time the same way:

- **Availability**: weekly windows of local time in the resource's own zone, with dated
  exceptions; buffers kept free before and after each booking; a minimum notice; a horizon
  (90 days unless the resource says otherwise).
- **Tiers**, each proven, never asserted: `members` by membership (optionally narrowed by an
  audience), `known` by a partner community's membership credential or a relationship in force,
  `guests` by the resource's link code. Each tier's rule may narrow the windows, set its own
  notice, require a manager's approval, and limit how many bookings one booker makes in a
  period. A resource that names no tier admits members alone.
- **What it may be booked for** (`use`): `events`, `standalone` or `both`, and the shortest and
  longest booking it takes (15 minutes to a day unless it says otherwise). A standalone booking
  starts on the resource's step (`slotStepMinutes`, 15 unless it says otherwise) after local
  midnight.
- **Capacity**, for a room: the most people it holds.

**The guest link** (VTI-RES-013, 014). A resource that offers the `guests` tier has a trigger
link (`https://<link host>/t#_from=<community DID>&_id=<code>`, a 256-bit code), issued when it
first offers `guests` and answered to its managers only, as `link` in `create`, `update`, `show`
and `list` 0.2. A guest presents the code as `linkCode`, and only the current link's code places
them in `guests`; any other code is answered as a resource they may not book (`notFound`), and
`list` shows a guest the linked resource alone. `update` with `rotateLink: true` issues a new link
and revokes the old in the same change (refused `tiersInvalid` without `guests`). Withdrawing
`guests` or retiring the resource revokes it. Bookings made with a revoked code stand. A rotation
is audited as `linkRotated`, never with the link.

## Who manages them

`vtc.resources.manage` unqualified creates resources and manages every one; qualified by one
resource (`resource:<resourceId>`) it manages that one — changing and retiring it, and deciding
and reading its bookings. A manager's acts are signed with their own key, never a member
portal's.

A change never moves, declines or cancels a booking already made. A room's capacity cannot be
lowered below the places of an event booked into it. Retiring a resource releases every booking
of it that has not started; the retired resource is kept, with its bookings, until the events'
retention period passes, and is never offered again.

## Booking

**For an event.** A host of the event books it, signing with their own key. The booking takes
the event's whole span — for a series, one occurrence's, named by its original start — and must
fit the resource's availability and lengths. A room booked for an event caps it: a published
event's places (its registration capacity) may never be more than the room holds, so an event
with no capacity cannot hold a room that has one.

**Standalone.** A booker in a tier the resource admits chooses a time. A member's standalone
booking is an event of its own: unlisted, roster hidden, the member its only host and its only
party, the resource as its place — so it reaches their calendar and reminders like any event. A
standalone booking by someone who is not a member is a booking alone; the community's signed
reply is their receipt.

Either kind is booked only if the time is still free when it is made, under one lock with every
other booking of the resource, buffers and all; a second booking of the same time is refused
`slotTaken`, offering the next free slots. A booking that needs approval is `pending` and holds
its slot until a manager approves or declines it.

**Cancelling.** The booker may cancel within their tier's minimum notice; a host of the event it
is for, or a manager, at any time before it starts. Cancelling a member's standalone booking
cancels its event.

## A booking follows its event

When an event, or one occurrence of a series, moves, its bookings move with it — or the change
is refused `resourceTaken`, leaving the event and the booking as they were. A series split
carries each booking for an occurrence from the split onward to the continuation, under the
same rule. When the event is cancelled or deleted, or an occurrence cancelled, its bookings that
have not started are **released**, with the reason shown to those who may read them.

## Who sees what

- Anyone a resource's tiers admit sees the resource with their own tier's rule, and its time as
  merged booked intervals (with their buffers) and free slots — never who booked, for what, or
  why a slot is not offered.
- A booking itself — who booked it, in which tier, for which event — is read only by the
  resource's managers, the booker and, for an event, that event's hosts.
- A manager learns an event only by its identifier; they read the event itself only as the
  events rules let them.

## Settings and retention

`[events] resources` (default on, wherever events are) turns resources off: changes are refused
`resourcesOff`, and reads answer as if nothing existed. Bookings that ended, were declined,
cancelled or released are deleted `answers_retention_days` after their end, keeping only what
the audit trail records. Every creation, change, retirement, booking, decision, cancellation and
release is audited by reference, with the signer.

## Tasks

| Task | Who |
|---|---|
| `vtc/resources/create/0.2` | a manager (unqualified) |
| `vtc/resources/update/0.2`, `retire/0.1` | a manager of the resource |
| `vtc/resources/show/0.2`, `list/0.1`, `slots/list/0.1` | a booker the tiers admit, or a manager |
| `vtc/resources/bookings/book/0.1` | a host of the event; standalone, a booker the tiers admit |
| `vtc/resources/bookings/decide/0.1` | a manager of the resource |
| `vtc/resources/bookings/cancel/0.1` | the booker (within notice), the event's host, or a manager |
| `vtc/resources/bookings/list/0.1` | a manager of the resource, the event's host, or the booker for their own |

The events tasks carry the resource rules for the bookings an event holds: `vtc/events/update`
and `publish` 0.4 (`resourceTaken`, `resourceCapacityExceeded`), `occurrences/update` and
`series/split` 0.1 (`resourceTaken`), `cancel` 0.4 and `delete` 0.1 (release).

## Screens

- **Console** (`/admin/events/resources`, `plugins/resources.tsx`): a manager makes, changes and
  retires a resource; sets its tiers, windows, buffers, lengths and capacity; sees, copies and
  rotates its guest link; and reads its bookings, approving or declining those waiting and
  cancelling others. On an event's Details tab its host books a resource for the event and
  releases it; the community's refusals (`slotTaken`, `resourceTaken`, a room too small) are shown
  as it words them.
- **Member portal** (`#/resources`, `#/resources/<resourceId>`, `members/Resources.tsx`): the
  resources the member may book on their own, their free times for a chosen length, booking one,
  and the member's own bookings with cancelling. The portal's key is accepted for these; a
  manager's act and a booking for an event take the console.

A guest has no screen here: a guest books with their own agent, presenting the guest link's code.

Code: `vtc-service/src/resources/mod.rs`, `vtc-service/src/trust_tasks/resource_tasks.rs`.
Design: `docs/05-design-notes/vtc-events.md`, decision 20.
