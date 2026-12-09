# Data rooms: limits on what an agent's read credential reaches

Status: **proposal for review, not a plan** (2026-12-07, revised the same day
for the maintainers' comments on its PR; §12 lists what changed). Nothing here
is built or specified beyond what §1 describes as existing, except layer 2
(§5.2), which is built on `main` (#3135) and ships in the next VTA release; §5.2
describes it as built. It is the VTI half
of a layered design whose client half is a proposal to Keyring's agent-connect
plan (layered room read access for agents), which holds the client detail:
Keyring's screens, the plugin's enforcement and the consent model. This note is
meant to be read on its own. Any change to a task or a credential below goes to
its specification first (§7, *Where each change is specified*).
The Keyring proposal calls this note's layers 1, 2 and 3 its VTA layers (a), (b)
and (c), and cites the decisions in §8 as "VTI note D1" to "D5".

## 0. Summary

A person can let their AI agent read an `open` room they belong to. The agent
asks the person's VTA for a presentation (`rooms/keys/present/0.2`), and the VTA
mints a one-action `read` leaf for four hours, bound to the agent. With it the
agent lists and reads the room at the host directly.

On the client side, Keyring and its agent plugin are adding an **agent room-read
grant**, written once as a grant description (§5.3): an owner-visible switch per
agent and per room, with a scope ("recent posts"), a window (how many posts, how
long each, how many bytes), a not-before time (nothing written before the room
was told), an end time, and the grantor. Room members are told when it is
turned on, and the plugin keeps a log. All of that is held **by the plugin**.

The agent needs a read leaf for a room to find the posts that mention it at
all, and the leaf reaches every record in the room. So no VTA or host layer can
tell an agent that only answers mentions from one that reads recent posts: what
the VTA and host can hold is the agent's reach into **a room as a whole**. This
note proposes that they hold that reach to what the owner set on the agent's
entry. Three layers, each useful alone:

| Layer | Limit | Enforced by | VTI change |
|---|---|---|---|
| 1 | Which rooms are offered | VTA, at `present` | **None**: the ACL entry's room list exists (#2993); Keyring writes it on every offer and withdrawal |
| 2 | How long a leaf lives; when an offer ends | VTA, at `present`, and the host through the leaf's `validUntil` | **Built (#3135)**: an optional cap on an entry's leaf lifetime, a per-room end time as an object in the existing room list, and readers that tolerate the object |
| 3 | Nothing older than a floor | Host, on `list` and `get` | **Larger, optional, later**: a record floor stated in the credential, like purposes (VTI-ACL-110) |

**Recommendation:** agree layer 1 as the intended use of the room list now;
use layer 2 (§5.2, built in #3135) from the next VTA release, whose
leaf-lifetime cap shortens how long a withdrawal takes to bite; take layer 3 through the
credential specification the same way purposes went. The grant itself stays
the client's: the VTA does not verify it, and `present/0.3` (built) takes only plain
narrowing members and an opaque grant id for its audit row (§5.3). Counts and
sizes (20 posts, 1000 characters, 12 KiB) stay client policy: §5.4 explains
why a host cannot hold them cheaply.

## 1. How an agent reads a room today

Verified against `main` at `ca2cff429` (2026-12-06), and re-checked at
`7cb3300e4`, which changes none of the files cited here.

**Minting** (`vta-service/src/trust_tasks/room_keys.rs`,
`vta-service/src/operations/room_oracle.rs`):

- Request `{ roomId, action, ext? }`; the schema is closed
  (`additionalProperties: false`), so the generated type rejects an unknown
  member with `malformedRequest`. `ext` is the framework's reverse-DNS extension
  object (each key a reverse-DNS namespace); the handler reads only `roomId` and
  `action`, so anything under `ext` is accepted and ignored.
- Gates in order: the `roomPresent` capability; the entry's room list
  (`require_room_in_scope`, `operations/room_member.rs`); a persona the caller
  may act as that holds the room's VAC and VMC; and attenuation, which refuses
  to widen.
- The leaf: issued by the persona under `IssuerScope::Directed`, subject = the
  DID the transport authenticated (never a payload value), actions =
  `[action]`, `validFrom` = now, `validUntil` = now + `PRESENTATION_LIFETIME`
  (4 hours, a constant). It states nothing about which records it reaches.
- Audited as `rooms.keys.present`, with the room as resource and the agent as
  actor.

**Which rooms.** Since vta-service 0.93.0 (#2993) an entry may carry
`ext["org.openvtc.rooms"]` on `acl/grant/0.3` / `acl/update/0.3`: absent is
every room, an array is only those rooms, an empty array is none. It is a VTI
extension member, read by `rooms_from_ext` (`vta-sdk`, `acl_management::entry`),
which accepts only an array of room ids or `null` and refuses anything else as
`malformedRequest`; it is stored as `AclEntry::presentation_rooms`
(`vti-common`). The VTA reads the stored entry on every call, so a change binds
the agent's next request. The same list gates `rooms/keys/act`,
`rooms/keys/seal` with `signAsPrincipal` and every member task acting as a
persona, not only `present` (`docs/02-vta/data-rooms.md`, *Rooms: which rooms
an agent may present in*).

**Reading** (`vti-rooms-host/src/records.rs`, `vti-rooms/src/authz.rs`): the
host verifies the chain, binds the leaf to the presenter and checks the room's
revocation list. `list_records` then serves the page the request asked for
(`sinceVersion`, `beforeVersion`, `limit`, `order`), metadata only;
`get_record` also holds the read to the chain's purposes (VTI-ACL-110,
`rooms/records/get/0.4`) before serving a body. The host reads no ACL or roster
of its own (invariant I5); everything it knows about the reader comes from the
chain (`VerifiedChain`: `subject`, `member`, `actions`, `valid_until`,
`purposes`).

**Who decides what.** The VTA decides whether a leaf is minted, for which room
and for how long. The host decides what a leaf reaches. Today the only limits a
leaf carries are its action and its lifetime.

## 2. Why

An agent that answers "@agent what is the homework?" from a room has to read
that room. The owner decides that it may, per room, for a time; the room's
other members are told. Those are the people whose posts are read, and their
consent is the core of the design, not a detail of it.

The property worth having is that **what the owner set is what the agent can
reach**, not only what a well-behaved agent chooses to do, wherever that can be
held. The recent-posts window cannot be: the agent reads the room to find its
mentions, so the window is the client's to keep, and the client says so. What
can be held is the agent's reach into the room as a whole: which rooms, for how
long a leaf at a time, until when an offer stands, and later from what point in
the room's history. Today a leaf is good for any room in the entry's scope and
any record, for four hours at a time, renewable while the entry stands; each
layer below narrows one of those.

## 3. Consent model

- **Members** of an open room already accept that every member, and every
  member's client, can read and copy their posts. Something new happens when a
  member's agent reads them: the posts reach a third party (the owner's AI
  service). The client half handles this socially: a room-level ceiling set by
  whoever governs the room ("Not allowed" / "See mentions only" / "May read
  recent messages"), a line in the room when an agent is added, a notice record
  when an owner turns reading on, a visible state while it is on, and a member
  opt-out ("Keep my messages out of agents' context in this room") that agents
  following the room's rules honour. Rooms with minors (school classes) stay
  "See mentions only" until the project's owners set a policy with the
  schools; that is an open question on the client side.
- **The owner** grants within that ceiling, per agent and per room, with an end
  time (default 7 days; 1 day and "until I turn it off" also offered).
- **The VTA** is where the owner's offer of a room can be held to. It already
  decides whether a leaf exists at all; this note asks it to keep deciding
  which rooms, and also how long a leaf lives and until when an offer stands,
  from what the owner's client wrote into the agent's entry, never from what
  the agent asks for. The agent may ask for **less** (an earlier end, §5.3) and
  never obtains more.
- **The host** is where "nothing older than" can be held to, because only the
  host sees the records. That needs the limit to travel in the credential
  (§5.4).

What is enforced and what is a rule agents follow should be stated plainly in
the product: "agents that follow this room's rules" for the window, the opt-out
and the counts, "cannot" only for what the VTA or host refuses. Keyring labels
each grant by what holds it, from "The agent follows these limits" (no layer)
to "Your VTA lets it into only the rooms you offered" (layer 1), adding that a
removal takes effect within the capped lifetime (layer 2) and that it is never
served posts from before it was added (layer 3, where a host announces it).
Whether the agent reads recent posts, how many and until when are never
labelled as enforced.

## 4. The ask

**Is:**

1. Confirm that the entry's room list (#2993) is the intended way for a
   client to limit an agent to the rooms the owner offered it, and that a client
   should set it on every offer and withdrawal (§5.1, D1).
2. Build layer 2 by the lighter path: per-room end times as objects in the
   existing 0.3 room list, readers that tolerate them, and an optional cap on
   an entry's leaf lifetime (§5.2, D3). **Built in #3135.**
3. `rooms/keys/present/0.3` with plain optional narrowing members and an opaque
   grant id for the audit row; the client's grant itself under a client-owned
   `ext` namespace the VTA ignores (§5.3, D2).
4. Take a host-enforced record floor (§5.4) to the credential specification,
   later, on the purposes pattern (D4).

Counts and sizes at the host are not asked for (D5), and neither is a
room-level ceiling at the host (§5.5).

**Is not:**

- No change to rooms, tiers, the host's invariant I5, or any room that no
  client limits: an entry without the new members behaves exactly as today.
- No new capability for agents, and no change to the four-hour lifetime as a
  ceiling.
- No host-side roster or registry. "Offered to this agent" lives in the agent's
  entry at the person's VTA, which is where it can be said no to.
- No VTA verification of a client-defined grant (§5.3).
- No promise about posts already read (§9).

## 5. Design

### 5.1 Layer 1: which rooms (no VTI change)

Keyring, as the person's own (admin) client, writes the agent's room list with
`acl/update/0.3` whenever an owner offers or withdraws a room. The VTA then
refuses `present` for any other room with `permissionDenied`.

`acl/update/0.3` needs an Admin caller, an entry that is not the caller's own,
an entry the caller wholly administers, and a result within the caller's
authority (`vta-service/src/trust_tasks/acl.rs`, `handle_update`;
`operations/acl.rs`, `caller_covers_entry` and `validate_within_caller`); the
subset rule (VTI-ACL-053) means the session writing the list needs each room
in its own scope, which an unrestricted admin has. **Assumption:** Keyring's
session meets these for the agent entry it created at pairing. Fallback, same
tier: the owner runs `pnm acl rooms <agent-did> --rooms …`, which has the same
effect.

### 5.2 Layer 2: how long a leaf lives, and until when an offer stands (small VTA change)

Three parts, in one change.

**A cap on the entry's leaf lifetime.** An entry may carry an optional maximum
lifetime for the leaves `present` mints for it (about one hour is the suggested
value for an agent). The leaf's `validUntil` is then
`min(now + PRESENTATION_LIFETIME, now + cap)`. `PRESENTATION_LIFETIME` stays the
ceiling. Today a withdrawal stops new leaves but a leaf already issued lives up
to four hours; the cap shortens that with no host change. As built, the cap
is `ext["org.openvtc.presentation-lifetime-secs"]` on the entry: whole seconds,
from 60 up to `PRESENTATION_LIFETIME` (14400), and `null` on `acl/update`
clears it (the `ext` key pattern refuses camelCase, hence the hyphens). It sits
beside the room list, not inside it, because it bounds every leaf whether or
not the entry names rooms. The subset rule covers it: a granter whose own
leaves are capped cannot write a longer cap, or none. `pnm acl rooms
<agent-did> --leaf-lifetime 1h` sets it; `--leaf-lifetime-none` clears it.
**An older VTA ignores the cap rather than refusing it**, so a client reads the
entry back (`acl/show`) and claims the capped lifetime only if the cap is
there.

**A per-room end time, by the lighter path.** Each room in the existing 0.3
list may be an object instead of a string:

```jsonc
// acl/grant/0.3, acl/update/0.3: ext["org.openvtc.rooms"]
[
  "did:webvh:…:room-a",                                         // as today: no end
  { "roomId": "did:webvh:…:room-b", "until": "2026-12-14T00:00:00Z" }
]
```

- After `until`, the room is out of scope: `permissionDenied`, the same as a
  room not listed. Because the check is the existing room-list check
  (`AclEntry::may_present_in`, behind `require_room_in_scope`), the end time
  also ends everything else that list gates for that room (§1): it ends the
  agent's whole reach into the room, mentions included. That is the plain
  reading of "offered until", and it is why a client writes it only for an
  offer that ends, never for the end of a narrower grant such as reading
  recent posts.
- Before it, the leaf's `validUntil` is also capped by `until`, applied where
  `present_as` (`operations/room_oracle.rs`) computes the leaf's expiry today.
  Hosts already refuse an expired chain, so the end binds the read itself, not
  just the next mint, and holds while the owner's phone is offline.
- The `rooms.keys.present` audit row's detail records the leaf's
  `validUntil`, and the room's end time (`roomUntil`) and the cap
  (`lifetimeCapSecs`) where the entry has them.
- **Replacing the list replaces the end times.** `acl/update` writes the whole
  list, so a client that writes it on every offer and withdrawal re-sends each
  room's `{roomId, until}` object; a room it sends as a plain id has no end time
  afterwards. A room named twice with different end times, an object with a
  member other than `roomId` and `until`, or an `until` that is not an RFC 3339
  time is refused with `malformedRequest`, and nothing is stored.
- **Not sticky against administrators.** End times and the cap bind the agent,
  not the people who manage its entry: an administrator whose own entry has no
  end time for the room (or no cap) can lift or extend them with `acl/update`,
  as the subset rule allows (it bounds a writer by its own entry, never by the
  entry it writes). A client's labels describe a limit on the agent, not on
  the owner's other admin clients.
- A watch (`rooms/keys/watch`) armed while the room was in scope passes no
  signal on after `until`, so the end covers signals as well as reads.
- `pnm acl rooms <agent-did> --rooms <ids> --until <time|7d>` writes end times.
- The subset rule extends to end times: a granter whose own entry ends a room
  at a time cannot write a later or absent end time for that room on another
  entry (VTI-ACL-053, which today bounds the whole entry's `expiresAt`).
- Stored rows written before the change read as "no end time"
  (`#[serde(default)]`, as `purposes` was added to `AclEntry`), so no store
  migration is needed.

No task version changes and no trust-tasks-tf change: the list is a VTI
extension member. Writing an object fails safe on an older VTA:
`rooms_from_ext` refuses it as `malformedRequest` and nothing is stored, so a
client treats that refusal as "not supported" and writes the plain list.

**Readers that tolerate the object.** Reading the list back does not fail
safe: anything that parses it from `acl/show` or `acl/list` with
`rooms_from_ext` (older SDKs, `pnm`) errors on an object. The same change makes
`rooms_from_ext` and `pnm` accept a room as a string or an object, with tests,
and clients that read entries (Keyring among them) do the same before any
entry carries an object.

Documented in `docs/02-vta/data-rooms.md` beside the room list. Why this was
the smallest useful change: one optional entry member, one more
shape in the room list, one `min` where the leaf's expiry is computed, and no
credential or host change. Layer 3 (§5.4), if built, may add an optional floor
to the same per-room object; a VTA from #3135 refuses any member other than
`roomId` and `until` with nothing stored, so a floor sent to it fails safe the
same way an end time does on an older VTA.

### 5.3 The client's grant on `present`

> **Built.** `rooms/keys/present/0.3` (trustoverip/dtgwg-trust-tasks-tf#1514) is
> pinned in `vti-specs-rooms` and served beside `0.2`, which is unchanged
> (`vta-service/src/trust_tasks/room_keys.rs`,
> `operations/room_oracle.rs::present_as_until`). The audit row records
> `requestedValidUntil` and `grantId` beside the leaf's `validUntil`; the SDK
> call is `VtaClient::room_present_v0_3`. Documented in
> `docs/02-vta/data-rooms.md` §7.

The VTA does not verify the client's grant. Narrowing needs no proof of the
owner's intent, because asking for less is always allowed; and the bound that
holds whether or not the agent cooperates is the entry (§5.1, §5.2), not the
request. Verifying a client-defined object would also tie the VTA to a client
schema, and a signature as a persona proves little beyond "signed through the
VTA", which holds the persona keys.

**`rooms/keys/present/0.3`** adds plain optional members:

- `validUntil`: an earlier end for the leaf; the VTA takes the earliest of it,
  the entry's per-room end time, the entry's cap and
  `now + PRESENTATION_LIFETIME`. A later value changes nothing.
- Later, with layer 3, a floor the request may raise above the entry's, never
  lower.
- `grantId`: an opaque string, recorded in the `rooms.keys.present` audit row,
  so "which agent asked for what standing, under which client grant" is
  answerable at the place that minted it. The VTA does not interpret it.

Announced through `trust-task-discovery` like any served version.

**The full grant** travels under a client-owned `ext` namespace, which every
version of `present` accepts and ignores; `org.openvtc.*` stays VTI-defined.
The Keyring proposal sends it as `ext["edu.harvard.seas.atl.keyring"].readGrant`
on `present/0.2` and `0.3` alike:

```jsonc
{
  "roomId": "did:webvh:…:room-b",
  "action": "read",
  "validUntil": "2026-12-14T00:00:00Z",              // present/0.3 only
  "grantId": "6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44",  // present/0.3 only
  "ext": {
    "edu.harvard.seas.atl.keyring": {
      "readGrant": {
        "type": "keyring/agent/room-read-grant/1.0",
        "grantId": "6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44",
        "room": "did:webvh:…:room-b",
        "agent": "did:key:…",
        "grantor": "did:webvh:…:owner-persona",
        "scope": "recentPosts",
        "window": { "maxPosts": 20, "maxChars": 1000, "maxBytes": 12288 },
        "notBefore": "2026-12-07T10:00:00Z",
        "notBeforeVersion": 412,
        "endsAt": "2026-12-14T00:00:00Z",
        "issuedAt": "2026-12-07T10:00:05Z"
      }
    }
  }
}
```

The grant's members are the Keyring proposal's to define; whatever lets the
plugin trust a grant (the Keyring proposal sends it inside the owner's signed
room offer) is likewise the client's question, not the VTA's.

### 5.4 Layer 3: a floor (optional, host-enforced, later)

The only limit here a host can hold without keeping state per reader is a
**floor**: the leaf states the earliest record it reaches, and the host serves
nothing older. Like the other layers it bounds the room as a whole; it does
not make the leaf reach only "recent" posts.

- **What the floor is tested against:** the record's `createdAt` (host time of
  its first version, kept across curations), not its `version`, which moves
  when a record is curated, so a version floor would let an old post through
  once somebody curates it. A record with no `createdAt` (stored before hosts
  kept it) is refused under a floor rather than guessed. Which time the client
  writes is the client's choice; the Keyring proposal writes the time the agent
  was added to the room (the host time of the line that told the room).
- **Where it is checked:** `list_records` drops rows below the floor (or clamps
  the page), and `get_record` refuses a record below it, after `authorize` and
  beside the purpose check. One more field on `VerifiedChain`, filled by the DTG
  verifier.
- **How it travels:** a credential member, with a chain rule like purposes: a
  link stating none takes its parent's; a link may raise the floor but never
  lower it. That needs the credential specification to define the member (as
  `trustoverip/dtgwg-cred-spec#84` did for purposes), the chain rule stated
  beside *Purposes along a chain* in a new `rooms/owner/issue-authority`
  version, the library (`dtg-credentials`) and the DTG verifier
  (`vti-rooms-dtg`) to apply the rule, the VTA to write it into the leaf (from
  an optional per-room floor on the entry, or a later one in the request,
  §5.3), and the hosts to enforce it. The entry's floor is what holds whether
  or not the agent asks for one.

Counts and sizes are left out on purpose. "At most 20 posts" across a four-hour
leaf would need the host to count per reader per leaf, which is state the host
otherwise does not keep for reads, and a per-request `limit` cap is undone by
paging. They stay client policy and are described that way.

**Assumption:** an older host that does not know the new member ignores it and
serves as today. Fallback: the plugin keeps its own floor whatever the host
does, so an older host loses enforcement, not correctness. A host announces
support by serving the new `get`/`list` versions (or in `rooms/info`), and the
client says "held by the host" only where it is.

### 5.5 Not proposed: a room-level ceiling at the host

The client half sets a room-level ceiling on the community's room record, as
members that Keyring writes and reads and VTI does not define. Holding it at
the host is out of scope for this note. If Keyring wants VTI to define an
`agents` room setting, that is its own proposal.

## 6. Compatibility

- **Rooms and entries that do not use it:** unchanged. No list, no cap, no end
  time, no floor: the same leaf as today.
- **Older clients** sending `present/0.2`: unchanged, except that an entry with
  a cap or an end time caps their leaf too. That is intended: the limit belongs
  to the entry the owner set.
- **Older VTAs:** an object in the room list is refused with nothing stored, so
  a client that sees the refusal writes the plain list and keeps only the room
  list and the plugin's own enforcement. The cap does not fail safe: an older
  VTA ignores it and stores the rest, so the client reads the entry back before
  labelling a withdrawal as binding within the cap. `present/0.3` is used only where
  `trust-task-discovery` lists it.
- **Older readers:** an SDK or `pnm` before the tolerant reader errors on an
  entry whose list holds an object (§5.2); clients that read entries update
  their readers before writing objects.
- **Older hosts:** see §5.4: a floor is enforced where the host announces it and
  is client policy elsewhere.
- **The client's grant** is sent under a client-owned `ext` namespace, which
  every version of `present` already accepts and ignores, so it can ship before
  any VTI change.
- **Client versions:** the plugin tells Keyring it understands grants (a
  `roomReadGrant/1` capability on its heartbeat), and Keyring sends a grant only
  to such a plugin. An older Keyring or an older plugin means mentions only;
  nothing older is widened.
- **Fail-safe:** the plugin never relies on the VTA or host to filter. A record
  outside the grant is left out by the plugin; a leaf for a room not on the
  list, or one that outlives the cap, is not used and is reported, and Keyring
  falls back to the weaker label.

## 7. Rollout, tests and effort

**Rollout:**

1. First, no VTI release (VTA 0.93.0 or later): Keyring writes the agent's
   room list on offer and withdraw; the plugin keeps enforcing the window and
   end time.
2. The next VTA release, with §5.2 (built in #3135: cap, per-room objects,
   tolerant readers): Keyring updates its room-list reader, then writes the
   cap, and end times for offers that end.
3. `present/0.3` (§5.3): built (dtgwg-trust-tasks-tf#1514, pinned and served
   beside `0.2`). A VTA from before it answers `0.3` with `unsupportedVersion`,
   and Keyring then uses `present/0.2`, which the entry's cap and end times
   already bound, with the grant under its own `ext` namespace.
4. Specification and credential work for §5.4, then a VTA and host release;
   Keyring writes per-room floors, and clients show "held by the host", where a
   host serves it.

**Where each change is specified.** The room list, its per-room objects and
the leaf-lifetime cap are VTI extension members, so §5.2 is documented in
`docs/02-vta/data-rooms.md` and, if the maintainers want it normative, as a
VTI-ACL requirement in the VTI specification; no ACL task version changes.
`rooms/keys/present/0.3` (§5.3) and any new `rooms/records/get`/`list` versions
(§5.4) land in dtgwg-trust-tasks-tf first and are pinned in
`vti-specs-rooms`; each new served version is classified in
`vta_sdk::retry_safety` and covered by the `spec_pin_census` tests. The floor's
credential member (§5.4) goes to dtgwg-cred-spec.

**Tests (VTI side):**

- Entry with room A only: `present` for B is `permissionDenied`; for A it mints
  (exists for #2993 as `an_entrys_room_scope_limits_where_it_presents` in
  `vta-service/src/trust_tasks/room_act.rs`; add cases with an end time and a
  cap, beside `may_present_in`'s unit test in `vti-common/src/acl/mod.rs` and
  the `ext` round trip in `vta-service/tests/it/trust_task_admin.rs`).
- `rooms_from_ext` reads a list of strings, of objects and of both; `pnm acl
  show` and `acl list` print an entry with an object; `acl/show` and `acl/list`
  round-trip it.
- A granter whose entry ends room A at T cannot write a later or absent end
  time for A (VTI-ACL-053); an object in the room list sent to a VTA without
  the change is `malformedRequest` and stores nothing.
- An entry with a one-hour cap: the leaf's `validUntil` is one hour away.
  End time 30 minutes away: the leaf's `validUntil` equals it; after it,
  `present` is refused and a host refuses the earlier leaf once it expires.
- An entry without cap or end times mints exactly the 4-hour leaf it does
  today (regression).
- `present/0.2` with content under a client-owned `ext` namespace: accepted
  and ignored; the same object at the top level: `malformedRequest` (holds the
  closed schema).
- `present/0.3` `validUntil` earlier than the entry's limits: the leaf takes
  it; later: the entry's (never widened). `grantId` appears in the audit row.
  (Built: the `present_0_3_*` tests in `vta-service/src/trust_tasks/room_act.rs`.)
- Layer 3, if built: a floor on the leaf; `list` omits and `get` refuses older
  records; a curated old record is still refused; a record without `createdAt`
  is refused; a child link lowering the floor invalidates the chain; a chain
  without a floor reads as today.

**Effort (VTI side; estimates, not commitments):**

| Piece | Size |
|---|---|
| §5.1 | none (documentation of the intended use) |
| §5.2 cap, per-room end time, tolerant readers, subset rule, audit, `pnm acl rooms --until` | built (#3135) |
| §5.3 `present/0.3` with `validUntil` and `grantId` | built (dtgwg-trust-tasks-tf#1514, pinned and served) |
| §5.4 floor: credential member, library rule, VTA mint, both hosts | M-L, about 1-2 weeks, gated on the credential specification |

## 8. Decisions asked of the maintainers

Each records the maintainers' answer on this note's PR (2026-12-07).

**D1. Is the entry's room list the intended "offered to this agent" bound?**
Recommendation: **yes**, and document it as the client's job on every offer and
withdrawal. **Answer: agreed**; it works on 0.93.0 and later, and the session
writing it needs the room in its own scope (VTI-ACL-053).

- Pros: exists and is released (0.93.0); enforced where the owner can say no;
  no new concept.
- Cons: one more write per offer for the client; the room list and the client's
  own registry can drift (the stricter of the two wins, so drift fails closed).

**D2. Where does the client's grant travel on `present`?** Recommendation, as
revised: **the VTA does not verify it; `present/0.3` takes plain narrowing
members and an opaque `grantId`; the full grant goes under a client-owned
`ext` namespace.** **Answer: this is the maintainers' suggestion**, adopted
here in place of the note's first recommendation (the grant under
`ext["org.openvtc.rooms"].readGrant`, checked by the VTA).

- Pros: no client schema in the VTA; `org.openvtc.*` stays VTI-defined; the
  audit row still links a leaf to the client's grant; narrowing needs no proof.
- Cons: the VTA cannot tell a narrowing the owner asked for from one the agent
  chose, which does not matter, since narrowing is always allowed.
- First recommendation, not taken: the grant under `org.openvtc.rooms`,
  verified by the VTA. It tied the VTA to a client schema, and a persona
  signature proves little where the VTA holds the persona keys.

**D3. Build layer 2 (§5.2)?** Recommendation: **yes, by the lighter path, with
tolerant readers and a leaf-lifetime cap.** **Answer: agreed**, with the two
additions (readers, cap) asked for by the maintainers, and **built in
#3135**.

- Pros: small; no task version or trust-tasks-tf change; the cap shortens how
  long a withdrawal takes to bite; an end time holds with the phone offline.
- Cons: readers that predate it error on an object; one more thing an entry
  can say, and the subset rule (VTI-ACL-053) has to cover it; an end time ends
  the room as a whole, so it serves offers that end, not narrower grants.

**D4. Take a record floor (§5.4) to the credential specification?**
Recommendation: **yes, after D3, following the purposes path**; no
recommendation on timing. **Answer: agreed, later, via the credential
specification as purposes did**, tested against `createdAt`.

- Pros: the only way "nothing older than" is held against a reader that does
  not follow the rules; reuses a pattern already specified and built.
- Cons: specification work outside this repository; both hosts change; older
  hosts do not enforce it, so clients must say where it holds.

**D5. Counts and sizes at the host?** Recommendation: **no**; keep them client
policy. **Answer: agreed.**

- Pros of no: no per-reader state at the host; no false promise from a
  per-request cap that paging undoes.
- Cons of no: "at most 20 posts" stays a rule agents follow.

**Timing.** The maintainers noted that layer 1 needs nothing from VTI, and that
for layer 2 to be enforced by the VTA for a demo on 2026-12-09 it would need a
VTA release early in that week. The Keyring proposal places its work after that
demo, so it does not depend on that release.

## 9. Risks, alternatives and non-goals

**Risks.**

- *Clock skew* between VTA and host around an end time: the leaf's
  `validUntil` is checked by the host, so the host's clock decides; a few
  minutes either way is accepted. The plugin also stops at its grant's end by
  its own clock, with no grace.
- *Owner and room list drift:* the client's registry and the entry disagree.
  Both are checked, so a room in one and not the other is not readable.
- *Administrators lifting a limit:* end times and the cap bind the agent, and
  any administrator without the same limit on its own entry can lift them
  (§5.2). Mitigation: labels say what the agent is held to, and the audit log
  records each `acl/update`.
- *Over-promising in the product:* text that says "cannot" for a client-policy
  limit, or that labels a window as held by the VTA. Mitigation: §3's wording
  rule; clients show which layers hold where.

**Alternatives considered.**

| Option | For | Against |
|---|---|---|
| Do nothing (plugin-only) | no VTI work | the owner's limits hold only for agents that follow them |
| Plugin-only plus room list (layer 1 alone) | no VTI work; rooms enforced | a withdrawal takes up to four hours to bite |
| VTC/host-side only (a room setting the host enforces) | members' rule held where records are | needs a host-readable governance rule and an agent definition; does not express the owner's per-agent choices |
| Credential caveats only (all limits in the leaf) | one mechanism | counts need host state; everything waits on the credential specification |
| **Layered (this note)** | each layer useful alone; smallest first | three places to describe in product text |

**What withdrawal guarantees.** When the owner withdraws a room from the agent:

- Layer 1: the client removes the room from the entry's list, and no new leaf
  is minted for it. A leaf already issued lives until its end, at most four
  hours, unless the host refuses the agent as a subject.
- Layer 2: a leaf already issued lives at most the entry's cap (about an hour
  for an agent), on a VTA that holds the cap (§5.2, §6); where the offer had an end time, at that time no leaf is
  minted for the room and none outlives it, with the owner's phone offline
  too.
- Turning off reading of recent posts while the room stays offered is held by
  the plugin only: the agent keeps its leaf, because it still needs it for
  mentions.
- Not guaranteed: a turn already running keeps what it was shown; posts
  already sent to the owner's AI service; memories already saved.

**Non-goals.**

- What the owner's AI service retains of posts it was sent.
- Memories or notes an agent saved before a grant ended or was narrowed.
- The host's attribution of a mention: in an `open` room the client takes the
  host's `createdBy` as a record's author, including which member mentioned the
  agent, so a host that misattributed a post to the owner would be shown a
  window of posts it already stores. Accepted for the `open` tier; nothing here
  changes what an `open` room trusts its host with.
- Sealed tiers: agents are offered `open` rooms only, and sealed reads go through
  `rooms/keys/open`, which these agents do not hold.
- A room-level ceiling held by the host (§5.5).

## 10. Assumptions, in one place

| Where | Assumption | Fallback |
|---|---|---|
| §5.1 | Keyring's session meets `acl/update/0.3`'s rules for the agent entry it created | the owner runs `pnm acl rooms` |
| §5.4 | An older host ignores an unknown credential member | the plugin's own floor; "held by the host" shown only where announced |

Investigated in code, not assumed: the `present/0.2` request and response
shapes and closed schema; what the leaf contains and its lifetime; the room
list (#2993), where it is checked, how an older VTA treats an object in it,
how `rooms_from_ext` reads it back, the subset rule and `acl/update/0.3`'s
rules; that the host, not the VTA, serves and checks reads; which record
fields a floor can use; and how purposes travel from credential to host. Not
investigated here: the Keyring and plugin code, which the Keyring proposal
covers.

## 11. References

- [Data rooms](../02-vta/data-rooms.md) §7, *Give an agent access*, *Rooms*,
  *Purposes*.
- [Data rooms design](data-rooms.md); [security review v2](data-rooms-security-review-v2.md).
- [Trust Task version negotiation](task-version-negotiation.md).
- VTI specification VTI-ACL-053, VTI-ACL-100 – 110 (purposes on credentials).
- #2948 (delegates decided from the grant, vta-service 0.90.0); #2993 (an entry
  can limit which rooms it presents in, 0.93.0); #3112 (a delegate writing as
  its own member identity, on `main`, unreleased at the time of writing).

## 12. Revision after the maintainers' comments (2026-12-07)

- **The grant on `present` (D2).** The first version proposed that the VTA
  check the client's grant under `ext["org.openvtc.rooms"].readGrant`. Now the
  VTA does not verify it: `present/0.3` takes `validUntil` (later a floor) and
  an opaque `grantId` for the audit row, and the grant travels under a
  client-owned namespace.
- **Layer 2 (D3).** The first version left a choice between new ACL task
  versions and the lighter path, and used the per-room end time for the end of
  the client's grant. Now: the lighter path, with tolerant readers and a
  leaf-lifetime cap; and an end time is the end of an offer, since it ends the
  agent's whole reach into the room.
- **What any layer can hold.** The first version said layers 2 and 3 would make
  the client's grant "enforced". The agent needs a leaf to find its mentions,
  so every layer bounds the room as a whole, and the recent-posts window stays
  client policy; §0, §2, §3 and §9 now say so.
- **Layer 2 as built.** #3135 built §5.2; §5.2, §6, §7 and §9 now describe
  it as built: where the cap lives, that an older VTA ignores the cap, that
  replacing the list replaces end times, that end times and the cap are not
  sticky against administrators, the watch, and the audit detail.
  `present/0.3` is not built.
- **Layer 3's floor (D4)** is agreed for later; its value is the client's
  choice.
- **§5.5** (a room-level ceiling at the host) is out of scope here.
