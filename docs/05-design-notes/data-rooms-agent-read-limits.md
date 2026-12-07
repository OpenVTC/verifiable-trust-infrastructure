# Data rooms: limits on what an agent's read credential reaches

Status: **proposal for review, not a plan** (2026-12-07). Nothing here is built
or specified beyond what §1 describes as existing. It is the VTI half of a layered design whose
client half is a proposal to Keyring's agent-connect plan (layered room read
access for agents), which holds the client detail: Keyring's screens, the
plugin's enforcement and the consent model. This note is meant to be read on its
own. Any change to a task or a credential below goes to its specification first
(§7, *Where each change is specified*).
The Keyring proposal calls this note's layers 1, 2 and 3 its VTA layers (a), (b)
and (c), and cites the decisions in §8 as "VTI note D1" to "D5".

## 0. Summary

A person can let their AI agent read an `open` room they belong to. The agent
asks the person's VTA for a presentation (`rooms/keys/present/0.2`), and the VTA
mints a one-action `read` leaf for four hours, bound to the agent. With it the
agent lists and reads the room at the host directly.

On the client side, Keyring and its agent plugin are adding an **agent room-read
grant**, written once as a signed grant description (§5.3): an owner-visible
switch per agent and per room, with a scope
("recent posts"), a window (how many posts, how long each, how many bytes), a
not-before time (nothing written before the room was told), an end time, and the
grantor. Room members are told when it is turned on, and the plugin keeps a log.
Without the layers below, all of that is held **by the plugin**. The leaf is
bounded by the agent's ACL entry, not by the grant: it reaches the rooms the
entry's room list allows (§1), every record in such a room, for its full four
hours.

This note proposes that the VTA, and optionally the host, hold the agent to the
same limits the owner set, so that the grants Keyring already writes become
enforced without any change to how clients describe them. Three layers, each
useful alone:

| Layer | Limit | Enforced by | VTI change |
|---|---|---|---|
| 1 | Which rooms | VTA, at `present` | **None**: the ACL entry's room list exists (#2993). Keyring starts setting it |
| 2 | Until when | VTA, at `present`, and the host through the leaf's `validUntil` | **Small**: a per-room end time on the entry's room list; the leaf never outlives it |
| 3 | Nothing older than the notice | Host, on `list` and `get` | **Larger, optional**: a record floor stated in the credential, like purposes (VTI-ACL-110) |

**Recommendation:** agree layer 1 as the intended use of the room list now;
build layer 2 (§5.2) as the smallest VTA change that turns the owner's end time
into a bound the agent cannot pass; treat layer 3 as a follow-up that goes
through the credential specification the same way purposes did. Counts and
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
  (4 hours, a constant). It states no purposes of its own and nothing about
  which records it reaches.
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

The property worth having is that **what the owner turned on is what the agent
can do**, not only what a well-behaved agent chooses to do. Today the bounds
the owner sees (this room, recent posts, until a date, nothing before the
notice) are held by the agent plugin. The credential the agent holds is not
narrowed to them: it is good for any room in the entry's scope and any record,
for four hours at a time, renewable for as long as the entry stands. That is a
property of the design rather than a defect in any component, and it is the
reason the client-side grant was written to be carried on the credential later.

## 3. Consent model

- **Members** of an open room already accept that every member, and every
  member's client, can read and copy their posts. Something new happens when a
  member's agent reads them: the posts reach a third party (the owner's AI
  service). The client half handles this socially: a room-level ceiling set by
  whoever governs the room ("Not allowed" / "See mentions only" / "May read
  recent messages"; "See mentions only" when unset), a notice record in the
  room when an owner turns reading on, a visible state while it is on, and a
  member opt-out ("Keep my messages out of agents' context in this room") that
  agents following the room's rules honour. Rooms with minors (school classes)
  stay "See mentions only" until the project's owners set a policy with the
  schools; that is an open question on the client side.
- **The owner** grants within that ceiling, per agent and per room, with an end
  time (default 7 days; 1 day and "until I turn it off" also offered).
- **The VTA** is where the owner's grant can be held to. It already decides
  whether a leaf exists at all; this note asks it to also decide which room and
  until when, from what the owner wrote into the agent's entry, never from what
  the agent asks for. The agent may ask for **less** (its own description of the
  grant, §5.3) and never obtains more.
- **The host** is where "which records" can be held to, because only the host
  sees the records. That needs the limit to travel in the credential (§5.4).

What is enforced and what is a rule agents follow should be stated plainly in
the product: "agents that follow this room's rules" for the opt-out and the
counts, "cannot" only for what the VTA or host refuses. Keyring labels each grant
by what holds it, from "The agent follows these limits" (no layer) to "Enforced
by your VTA: which rooms and until when" (layers 1 and 2), adding "and nothing
from before the notice" only where a host announces layer 3. The number of
messages is never labelled as enforced.

## 4. The ask

**Is:**

1. Confirm that the entry's room list (#2993) is the intended way for a
   client to limit an agent to the rooms the owner offered it, and that a client
   should set it on every offer and withdrawal (§5.1, D1).
2. Accept, in principle, a per-room end time on that list, with the leaf's
   `validUntil` capped by it, announced by the ACL task versions that read it
   in `trust-task-discovery`, or by the lighter path in §5.2 (§5.2, D3).
3. Choose where the client's description of a grant travels on `present`
   (`ext` member now, a first-class member in a later version, §5.3, D2).
4. Say whether a host-enforced record floor (§5.4) is worth taking to the
   credential specification, and if so whether it rides the purposes pattern
   (D4).

Counts and sizes at the host are not asked for (D5).

**Is not:**

- No change to rooms, tiers, the host's invariant I5, or any room that no
  client limits: an entry without the new members behaves exactly as today.
- No new capability for agents, and no change to the four-hour lifetime as a
  ceiling.
- No host-side roster or registry. "Offered to this agent" lives in the agent's
  entry at the person's VTA, which is where it can be said no to.
- No promise about posts already read (§9).

## 5. Design

### 5.1 Layer 1: which rooms (no VTI change)

Keyring, as the person's own (admin) client, writes the agent's room list with
`acl/update/0.3` whenever an owner offers or withdraws a room. The VTA then
refuses `present` for any other room with `permissionDenied`.

**Assumption:** the Keyring session that paired the agent may amend the agent's
entry (it created it, and a granter may grant a subset of its own rooms,
VTI-ACL-053). Fallback, same tier: the owner runs `pnm acl rooms <agent-did>
--rooms …`, which has the same effect.

### 5.2 Layer 2: until when (smallest VTA change)

Let each room in the entry's list optionally carry an end time:

```jsonc
// acl/update/0.4 (or a compatible 0.3 reading): ext["org.openvtc.rooms"]
[
  "did:webvh:…:room-a",                                         // as today: no end
  { "roomId": "did:webvh:…:room-b", "until": "2026-12-14T00:00:00Z" }
]
```

At `present` (every version, since it is the entry's limit, not the request's):

- After `until`, the room is out of scope: `permissionDenied`, the same as a
  room not listed. Because the check is the existing room-list check
  (`AclEntry::may_present_in`, behind `require_room_in_scope`), the end time
  also ends everything else that list gates for that room (§1), which is the
  plain reading of "offered until".
- Before it, the leaf's `validUntil` is `min(now + 4 h, until)`, applied where
  `present_as` (`operations/room_oracle.rs`) computes the leaf's expiry today.
  `PRESENTATION_LIFETIME` stays the ceiling. Hosts already refuse an expired
  chain, so the end time binds the read itself, not just the next mint, and
  holds while the owner's phone is offline.
- The audit row records the end time applied (in its detail, which
  `rooms.keys.present` leaves empty today).
- The subset rule extends to end times: a granter whose own entry ends a room
  at a time cannot write a later or absent end time for that room on another
  entry (VTI-ACL-053, as for the room list itself).
- Stored rows written before the change read as "no end time"
  (`#[serde(default)]`, as `purposes` was added to `AclEntry`), so no store
  migration is needed.

Why this is the smallest useful change: it touches one entry member, one
comparison and one `min`, needs no credential or host change, and turns the
owner's most visible promise ("until 14 Dec") into a bound. Layer 3 (§5.4), if
built, adds an optional `notBefore` to the same per-room object.

**Assumption:** objects in the array are announced by new versions of the ACL
tasks that carry the list (`acl/grant`, `acl/update`, `acl/show`, `acl/list`),
so a client can see support in `trust-task-discovery` before writing one.
Investigated: an older VTA does not misread an object, it refuses it
(`rooms_from_ext` takes only strings, `malformedRequest`), so writing one early
fails closed with nothing stored. That makes a lighter path possible if the
maintainers prefer it: the same 0.3 versions, newer VTAs accepting objects, and
a client treating the refusal as "not supported". Fallback, same tier: a
sibling member (`ext["org.openvtc.roomsUntil"]`, a map of room to end time);
an older VTA does not read it, so Keyring must check the VTA's version before
relying on it (§6).

### 5.3 The client's description of the grant on `present`

The plugin will describe the grant it is acting under when it asks for a leaf.
The grant description is defined in the Keyring proposal and is the same object
Keyring writes the room notice and its own screens from:

```jsonc
{
  "roomId": "did:webvh:…:room-b",
  "action": "read",
  "ext": {
    "org.openvtc.rooms": {
      "readGrant": {
        "type": "keyring/agent/room-read-grant/1.0",
        "grantId": "6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44",
        "room": "did:webvh:…:room-b",
        "agent": "did:key:…",                       // the caller; must match
        "grantor": "did:webvh:…:owner-persona",
        "scope": "recentPosts",
        "window": { "maxPosts": 20, "maxChars": 1000, "maxBytes": 12288 },
        "notBefore": "2026-12-07T10:00:00Z",       // host time of the room notice
        "notBeforeVersion": 412,                    // host version of that notice
        "endsAt": "2026-12-14T00:00:00Z",           // or null: until turned off
        "issuedAt": "2026-12-07T10:00:05Z",
        "proof": "…"                                // the grantor's signature
      }
    }
  }
}
```

Its members, as the Keyring proposal defines them:

- `room` is the room's DID; `agent` is the agent's DID, which must equal the
  caller the VTA authenticates; `grantor` is the owner's persona in that room,
  a persona the owner's VTA holds.
- `scope` has one value, `recentPosts`; an unknown scope means no grant.
- `window` (20 posts, 1000 characters each, 12 KiB in all) may be lowered,
  never raised; it is client policy (§5.4).
- `notBefore` is the host `createdAt` of the room's notice record, as RFC 3339
  UTC in whole seconds; `notBeforeVersion` is that record's host `version`,
  informative only.
- `endsAt` is RFC 3339 UTC, or `null` only when the owner chose "until I turn
  it off"; the plugin compares it to its own clock with no grace.
- A changed grant (new end time, off) is a new `grantId`.
- `proof` is the grantor's signature over the JCS-canonical object without
  `proof`. **Assumption** (the Keyring proposal's): signed as the grantor
  persona; fallback, same tier: signed with the key of the administrator that
  created the agent's ACL entry, checked against the entry's `createdBy`.

On `present/0.2` this is accepted and ignored today. Proposed handling, in a
later version:

- The VTA checks it (room, `agent` equal to the caller, `grantor` a persona
  it holds, proof, not ended) and treats it as a request to narrow: `endsAt`
  lowers the leaf's `validUntil` further, and with layer 3 `notBefore` can
  raise the floor; nothing in it can widen what the entry allows.
- The grant is signed by the grantor, a persona this VTA holds, so the VTA can
  check that the owner wrote it. That makes it evidence of the owner's intent,
  but not a bound on its own: an agent could simply not send it. The entry
  (§5.2) is what makes a limit apply whether or not the agent cooperates.
- The VTA records it in the audit row, so "which agent asked for what standing,
  under which grant" is answerable at the place that minted it.
- A first-class optional member (`readGrant`) in `rooms/keys/present/0.3`,
  announced through `trust-task-discovery` like any served version.

**Assumption:** the namespace and member name are the maintainers' choice (§8 D2); the
plugin sends `ext["org.openvtc.rooms"].readGrant` only once that is agreed, and
nothing at all before. Fallback: a Keyring-owned namespace, which the VTA
ignores.

### 5.4 Layer 3: which records (optional, host-enforced)

The only limit here a host can hold without keeping state per reader is a
**floor**: the leaf states the earliest record it reaches, and the host serves
nothing older.

- **What the floor is tested against:** the record's `createdAt` (host time of
  its first version, kept across curations), not its `version`, which moves
  when a record is curated, so a version floor would let an old post through
  once somebody curates it. The grant's `notBefore` (the host time of the room
  notice) is the natural value; its `notBeforeVersion` is useful to the client
  but not as the host's test. A record with no `createdAt` (stored before hosts
  kept it) is refused under a floor rather than guessed.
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
  (`vti-rooms-dtg`) to apply the rule, the VTA to write it into the leaf (from the entry, an optional
  per-room `notBefore` beside §5.2's `until` that the client writes from the
  grant, or from the request, §5.3, whichever is later), and the hosts to
  enforce it. The entry's floor is what holds whether or not the agent sends
  the grant.

Counts and sizes are left out on purpose. "At most 20 posts" across a four-hour
leaf would need the host to count per reader per leaf, which is state the host
otherwise does not keep for reads, and a per-request `limit` cap is undone by
paging. They stay client policy and are described that way.

**Assumption:** an older host that does not know the new member ignores it and
serves as today. Fallback: the plugin keeps its own floor whatever the host
does, so an older host loses enforcement, not correctness. A host announces
support by serving the new `get`/`list` versions (or in `rooms/info`), and the
client says "held by the host" only where it is.

### 5.5 Optional: a room-level ceiling at the host

The client half sets a room-level ceiling ("Not allowed" / "See mentions only"
/ "May read recent messages", §3) on the community's room record, as members
that Keyring writes and reads and VTI does not define: a new member
`agentReads` (`"recentPosts"` for "May read recent messages", anything else
"See mentions only"), with "Not allowed" kept as Keyring's existing
`agents: "notAllowed"` on the same record. Whether VTI should define an
`agents` room setting is a separate question already put to VTI by Keyring.
A host could enforce "not allowed" for agent readers by refusing a `read` chain
whose leaf subject is not the member it descends from
(`VerifiedChain.subject != member`). Listed for completeness; not part of this
ask, because it needs the room's governance to be readable by the host and a
definition of "agent reader" that does not catch a member's own second device.

## 6. Compatibility

- **Rooms and entries that do not use it:** unchanged. No list, no end time, no
  floor: the same leaf as today.
- **Older clients** sending `present/0.2` with nothing under `ext`: unchanged,
  except that an entry with an end time caps their leaf too. That is intended:
  the limit belongs to the entry the owner set.
- **Older VTAs:** a client checks the VTA's served versions
  (`trust-task-discovery`) before writing per-room end times, and otherwise
  keeps only the room list and the plugin's own enforcement.
- **Older hosts:** see §5.4: a floor is enforced where the host announces it and
  is client policy elsewhere.
- **The plugin's description** is sent under `ext`, which every version of
  `present` already accepts and ignores, so it can ship before any VTI change.
- **Client versions:** the plugin tells Keyring it understands grants (a
  `roomReadGrant/1` capability on its heartbeat), and Keyring sends a grant only
  to such a plugin. An older Keyring or an older plugin means mentions only;
  nothing older is widened.
- **Fail-safe:** the plugin never relies on the VTA or host to filter. A record
  before the floor, without `createdAt`, beyond the window or after the end, or
  a leaf that outlives the end, is dropped or not used and reported, and
  Keyring falls back to the weaker label.

## 7. Rollout, tests and effort

**Rollout:**

1. First, no VTI release (VTA 0.93.0 or later): Keyring writes the agent's
   room list on offer and withdraw; the plugin keeps enforcing the window and
   end time.
2. VTA release with §5.2 (and §5.3's audit and `present/0.3` if D2 agrees):
   Keyring writes end times when the VTA announces them.
3. Specification and credential work for §5.4, then a VTA and host release;
   Keyring writes per-room floors, and clients show "held by the host", where a
   host serves it.

**Where each change is specified.** The room list and its end time are a VTI
extension member, so §5.2 is documented in `docs/02-vta/data-rooms.md` and, if
the maintainers want it normative, as a VTI-ACL requirement in the VTI
specification; new ACL task versions, if chosen, are specified in
dtgwg-trust-tasks-tf and pinned in `vti-specs-core`. `rooms/keys/present/0.3`
(§5.3) and any new `rooms/records/get`/`list` versions (§5.4) land in
dtgwg-trust-tasks-tf first and are pinned in `vti-specs-rooms`; each new served
version is classified in `vta_sdk::retry_safety` and covered by the
`spec_pin_census` tests. The floor's credential member (§5.4) goes to
dtgwg-cred-spec.

**Tests (VTI side):**

- Entry with room A only: `present` for B is `permissionDenied`; for A it mints
  (exists for #2993 as `an_entrys_room_scope_limits_where_it_presents` in
  `vta-service/src/trust_tasks/room_act.rs`; add a case with an end time,
  beside `may_present_in`'s unit test in `vti-common/src/acl/mod.rs` and the
  `ext` round trip in `vta-service/tests/it/trust_task_admin.rs`).
- A granter whose entry ends room A at T cannot write a later or absent end
  time for A (VTI-ACL-053); an object in the room list sent to a VTA without
  the change is `malformedRequest` and stores nothing.
- End time 30 minutes away: the leaf's `validUntil` equals it; after it,
  `present` is refused and a host refuses the earlier leaf once it expires.
- An entry without end times mints exactly the 4-hour leaf it does today
  (regression).
- `present/0.2` with `ext["org.openvtc.rooms"].readGrant`: accepted; with the
  same object at the top level: `malformedRequest` (holds the closed schema).
- `present/0.3` `readGrant.endsAt` earlier than the entry's end: the leaf takes
  the earlier; later: the entry's (never widened). A grant whose `agent` is not
  the caller, or whose proof is not the grantor's, is refused.
- Layer 3, if built: a floor on the leaf; `list` omits and `get` refuses older
  records; a curated old record is still refused; a record without `createdAt`
  is refused; a child link lowering the floor invalidates the chain; a chain
  without a floor reads as today.

**Effort (VTI side; estimates, not commitments):**

| Piece | Size |
|---|---|
| §5.1 | none (documentation of the intended use) |
| §5.2 entry end time, leaf cap, subset rule, audit, `pnm acl rooms --until` | S, about 2-4 days with tests and docs (#2993, of similar reach, touched 14 files); more if new ACL task versions are cut |
| §5.3 `present/0.3` with `readGrant` | S, about 1-2 days, plus the dtgwg-trust-tasks-tf change and pin |
| §5.4 floor: credential member, library rule, VTA mint, both hosts | M-L, about 1-2 weeks, gated on the credential specification |
| §5.5 host-side ceiling | M, not proposed now |

## 8. Decisions asked of the maintainers

**D1. Is the entry's room list the intended "offered to this agent" bound?**
Recommendation: **yes**, and document it as the client's job on every offer and
withdrawal.

- Pros: exists and is released (0.93.0); enforced where the owner can say no;
  no new concept.
- Cons: one more write per offer for the client; the room list and the client's
  own registry can drift (the stricter of the two wins, so drift fails closed).

**D2. Where does the client's grant description travel?** Recommendation:
**`ext["org.openvtc.rooms"].readGrant` now, a first-class `readGrant` in
`present/0.3` later.**

- Pros: ships before any VTI change; the namespace already carries room
  extensions (`member`, `sealedAt`); a 0.3 makes it typed and discoverable.
- Cons: VTI owns that namespace, so Keyring needs agreement before using it; a
  description the VTA ignores enforces nothing until §5.2/§5.3 land.
- Alternative: a Keyring-owned namespace, never read by the VTA. Simpler
  ownership, but the VTA could never act on it without a second migration.

**D3. Build the per-room end time (§5.2)?** Recommendation: **yes**.

- Pros: small; makes the owner's end time hold even with the phone offline; no
  host or credential change.
- Cons: a shape change on the ACL tasks' `ext` (new task versions, or the
  lighter path in §5.2, which an older VTA refuses cleanly); one more thing an
  entry can say, and the subset rule (VTI-ACL-053) has to cover it.

**D4. Take a record floor (§5.4) to the credential specification?**
Recommendation: **yes, after D3, following the purposes path**; no
recommendation on timing, which depends on the credential specification's
schedule.

- Pros: the only way "nothing before the notice" is held against a reader that
  does not follow the rules; reuses a pattern already specified and built.
- Cons: specification work outside this repository; both hosts change; older
  hosts do not enforce it, so clients must say where it holds.

**D5. Counts and sizes at the host?** Recommendation: **no**; keep them client
policy.

- Pros of no: no per-reader state at the host; no false promise from a
  per-request cap that paging undoes.
- Cons of no: "at most 20 posts" stays a rule agents follow.

## 9. Risks, alternatives and non-goals

**Risks.**

- *Clock skew* between VTA and host around an end time: the leaf's
  `validUntil` is checked by the host, so the host's clock decides; a few
  minutes either way is accepted. The plugin also stops at `endsAt` by its own
  clock, with no grace.
- *Owner and room list drift:* the client's registry and the entry disagree.
  Both are checked, so a room in one and not the other is not readable.
- *Over-promising in the product:* text that says "cannot" for a client-policy
  limit. Mitigation: §3's wording rule; clients show which layers hold where.

**Alternatives considered.**

| Option | For | Against |
|---|---|---|
| Do nothing (plugin-only) | no VTI work | the owner's limits hold only for agents that follow them |
| Plugin-only plus room list (layer 1 alone) | no VTI work; rooms enforced | end time and floor stay client policy |
| VTC/host-side only (a room setting the host enforces) | members' rule held where records are | needs a host-readable governance rule and an agent definition; does not express the owner's per-agent end time |
| Credential caveats only (all limits in the leaf) | one mechanism | counts need host state; everything waits on the credential specification |
| **Layered (this note)** | each layer useful alone; smallest first | three places to describe in product text |

**What withdrawal guarantees.** When the owner turns reading off, or the
end time passes:

- Layer 1: the client removes the room from the entry's list, and no new leaf
  is minted for it. A leaf already issued lives until its end, at most four
  hours, unless the host refuses the agent as a subject.
- Layer 2: at the end time, with the owner's phone offline too, no leaf is
  minted for the room and no leaf outlives it. Turning reading off early is the
  same as layer 1.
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

## 10. Assumptions, in one place

| Where | Assumption | Fallback |
|---|---|---|
| §5.1 | Keyring may amend the agent's entry's room list | the owner runs `pnm acl rooms` |
| §5.2 | Objects in the room list are announced by new ACL task versions (an older VTA refuses them; investigated) | the same versions, refusal read as "not supported"; or a sibling `roomsUntil` member, version-checked by the client |
| §5.3 | The maintainers choose the namespace before Keyring uses it | a Keyring-owned namespace the VTA ignores |
| §5.3 | The grant is signed as the grantor persona (the Keyring proposal's assumption) | signed by the administrator key that created the agent's entry |
| §5.4 | An older host ignores an unknown credential member | the plugin's own floor; "held by the host" shown only where announced |

Investigated in code, not assumed: the `present/0.2` request and response
shapes and closed schema; what the leaf contains and its lifetime; the room
list (#2993), where it is checked, how an older VTA treats an object in it,
and the subset rule; that the host, not the VTA, serves and
checks reads; which record fields a floor can use; and how purposes travel
from credential to host. Not investigated here: the Keyring and plugin code,
which the Keyring proposal covers.

## 11. References

- [Data rooms](../02-vta/data-rooms.md) §7, *Give an agent access*, *Rooms*,
  *Purposes*.
- [Data rooms design](data-rooms.md); [security review v2](data-rooms-security-review-v2.md).
- [Trust Task version negotiation](task-version-negotiation.md).
- VTI specification VTI-ACL-053, VTI-ACL-100 – 110 (purposes on credentials).
- #2948 (delegates decided from the grant, vta-service 0.90.0); #2993 (an entry
  can limit which rooms it presents in, 0.93.0); #3112 (a delegate writing as
  its own member identity, on `main`, unreleased at the time of writing).
