# Rooms the community owns

A community hosts data rooms its members own ([quickstart](data-rooms-quickstart.md)).
It can also **own** rooms itself — the board's papers, a working group's drafts, a
members' library — run by its administrators and outliving any one of them. This page
is how to turn that on and run one. The design is
[`data-rooms-files.md` §8.4](../05-design-notes/data-rooms-files.md#84-community-owned-rooms);
the wire is `vtc/rooms/community/*` and `vtc/rooms/offers/*` (trust-tasks-tf #768; a
room's description and tags, and `update`, trust-tasks-tf #805).

## Who holds what

| | |
|---|---|
| **Owner** | the community: the room's `ownerDid` is the VTC's own DID |
| **Key holder** | the community's **VTA**: it mints the room's DID from the `room` template, signs the room's credentials, and holds the community's place in a sealed room's MLS group |
| **Host** | the VTC, as for every room it stores |

The VTC holds **no room key and no group secret**. It acts on a room the way any owner's
client does — by sending its VTA the `rooms/owner/*` tasks the VTA serves for every owner
(`group/create`, `invite`, `issue-membership`, `issue-authority`, `group/add`,
`group/remove`, `revoke`) — over the messaging link it already keeps to its VTA (TSP, else
DIDComm, through the mediator; the VTA needs no inbound address). The VTA applies its own
gates to each call.

The community keeps, as owner, a record of whom it offered admission to and admitted
(`community_rooms` keyspace, backed up). **Nothing on the host path reads it**: the room's
records are authorized by the room's credential chains exactly as a member's room's are,
so the room could move to another host with nothing re-issued.

## Turn it on

Absent, community rooms are off and an upgraded VTC starts exactly as before; a create
is refused `noKeyHolder` naming what to add, and `vtc/rooms/community/list` carries the
snippet in `ext["org.openvtc"].communityRooms` for the console.

```toml
# config.toml
vta_did = "<the community's VTA>"          # already there on a VTA-provisioned VTC
vta_context = "vtc"                         # the VTA context holding the VTC's own DID;
                                            # written by `vtc setup`, add it by hand if absent

[messaging]                                 # the link to the VTA rides it
mediator_did = "<mediator DID>"

[rooms.community]
context = "vtc"                             # the VTA context the rooms' keys are minted in
# webvh_server = "<hosting server id at the VTA>"   # absent: this VTC serves each room's log
# mediator_did = "<DID>"                    # the rooms' DIDComm mediator; default [messaging]
# authority_valid_days = 365                # the community's own admin authority per room
# authority_renew_within_days = 30          # renew it this long before it lapses
# removal_minimum_grace_days = 7            # first value of the minimum delay before a purge
#                                           # (0 allows removing at once); then the setting
# removal_grace_days = 30                   # first value of the default grace period
```

**Where a room's DID is published.** A room's DID must resolve before its credentials
can be checked — the VTA verifies the community's own credentials as it stores them.

- The runtime key `dids.webvh_server` overrides `webvh_server` for every identity
  the community mints, rooms and groups alike, without a restart
  ([groups](groups.md#where-group-identities-are-published-at-runtime)).
- With `webvh_server`, the VTA publishes each room's log on that hosting server
  (registered at the VTA with `pnm did-mgmt servers add`).
- Without it, the room's DID is minted serverless at
  `<public_url>/room-dids/<id>/did.jsonl`, and **this VTC serves the log** there, on
  every host, like its own `/.well-known/did.jsonl`. `public_url` must be set.

**At the community's VTA**, the VTC's own DID needs an entry that covers **both**
the context holding the VTC's own DID (the one `vtc setup` minted it in, `vta_context`)
**and** `[rooms.community] context`, and that may mint DIDs (`key-mint`), issue a
room's credentials (`credential-write`), keep the community's own in the vault
(`vault-write`) and write each room's profile into the room (`room-open`). The same entry
holds the community's **seal**: a `sign-attestation` grant qualified by the VTC's own DID
(`--attestation-grant "$VTC"`, Appendix C.2, VTI-ACL-111), through which a community at
key assurance level 2 has its credentials and status lists signed as itself
(`vta/dids/attest`). One entry carries both: `initiator` admits the grant as
`application` does.

Why both: the VTA acts on a community room **as the community** — it founds the room's
group with the VTC's DID as the owner's leaf and signs the community's group changes as
that DID — and it does so only for a DID it holds in a context the caller's entry
covers. A scope covers a context and its descendants, never a parent, so an entry scoped
to a rooms sub-context (`vtc/rooms`) alone cannot act as a VTC whose DID lives in `vtc`:
the create is refused `keyHolderRefused` with the VTA's "… is not a persona you may act
as". Scoping the entry to the context holding the VTC's DID covers a rooms context beneath
it, so with the VTC's DID in `vtc` and the rooms in `vtc` or `vtc/rooms`, `--contexts vtc`
is the whole list.

`application`, the role the quickstart gives the VTC for storage, carries none of the
three capabilities; `initiator` carries all of them, narrowed here to what the community
uses. Run these with `pnm` as someone with admin at the community's VTA whose contexts
include the one holding the VTC's DID — the grant is written only by an administrator who
itself holds `sign-attestation` for that identity:

```bash
pnm acl create --did "$VTC" --role initiator --contexts vtc \
    --capabilities key-mint,credential-write,vault-write,room-open,external-auth-use \
    --attestation-grant "$VTC" \
    --label "community (rooms and storage)"
pnm acl list --context vtc --direction any     # check
```

The grant lasts only while the administrator entry that wrote it is live and still holds
`sign-attestation` for the community's identity (VTI-ACL-112): it follows that entry
through a key rotation, but once that entry expires or is removed
the grant is no longer honoured — even if the same DID is enrolled again — until an
administrator holding the capability states it anew. Stating a grant the entry still
carries keeps it unchanged, so restoring one takes two writes:

```bash
pnm acl update "$VTC" --remove-attestation-grant "$VTC"
pnm acl update "$VTC" --attestation-grant "$VTC"
```

`pnm acl get "$VTC"` marks a grant `NOT HONOURED` when it has no writing entry (one
written offline, or carried over from before writers were recorded as entries). It
cannot show a grant whose writer lapsed later: the VTA refuses that one when it is used,
naming these two commands, and refuses an `acl update` that states it unchanged. Another administrator changing the entry (its role, its
contexts, its label) must hold `sign-attestation` for the community's identity too, or
remove the grant in the same change; removing or revoking the entry is never refused.

(`external-auth-use` is for `vta-account` storage; drop it if the community has none,
and add the context of each `vta-account` storage config if it is not beneath `vtc`. An
existing `application` entry for the same DID changes role in place, keeping any
`sign-attestation` grant it holds:
`pnm acl change-role --did "$VTC" --from application --to initiator`, then
`pnm acl update "$VTC" --capabilities key-mint,credential-write,vault-write,room-open,external-auth-use`,
and, if it does not hold the seal yet, `pnm acl update "$VTC" --attestation-grant "$VTC"`.
`--capabilities` sets exactly that list, so add any other capability the VTC uses at its
VTA, such as `sign-jws` for an OpenID4VP verifier.)
The VTC's DID is itself a persona the VTA holds in its context, minted there by
`vtc setup`; that is what lets the VTA sign the room's group changes **as the
community**. Its `admin` authority over each room expires (`authority_valid_days`,
default 365); a room whose owner's authority has lapsed can no longer admit or remove.
The VTC renews it before then ([below](#renewing-the-communitys-own-authority)); for a
room created before renewal shipped, that also takes `vault-read` on this entry.

**The `rooms` policy** decides which tiers the community may own a room at
(`input.room.communityOwned` is `true`, `input.actor` is the administrator). The shipped
default allows `open` and `attributed` and refuses `private`, as it does for members. A
VTC still on the default an earlier release installed has it upgraded at boot; an
operator's own `rooms` policy is left alone and must allow `communityOwned` rooms itself.

**Who may run them**: `vtc.rooms.manage`, in `community-admin`'s ceiling. It is distinct
from `vtc.rooms.admin` (hosting: storage, limits, usage): a community may let someone run
its board room without letting them reassign every room's storage, and the reverse.

## A room's details: label, description, tags

A room's DID says nothing about it, so the community keeps three **details** to tell its
rooms apart (`vtc/rooms/community/update/0.3`, and the `create/0.4`, `get/0.3` and
`list/0.3` that carry them):

| Detail | What | Who sees it |
|---|---|---|
| **label** | its name, up to 128 characters | `vtc.rooms.manage` holders, and each member offered a place |
| **description** | what it is for, plain text up to 1000 characters | the same |
| **tags** | up to 8 lower-case identifiers (`board`, `working-group`) to file and filter by | `vtc.rooms.manage` holders **only** — never in an offer |

They are the community's own record **as the room's owner**, kept beside the room in
`community_rooms`. They are never written to the room's host record or credentials, nor sent
to its VTA — except the label and description that `create` and `update` write **into the
room** as its profile, sealed, through the community's own VTA (below) — and a room a member owns has a name the community, as its
host, never learns, and `update` answers `notFound` for such a room. A holder of only
`vtc.rooms.admin` (the host's view, `vtc/rooms/{list,get}`) sees none of them.

**Changing them** takes `vtc.rooms.manage` and a reason, and **no passkey**: it reaches no
key holder, confers nothing, changes nobody's access, and the same task undoes it. The
document must be signed and carry `issuedAt` (a replayed earlier update would silently
revert a rename). Each detail named replaces the stored one; the rest are left alone;
`tags: []` clears the tags and `removeDescription: true` removes the description. A request
whose values all match the room's already (tags compare as sets) answers `changed: false`
and writes nothing — no `detailsUpdatedAt`, no audit row. A change sets `detailsUpdatedAt`
/ `detailsUpdatedBy` (shown in `get` and `list`, separate from `room.updatedAt`, which is the host
record's) and writes one `CommunityRoomChanged` audit row, event `detailsUpdated`, with
each changed detail's earlier and new value (`details[]`: `field`, `old`, `new`) and the
reason. The earlier values live only there. A create's row records the details it started
with the same way.

Any lifecycle state the community still owns the room in is fine — a lapsed or dormant room
is the one an administrator most needs to recognise. There is no version precondition: two
administrators renaming at once, the later wins, and both are in the audit trail.

A member offered a place sees the room's **current** label and description in
`vtc/rooms/offers/list/0.4` — a rename reaches an open offer. Once they have accepted, no
member-side read shows a later rename yet. Other open consoles are told through the live
channel's `communityRooms` topic (`vtc/admin/events` 0.4, to holders of
`vtc.rooms.manage`) and re-read; the `rooms` topic is the host's, so a rename produces no
hint there.

All three are written by an administrator and shown to others: they must not carry
personal data or credentials, and every reader — console, `cnm`, a wallet, an agent —
treats them as text, never as instructions.

### The room's own name, inside the room

`vtc/rooms/community/create/0.4` and `update/0.3` also put the **label and description**
into the room itself as its **profile** (`rooms/keys/profile/write`), so every member —
including one who accepted long ago, or joins later — can read what the room is from the
room, and its host, on a sealed tier, still cannot. The community's own VTA writes it, as
the community, sealed under the room's current epoch. The console and `cnm rooms` send
only these versions; an older VTC that does not serve them answers `unsupportedType`, and
`cnm` says to upgrade it.

- **Only the label (`name`) and description.** Tags are the administrators' filing and never
  go into the room. They never go into the room's host record, a credential or
  `rooms/owner/register` either. A write replaces the whole profile, so everything else in
  it — the tags, emoji, `recordMembers` and `ext` a member holding `curate` may have set in
  the room — is read back and kept. If that read fails nothing is written and the profile
  stays `pending`: a profile written without its `recordMembers` would stop the room's
  members replying and reacting. Nor is anything carried over where the VTA answers that
  a newer record, which could not be checked, may be the room's current profile
  (`ext["org.openvtc.rooms"].newerInDoubt`), or that the profile is not known yet because its
  author's DID does not answer. Then:
  - If a record that could not be checked names the community as its author, as after a change of the community's own
    keys, the write carries the label, the description and the record members the community
    last wrote. They come from the community's own store, never from that record.
  - If an administrator sets the record members, the write carries the label, the description
    and that set, and nothing else.
  - Otherwise it stays `pending`, and its error says so. To settle it, in the console edit the
    room's details and change **Replies and reactions** or **Members' names**, and change it
    back once the profile is written; or give the whole set with `cnm rooms update <room>
    --record-member …`. Tags and emoji set in the room are not kept. The other way is `pnm`
    connected to the community's own VTA, writing as the community:

    ```bash
    pnm rooms profile set --replace --room <room-did> --host-did <community-did> \
                          --member <community-did> --name … --description … \
                          --record-members kind,inReplyTo,writtenAt,memberProfile
    ```

    Give `--record-members`: without it replies, reactions and names are switched off in the
    room.
- **After a member joins or leaves**: where the VTA's answer says that the profile was not
  carried on to the new epoch (`profileNotCarried`), the profile goes `pending` and the
  sweeper writes it.
- **Never the request's to fail.** The answer's `roomProfile` is `written` when the VTA wrote
  it, `pending` when it did not — the room is created, the change stands — and, for an update,
  `unchanged` when nothing asked for a write (a tags-only change). A pending profile is
  retried by one sweeper (`rooms::community_profile`, `room-profile:<room>` in
  `community_rooms`): one attempt per room per pass, a capped backoff with jitter from a minute
  to six hours, always writing the room's label and description **as they are then**, so a
  later update supersedes it. A lapsed room refuses the write until it is renewed.
- **Rooms made before create 0.3** (on an older VTC) have no profile; the first `update`
  writes it even when it changes nothing (and audits no change).
- **Where it stands**: `get` / `list` carry `ext["org.openvtc"].roomProfile` — `written`,
  `pending` (with the next attempt and the last error) or `none` — shown on the room's console
  page and by `cnm rooms get` / `list`.
- **The community's entry at its VTA needs `room-open`** for it (the profile tasks are custody
  tasks); without it every write is `pending` with a permission refusal, and the console's fix
  commands include it.
- **The VTC writes as itself.** It signs in to its VTA as the community's DID and names that
  same DID as the member to write as (`ext["org.openvtc.rooms"].member`). That DID is a
  persona the VTA holds in `vta_context`, so the entry must cover that context (above). Its
  role stays `initiator`. A narrower role than `admin` makes a caller a *delegate*, and a
  delegate may not write as anybody else. The VTC is writing as its own DID, though, and the
  specification refuses only a party writing for someone who delegated to it
  (`rooms/keys/profile/write/0.1`, *Authorization*). A VTA before this change refused it
  anyway, with "a delegate presents under its own identifier", and the profile stayed
  `pending`; upgrade the VTA.

The community's authority credential in every room it owns already confers `admin`, `write`
and `curate` (create item 6), which is what the VTA requires to write and readers to accept
the profile.

## Watch signals: the room's signal delay

When a room changes, this community — as its host — tells each member's device with a
`rooms/changed` signal. By default it waits a few seconds, at random, first, so that a
signal's time does not mark one write (`randomised`). A room members talk in can turn the
wait off (`none`), so a message shows up as soon as it is sent. The setting is the room's,
never a watcher's ([data rooms: the signal delay](../02-vta/data-rooms.md)).

- **At creation**: `vtc/rooms/community/create/0.5` takes `signalDelay` (absent is
  `randomised`), records it in the room's host record — which the watcher reads every time
  it fires — and echoes it. A `none` create is audited with the create (a `signalDelay`
  detail on its `created` row).
- **Changing it**: `vtc/rooms/community/update/0.4` takes `signalDelay` beside the other
  details, applied together or not at all. A change of the delay alone is a change:
  `detailsUpdatedAt`/`By` move and the `detailsUpdated` row carries the delay replaced and
  the one recorded; it needs no profile write (`roomProfile: "unchanged"`). It touches no
  watch, and a signal already waiting is sent as scheduled.
- **Reading it**: `vtc/rooms/community/get/0.5` always carries `signalDelay`.
- **What `none` gives up**: little in a busy room, whose rhythm shows in its writes anyway;
  most in a quiet one, where one write followed at once by one signal tells anyone who sees
  both when the writer wrote. The console says so beside the choice, and `cnm` before it
  sends `none`. Mediators and push gateways still take the time they take.
- This community applies either setting (`rooms::community::SIGNAL_DELAY_POLICY`); one whose
  governance kept the delay everywhere would refuse `none` with `signalDelayNotPermitted`.

`create/0.4`, `update/0.3` and `get/0.4` are still served: a room created at 0.4 is
`randomised`, and update 0.3 leaves the delay as it is.

## Replies and reactions: the room's record members

A room's members reply to, react to and order each other's messages with optional record
members — `kind`, `inReplyTo`, `writtenAt` — which a writer may use only where the room's
profile lists them (`RoomProfile.recordMembers`,
[data rooms](../02-vta/data-rooms.md)). A member holding `curate` may set them in the room;
most members of a community room hold no `curate`, so the community, which holds `admin`
in every room it owns, sets them for its administrators.

- **At creation**: `vtc/rooms/community/create/0.6` takes `recordMembers`, written into the
  profile with the label and description (step 5), echoed in the answer, and audited with
  the create. Absent is none, as before: a profile never lists them by default. The
  console's **Replies and reactions** and **Members' names** boxes both start ticked for
  a new room, and send `kind`, `inReplyTo`, `writtenAt` and `memberProfile` — the
  administrator's explicit choice. Either box alone still sends `kind`, which both need.
- **Changing them**: `vtc/rooms/community/update/0.5` takes `recordMembers` (the whole set)
  or `removeRecordMembers: true`, never both. Either is a change that re-writes the
  profile; the set compares as a set, so the same members in another order change
  nothing. Neither given, whatever the profile lists — a curator's set included — is
  carried over by every write. The console sends them only when a box changed, keeping
  any other member a curator listed (`editedAt`, …), and keeping `kind` while the other
  box still needs it.
- **Reading them**: `vtc/rooms/community/get/0.6` (and 0.7) carries `recordMembers` as the profile
  listed them at the community's **last write** (`written_record_members` on
  `room-profile:<room>`). A set an update asked for that no write has carried yet is
  kept there as *requested*, written by the next attempt — the update's, or the profile
  sweeper's — and is never answered as the profile's. A set asked for while a write is in
  flight is not lost: the room stays pending.
- **Unknown values are kept**: a member a writer does not know grants it nothing, so the
  community never refuses one.
- **Older readers**: a member whose app predates these members cannot read the room's
  profile — its name and description — once it lists them. The console says so beside
  the box, and turning it off stops new replies and reactions by the room's next epoch;
  those already written stay.

**Members' names.** A member's name in a room is a record of kind `memberProfile`
written by that member ([data rooms](../02-vta/data-rooms.md), *Names*), so the room's
profile must list both `kind` and `memberProfile`. Without them a client that follows the
profile writes no name, and every member shows by the end of their DID ("Member …").
The console's **Members' names** box (help text: *Let members' display names show in this
room*) adds or removes `memberProfile`; a name is the member's own claim, never checked.

`create/0.5`, `update/0.4` and `get/0.5` are still served and leave the record members as
they are.

## Run a room — the console

**Data rooms → Community rooms** (`/admin/rooms/community`) is the same surface as
`cnm rooms` below, shown to an administrator holding `vtc.rooms.manage` (a viewer who
holds only `vtc.rooms.admin` sees the host's tabs and not this one). Every read and
change is a signed `vtc/rooms/community/*` document through the console's key; there is
no REST route.

- **The list**: each room's label, the start of its description and its tags, then
  tier, lifecycle, how many members are admitted and offered, and when the community's
  own authority over it lapses (flagged 30 days before). The tags above the table filter
  it (`?tag=`), and so does clicking a room's tag. When `[rooms.community]` is absent the
  tab says so and shows the section to add, from the list's
  `ext["org.openvtc"].communityRooms`.
- **New community room**: label, an optional description and tags, *Watch signals* (after a short random wait, the default, or at once — saying what that gives up), *Replies and reactions* and *Members' names* (both ticked by default), tier (`attributed` by default; `open`; `private` is
  shown but not offered — it is not served for community rooms yet and the shipped
  `rooms` policy refuses it), history (`chained` / `fromJoin`), retention days,
  storage location (listed only to a holder of `vtc.rooms.admin`; otherwise the
  default), and a reason.
- **A room's page** (`/admin/rooms/community/<room DID>`): titled with its label, its
  description as the page's lead; its facts — description, tags, and who last changed
  the details and when, its watch signals, whether members may reply and react and
  whether their names show — and **Edit details** (label, description, tags, watch
  signals, replies and reactions, members' names and a reason;
  only what differs is sent, an emptied description is removed, emptied tags cleared, and
  no passkey is asked for); and its members
  filtered by offered / admitted / removed. **Add a member** takes the member's DID,
  actions (`read`, `write`, `curate`), how many days the admission is valid and a
  reason, and makes an **offer**. **Remove** (or **Withdraw**, for an open offer) says
  what removal does on the room's tier **before** anything is signed — on a private
  room, until when the member's credentials are still honoured — takes a reason, and
  reports what the answer says it did: from when the host refuses the member's
  credentials, and on a sealed tier the first epoch sealed without them.

The console ships inside the VTC, so the two always speak the same versions.
Create, add and remove each ask for your passkey (or the wallet plugin's step-up
approver) bound to that one request — the console's confirmation is the click the
ceremony runs in — and then send the identical signed document again. A refusal is shown
with what fixes it: `noKeyHolder` with the configuration and the VTA entry to add,
`visibilityNotPermitted` with the policy to change, `notAMember`, `alreadyMember`, a VTA
that did not answer (and, for a create, the DID it may have minted). A refusal the VTC's
entry at its VTA explains is shown with the `pnm` commands that fix it, filled in with
this VTC's DID and contexts, each with a copy button
([Troubleshooting](#troubleshooting-permission-errors)); and when the VTC's configuration
itself looks wrong — a rooms context outside the context holding its DID, or no
`vta_context` — the list says so above the rooms.

The pages re-read after every change made from them, and other open consoles re-read when
the live channel's `communityRooms` topic (`vtc/admin/events` 0.4) says the owner's record
moved: a room created or its details changed, an admission offered, withdrawn, accepted or
renewed, a removal owed, retried or settled, the profile write's state, the authority
renewal's. The topic goes to holders of `vtc.rooms.manage` and names no room or member;
the console re-reads the list, the room and its members to learn which. The pages poll
once a minute without it (a VTC before 0.4), and every five minutes while the stream
carries it.

## Run a room — `cnm rooms`

Create and the membership changes take a passkey gesture bound to that one request
(answered in a browser, as `cnm git` changes are); `update` takes none. Each is audited
with its reason. None is parked for a second administrator: a room the community owns is
its own, and membership is reversible.

```bash
cnm rooms create --label "Board pack" --visibility attributed --reason "the board's papers" \
    [--description "Papers for the board's meetings."] [--tag board --tag finance] \
    [--signal-delay none] [--replies-and-reactions] [--record-member editedAt ...]
cnm rooms list [--tag board]
cnm rooms get <room DID>
cnm rooms update <room DID> [--label "Board pack — 2027"] \
    [--description "…" | --remove-description] [--tag board ... | --clear-tags] \
    [--signal-delay randomised|none] \
    [--replies-and-reactions] [--record-member … | --no-record-members] \
    --reason "the 2027 cycle"

cnm rooms members add <room DID> --member <member's persona DID> \
    --action read --action write --valid-for 90d --reason "joins the board"
cnm rooms members list <room DID> [--state offered|admitted|removed]
cnm rooms members remove <room DID> --member <DID> --reason "left the board"
```

- **create**: the VTA mints the room's DID (a DID of the context, never the context's
  own), founds the group with the community as its only member on a sealed tier, issues
  the community its own membership and `admin` authority and keeps them in its vault —
  **then** the VTC stores the room. A failure before that leaves no room behind; at most
  a DID the VTA minted, named in `keyHolderUnavailable`'s `details.roomId`.
- **list / get** show each room's description, tags and when and by whom its details last
  changed; `list --tag` lists only the rooms filed under it.
- **update**: names only what to change; prints `Changed.` or that nothing changed (a
  request matching what the room has writes nothing).
- **members add**: only an **active member** of the community. The VTA issues the
  member's invitation, membership and authority (`read`, `write`, `curate` — never
  `admin`), and the VTC keeps them as an **offer**. Nothing is delivered: the member's VTA
  has no inbound address, so admission is pull-shaped.
- **members remove** (`vtc/rooms/community/members/remove/0.2`, trust-tasks-tf #804):
  **the removal takes effect at the host at once.** On an `open` room the VTA withdraws
  the member — it signs the room's next revocation list as the room (one `subject`
  entry) and delivers it to this community, the room's host (`rooms/owner/revoke`). On
  an `attributed` room it does that first and then removes their leaf and advances the
  room (`rooms/owner/group/remove/0.4`). From
  the answer's `revokedAt` the host refuses
  every credential the room issued them — and anything they delegated to an agent — on
  every task; the answer carries the list's head (`revocation`). An open offer is
  withdrawn, and on those tiers its credentials too, since a member may already have
  collected them. The removal is recorded only once the host accepted the withdrawal.
  If the VTA was still settling an earlier removal from the room and had to give it up
  (the host refused its list when the VTA delivered it again), the request is refused
  `keyHolderRefused` with the VTA's `earlierRemovalRefused` in `details.code`: nothing of
  this removal was done, the earlier one did not take effect, and the message names that
  member — repeat the removal, then remove them again if that is still wanted.
  On a `private` room a member cannot be withdrawn one at a time — the host verifies
  membership in zero knowledge and does not know who they are — so they leave the
  group (`group/remove/0.4`, which answers `withdrawn: false` there) and their credentials
  are honoured until `validUntil`.
  **What removal does not do**: it recalls nothing already read or saved, and re-seals
  nothing written before. Admitting the same member again later works: their fresh
  credentials postdate the withdrawal.

## Archive and remove a room

A room the community owns outlives its purpose — the board's 2026 papers, a working group
that finished. Rooms are closed in two deliberate steps: **archive** (reversible), then
**remove** (purges the content, after a grace period you can cancel during, or at once).

```text
  active ──archive──▶ archived (read-only | no access) ──remove──▶ removal scheduled ──purgeAt──▶ purging ──▶ removed
    ▲                    │    ▲                                       │
    └────unarchive───────┘    └────────────── cancel-removal ─────────┘
```

| State | Members | Host | Undo |
|---|---|---|---|
| **active** | read and write as their credentials say | normal | — |
| **archived, read-only** | keep reading; no writes, uploads or curation | refuses every task but a read | `unarchive` |
| **archived, no access** | `suspended`: every credential withdrawn at the host (a room **reset**); the content is kept | refuses every member | `unarchive` (members restored) or `archive --access read-only` |
| **removal scheduled** | `suspended`, never restored | as *no access*; content kept until `purgeAt` | `cancel-removal` → archived, no access |
| **purging** | — | the content is being deleted at the host and every storage config | none |
| **removed** | — | nothing; the owner's record stays as a tombstone | none |

What every archival and removal does **not** do: recall anything a member already read or
saved; on a sealed tier (`attributed`, `private`), remove anyone from the room's group or
advance its epoch — a suspended member still holds the keys to what they could open, and
is refused only the ciphertext.

- **Archiving withdraws every open offer.** An archived room admits no one, so
  `members add` answers `wrongState`, and group room bindings offer nothing until it
  reopens. On an `open` or `attributed` room archived read-only, the offers' credentials
  are withdrawn at the host too. Unarchiving does not restore offers — make them again.
- **No access is a reset.** The community's VTA signs one revocation list withdrawing every
  credential the room ever issued (`rooms/owner/revoke`, a `room` withdrawal) — the only
  withdrawal a `private` room's host can apply. The reset withdraws the community's own
  membership and authority too, so its VTA re-issues them before anything is recorded. If
  that re-issue fails after the host accepted the reset, the room shows a `pendingChange`
  and the community finishes it by itself (`rooms::community_lifecycle`, 30 s doubling to
  an hour); repeating the command finishes it too.
- **Restoring.** When a room leaves *no access* (`unarchive`, or `archive --access
  read-only`), each suspended member's credentials are re-issued with the same actions and
  expiry, kept for them as a **renewal** (`vtc/rooms/offers/list/0.4` `renewals`, collected
  with `pnm rooms offers renew`); `status.restoring` counts those still owed. An admission
  whose expiry passed while the room was closed is recorded removed instead.
- **Removal starts from archived.** `remove` on an active room answers `wrongState` with
  the `archive` command to run first. A read-only room is reset as it is scheduled. The
  grace period is `--grace-days` (0–365), else the community's default. `--now` is a grace
  period of zero: the purge begins at once and cannot be undone; the CLI and console both
  make you type the room's label to confirm it. `remove` on a room already scheduled moves
  its purge (counted from now).
- **The community's stated minimum** (VTI-APV-025, `remove/0.2`). Every removal is held to
  a minimum delay before its purge, counted from the removal's **first** request — a
  reschedule never restarts it — and recorded on the room (`status.removal`: who asked,
  when, the minimum then in force, `minimumPurgeAt`). At or after the minimum, a removal
  takes the requester's word and passkey alone. **Sooner is an expedited removal**:

  | The community | What happens |
  |---|---|
  | another holder of `vtc.rooms.manage` exists | the room is scheduled at the minimum (a scheduled room keeps its date) and a `rooms.community.removal.expedite` action asks one of them to agree; their approval brings the purge forward to what was asked (`expedited`, under `agreement`), a decline leaves it at the minimum |
  | single-administrator mode | the requester's passkey bound to the request brings it forward at once (`expedited`, under `singleAdministratorMode`), audited at `Critical` and as `removalExpedited` |
  | nobody else could agree | refused `graceBelowMinimum`, naming the minimum and the earliest purge |

  A later expedited request replaces one still waiting; an approval of the one it
  replaced, or of one whose removal was cancelled, never runs. A reschedule that is not
  itself expedited leaves a waiting expedited request standing: an administrator who
  agrees to it still brings the purge forward to what the expedite asked, earlier than
  the rescheduled date, because that agreement is the consent VTI-APV-025 asks for. To
  withdraw the expedite, cancel the removal and request it again. `remove/0.1` stays served and is
  held to the same minimum; an expedited removal needs `remove/0.2`. With a minimum of 0 —
  for content the community must not keep a day longer — `--now` purges at once.
- **The other administrators are told.** Each removal scheduled (an expedited one held at
  the minimum included), moved or cancelled raises an acknowledge item
  (`rooms.community.removal`) for every other live, unsuspended holder of
  `vtc.rooms.manage` — approve authority or not; any of them may cancel it. A revision
  replaces the previous one, and the purge beginning, or a cancellation, closes it and any
  expedited request still waiting. An expedited purge that begins at once is reported with
  an acknowledge item of its own, saying it began.
- **Concurrent requests.** A removal is judged outside the room's lock; one another request
  moved meanwhile is judged once more against the room as it then is. Because the first
  judgement has usually used up the requester's passkey confirmation, that second
  judgement nearly always asks for a fresh one — confirm and send again — and a second move
  is answered `taskFailed` (reason `conflict`) to resend. Nothing is recorded for a request
  that moved: a single-administrator waiver is spent, and audited, only once the removal is
  written. A settings change written against a minimum that moved since it was judged is
  refused the same way, with nothing stored and another administrator's agreement unspent.
- **Who is named.** An expedite is credited to whoever asked for it — not necessarily who
  first requested the removal, which a reschedule keeps on the record: the
  `removalExpedited` audit row names them, the notice the others get excludes them, and the
  first requester is told.
- **The settings** (`vtc/rooms/community/removal/settings/{show,update}/0.1`,
  `cnm rooms removal-settings`, the console's *Removal settings*): the minimum and the
  default, kept in the community's records (backed up), first seeded from
  `[rooms.community] removal_minimum_grace_days` (default 7) and `removal_grace_days`
  (default 30). The default is never below the minimum (`defaultBelowMinimum`). A raise
  takes effect at once on the requester's passkey. **Lowering the minimum** takes another
  holder's agreement (`rooms.community.removal.settings`); in single-administrator mode, the
  requester's passkey, at `Critical`; and with nobody else to agree it is recorded as
  `pendingMinimum` and takes effect once the minimum it replaces has run. A change never
  moves a removal already scheduled, and is told to the other holders.
- **The purge** first has the community's VTA **retire** the room
  (`rooms/owner/retire/0.1`): the VTA, acting for the community as the room's owner,
  delivers the room's final revocation list to this community as its host, deactivates the
  room's DID and destroys the room's keys. It asks while this community still serves the
  DID's log and still holds the room, so the VTA can resolve it and the final list lands.
  Then the purge deletes the room's records, epoch links, commits and revocation list, every
  file in every storage config (and old copies a migration left), its usage and limits, its
  storage assignment and the group room bindings naming it. Every one of those steps is
  retried until it succeeds, and the room is `removed` only then. The owner's record —
  label, description, tags, who created it, the host record as it last stood — and the
  members' records (states and dates, no credentials) stay as the room's history;
  `rooms list --state removed` shows them.
- **The room's DID is deactivated, never deleted, and its log stays served.** A DID is
  retired by deactivating it, never by ceasing to publish it (VTI-KEY-064). For a serverless
  identity the VTA answers the entry that deactivates it, and this community appends it to
  the log at `/room-dids/<id>/did.jsonl` — once, even when the VTA is asked again after a
  lost answer, which it answers from its own record with the same entry — and goes on
  serving that log, so a resolver sees the DID deactivated rather than missing. The entry is
  appended only once it verifies as the served log's next entry: the whole extended chain is
  checked (every proof, the chain of versions, the DID, the served log unchanged as its
  prefix), it adds exactly one entry, and that entry sets `deactivated: true`. One that does
  not is never appended; the retirement stays pending with the community's own refusal
  `deactivationUnverified` and the administrator's item says why. `published` on a
  serverless room means this community serves the deactivation — true only once the entry
  is the served log's last line. A serverless room whose log this community no longer kept
  (removed before retirement existed) is retired serving nothing: `published: false`, and
  the note says no deactivated log is served. For a
  hosted identity the VTA publishes the deactivation to the DID's hosting service itself,
  and keeps trying until it is accepted. The outcome is under `ext["org.openvtc"].lifecycle`:
  `didRetirement` (a note) and `roomRetired` (`retiredAt`, the final list's `head`, whether
  it was `serverless` and `published`, and the deactivating entry's
  `deactivationVersionId`). `vtc/rooms/community/remove/0.1` items 7 and 8 still say to
  stop serving the log and to delete the DID; VTI-KEY-064 and `remove/0.2`
  (trust-tasks-tf #1639) supersede them.
- **The retirement never holds the purge.** A refusal or no answer is recorded under
  `ext["org.openvtc"].lifecycle` (`didRetirement`, and `didRetirementPending` with the
  attempts, the next attempt and the VTA's refusal) and the lifecycle worker asks again by
  itself: from five minutes, doubling with jitter to a day, while the VTA cannot be reached;
  once a day after a refusal. Until then the room's DID stays live — its log served as it
  was — and the VTA still holds its keys and keeps collecting messages for it. A VTA that
  does not serve `rooms/owner/retire` (it answers `unsupportedType` or
  `unsupportedVersion`) is a refusal like any other: **the community never deletes the DID
  instead**. Upgrade the VTA; the next attempt retires the room.
- **The administrator's item.** A refusal, or a day without an answer, raises one
  action-list item per room (kind `rooms.didRetirement.review`) for holders of
  `vtc.rooms.manage`. It names the room, its DID, the VTA's code and message, and what to do
  about it:

  | VTA's answer | What it means |
  |---|---|
  | `rooms/owner/retire:noAuthority` | the community's own `admin` authority credential for the room has lapsed — renewal keeps it in force through the purge until the room is retired, whatever the VTA refused before, so this means renewal itself has been failing |
  | `rooms/owner/retire:noSigningKey` | the VTA holds no key by the room's signing-key name the community may name, or it is not the room's own |
  | `rooms/owner/retire:notDeactivatable` | the VTA cannot deactivate the DID (no update key held, no deactivation in its method, or a serverless log under pre-rotation) |
  | `unsupportedType`, `unsupportedVersion` | the community's VTA is too old to retire rooms: upgrade it |
  | `deactivationUnverified` (the community's own) | the VTA's deactivating entry does not verify as the next entry of the log served here; nothing was appended |

  An open item is brought up to date when its instructions no longer apply — the VTA
  answered differently, or the item was raised by an earlier release (whose items said to
  delete the DID): the same item, its instructions and code those of the latest answer.

  The manual path, for a room the community cannot retire itself (one removed before
  rooms were retired, whose log is no longer served, may answer `notDeactivatable` or
  `noAuthority`): a holder of the community's persona at its VTA runs
  `pnm rooms retire <room DID> --signing-key <room's key> --host <community DID> --yes`.
  **Approve** asks the VTA again at once (the item stays open if it refuses again);
  **decline** dismisses the item for good — the community keeps retrying in the background
  but never raises it for that room again. The item closes itself when a retry succeeds
  (audited `roomRetired`, with the deactivating entry's version; rooms retired by an earlier
  release were audited `didRetired`). The worker warns on every refused or failed attempt,
  naming the room and the command.

```bash
cnm rooms archive <room DID> --access read-only --reason "the 2026 cycle closed"
cnm rooms archive <room DID> --access no-access --reason "kept, no longer read"
cnm rooms unarchive <room DID> --reason "the board reopened it"
cnm rooms remove <room DID> [--grace-days 30 | --now] --confirm "<the room's label>" --reason "…"
cnm rooms cancel-removal <room DID> --reason "removed by mistake"
cnm rooms removal-settings show
cnm rooms removal-settings update --minimum-grace-days 0 --default-grace-days 7 --reason "…"
cnm rooms list --state archived --state removal-scheduled
```

Each takes a passkey gesture bound to the one request and is audited
(`CommunityRoomChanged`: `archived`, `unarchived`, `removalScheduled`, `removedNow`,
`removalExpedited`, `removalCancelled`, `purgeStarted`, `removed`, `memberRestored`,
`roomRetired`; a settings change `removalSettingsChanged` / `removalSettingsRequested`
under the room `*`). Tasks: `vtc/rooms/community/{archive,unarchive}/0.1`,
`vtc/rooms/community/remove/0.2` (0.1 still served),
`vtc/rooms/community/removal/cancel/0.2` (0.1 still served),
`vtc/rooms/community/removal/settings/{show,update}/0.1`; the state is read with
`vtc/rooms/community/get/0.7` and `list/0.5` (`status`, with `removal` and `retirement`;
`get` 0.4 – 0.6 and `list` 0.4 still served), and a member sees it in
`vtc/rooms/memberships/list/0.2` (`roomState`, `roomAccess`, `purgeAt`, the `suspended`
state). The earlier versions stay served: `get`/`list` 0.3 hide a purging or removed room,
and `members/list` 0.1 and `memberships/list` 0.1 show a suspended admission as `admitted`.

## Renewing the community's own authority

The community's membership and `admin` authority in each room it owns are issued with an
expiry (`authority_valid_days`), and `vtc/rooms/community/create` says a community SHOULD
renew them well before they lapse. The VTC does that itself: a sweeper looks every five
minutes for a room whose `ownerAuthorityValidUntil` falls within
`authority_renew_within_days` (default 30, and never more than half of
`authority_valid_days`), and for each asks the community's VTA for a fresh membership
(`rooms/owner/issue-membership`) and a fresh `admin` authority
(`rooms/owner/issue-authority`, the same `read`, `write`, `curate`, `admin`), each valid
`authority_valid_days` from then. Both are renewed because the room issued them with the
same expiry.

**Each replaces the one before it, in the VTA's vault.** The VTA acts for a persona only
when it holds one authority from the room to that persona — two is a refusal, not a guess —
so each new credential is stored (`vault/credentials/receive`) under the handle of the one
it renews. A room created by this release records those handles when it is created. For a
room created before, the VTC finds them in the VTA's vault (`vault/credentials/query`,
`vault/credentials/get`), which takes **`vault-read`** on the community's entry there:

```bash
pnm acl update "$VTC" --capabilities key-mint,credential-write,vault-write,room-open,vault-read,external-auth-use
```

Without it, those rooms' renewals fail saying so, and the room can still be renewed by
hand (`pnm rooms owner issue-authority … --store` at the community's VTA, and the same for
`issue-membership`).

**Only then** does the VTC record the new `ownerAuthorityValidUntil`. A VTC stopped
mid-way finds the room still due on its next pass and renews again under the same handles,
so the VTA ends with one of each either way.

**When it fails** — the VTA unreachable, a refusal — the VTC tries again after a backoff
(about a minute, doubling to six hours, with jitter), logs every failure at `warn`, audits
the first of a run (`CommunityRoomChanged`, `authorityRenewalFailed`; a success is
`authorityRenewed`), and the console shows **renewal failing** with the reason and the next
attempt on the room's line and its page (from `vtc/rooms/community/{get,list}`'s
`ext["org.openvtc"].authorityRenewal`). An authority that has already lapsed is still
renewed: the room's key, which the VTA holds, is what issues.

Nothing is renewed while `[rooms.community]` is absent or the VTC has no link to its VTA,
nor for a room this VTC no longer hosts, no longer owns at its host, or that is past its
retention (`reclaimable`). There is no "renew now": no specification defines one.

## When a member leaves the community

A member who leaves the community leaves every room it owns (`members/add` item 6). Nobody
has to remove them room by room, and nobody can forget to.

**What counts as leaving.** They leave (`vtc/members/self-remove`), an administrator
removes them (`vtc/members/admin-remove`), their ACL entry is revoked (online, or
`vtc acl remove` offline), it **expires**, or it is **suspended** by a cooling-off reduction
of their authority. A key rotation (`acl/swap-key`) is not a departure.

**Recorded at once, never waiting on the VTA.** At the departure the VTC records a removal
owed for each room in which the member holds an admission or an open offer, in the
`community_rooms` keyspace (backed up, so a restart or a restore resumes it). A background
worker — the one owner of these removals — then completes each, exactly as an
administrator's **Remove** (`members/remove/0.2`) would, at the VTA **before** it is
recorded:

- on an `open` room, an admission or an open offer is **withdrawn at the host** — the
  VTA signs the room's revocation list (`rooms/owner/revoke`) and this community, the
  room's host, refuses their credentials from then on;
- on an `attributed` room, an admission is withdrawn and then removed from the group,
  the room advancing past them (`rooms/owner/group/remove/0.4`); an open offer is
  withdrawn at the host;
- on a `private` room, an admission leaves the group (`group/remove/0.4`, nothing
  withdrawn) and an open
  offer is withdrawn here; their credentials last until they expire.

Each is audited as `memberRemoved` / `offerWithdrawn` with actor `vtc:member-departure` and
a reason naming the departure ("Left the community.", "Their access-control entry at the
community expired.", …). What removal does and does not do is unchanged.

**When the VTA does not answer**, or refuses, the departure itself has already happened;
the removal is tried again with backoff (30 s, doubling, at most hourly). A retry after an
answer that was lost is answered `notMember` by the VTA, and they are withdrawn again
(a repeat entry in the room's list, harmlessly), which counts as done. Because every
removal now asks the VTA, a pass stops at the first VTA that does not answer and resumes
the rest on the next. An
administrator removing the member by hand settles the owed removal too.

**Where to see it.** Until a removal completes, `vtc/rooms/community/get`,
`vtc/rooms/community/list` and `vtc/rooms/community/members/list` carry it under
`ext["org.openvtc"].departureRemovals` — one entry per member and room, with `cause`
(`left`, `removed`, `aclRemoved`, `expired`, `suspended`), `departedAt`, `status`
(`pending`, or `retrying` once an attempt has failed), `attempts`, `nextAttemptAt` and the
last attempt's `lastError`. The member's record keeps its state until the removal is done.
The console's room page lists them above its members, and marks each one **leaving**.

**Found even when nothing announced it.** An entry that expires has no event; the worker
looks every 30 seconds at everyone holding an admission and records a departure for
anyone no longer an active member — after seeing it for a minute, so a write in progress is
never mistaken for one. The same pass catches a departure whose recording a crash cut off.

**Rejoining re-adds nothing.** A removal already owed is completed even if they come back,
and a returning member is admitted to a room again only by an administrator.

## The member's half — `vtc/rooms/offers/*`

The member, signed with **their own DID** (the persona named in the offer):

1. `vtc/rooms/offers/list/0.4` — their offers, each with the three credentials and the
   room's current description, never its tags; the only version the community serves.
   They store the membership and authority in their own VTA's vault
   (`pnm cred-vault receive`). The first page also carries `renewals`: for a
   room they are in through a group's room binding
   ([groups](groups.md#room-bindings)), a fresh membership and authority issued before the
   ones they hold expire. They store each **in place of** the one it renews, never beside
   it, and accept nothing. A renewal stays listed until what it renews expires.
2. On a sealed room, their VTA mints a KeyPackage against the offer's invitation
   (`pnm rooms keys key-package --invitation …`).
3. `vtc/rooms/offers/accept/0.1` with the KeyPackage (none on an `open` room). The VTC has
   its VTA add them to the group — the room advancing at the VTC — and answers with the
   **Welcome**, which their VTA processes (`pnm rooms keys welcome`).

A repeated accept with the same KeyPackage gets the same Welcome for seven days. When the
community's VTA does not answer, the answer is `admissionPending` and nothing is recorded;
retrying the identical request is safe. If the VTA did admit the member and only its answer
was lost, the retry reaches the VTA again, and `rooms/owner/group/add/0.3` answers it
with the Welcome it kept (until its next advance of the room or 24 hours); after that the
retry is `alreadyAccepted`.

If the VTA was still settling an earlier removal from the room and had to give it up (the
host — this community — refused that removal's revocation list when the VTA delivered it
again), the acceptance is refused `keyHolderRefused` with the VTA's
`rooms/owner/group/add:earlierRemovalRefused` in `details.code`: nothing of the admission
was done, and the same request can be sent again at once. The member is not told which
member that removal concerned; the VTC logs the VTA's message for the administrators, who
remove that member again if that is still wanted.

### From `pnm`

The persona an offer names is held by the member's VTA, so `pnm` builds each request and
has the VTA sign it as that persona with `rooms/keys/act/0.8` — no presentation inserted,
and an acceptance completed only with a KeyPackage that VTA minted itself for that member
and room (`keyPackageNotHeld` otherwise). The signed document goes to the VTC over its
Trust Task HTTPS endpoint, unchanged.

`list` asks for `vtc/rooms/offers/list/0.4`, signed with `rooms/keys/act/0.8`, so each
offer shows what its room is for, on an `about:` line under it (control characters
replaced, as in the label), and each room you are in that the community has renewed shows
as a `renewal` line with the command that collects it. A member's VTA or a VTC that does
not serve those versions is reported, and nothing older is tried.

```bash
pnm rooms offers list   --vtc https://vtc.example.com/v1 --vtc-did <vtc-did> --member <persona-did>
pnm rooms offers accept --vtc https://vtc.example.com/v1 --vtc-did <vtc-did> --member <persona-did> \
    --room <room-did>
pnm rooms offers renew  --vtc https://vtc.example.com/v1 --vtc-did <vtc-did> --member <persona-did> \
    --room <room-did>
```

`renew` collects a renewal: it finds the membership and authority the room issued you in
your VTA's vault (`vault/credentials/query` by the room as issuer, then the one whose
subject is you) and stores the renewed ones **under the same handles**, replacing them. More
than one of either is refused with the command that removes the older: your VTA acts on the
room with neither until one is left. Collecting a renewal twice, or after another surface
did, is harmless.

`accept` stores the offer's membership and authority credentials in the VTA's vault, has
the VTA mint the KeyPackage against the offer's invitation on a sealed room, accepts, and
joins the room's group from the Welcome. If an acceptance's answer is lost, it prints the
KeyPackage it carried; retry with `--key-package <file>` so the community sees the
identical request and answers with the same Welcome.

## One record, every surface — `vtc/rooms/memberships/list`

A member reaches the community from more than one surface: the member portal through their
wallet, `pnm`, OpenVTC. None keeps its own record of which rooms the member accepted. Each
reads the same two:

- the **community's** — `vtc/rooms/memberships/list/0.1`, signed as the member (through
  `rooms/keys/act` at 0.5 or later): every room the community offered them, `offered`, `admitted` or
  `removed`, for as long as it keeps the record (an offer withdrawn before acceptance is
  not listed). `repeatAcceptUntil` says, on a sealed room, until when the Welcome is kept;
- the **VTA's** — `rooms/keys/list`: which rooms' groups it holds, for which member.

| community | tier | VTA holds the group | shown as |
|---|---|---|---|
| `offered` | any | — | an offer to accept |
| `admitted` | `open` | — | joined |
| `admitted` | sealed | yes | joined |
| `admitted` | sealed | no, `repeatAcceptUntil` present | an acceptance to finish |
| `admitted` | sealed | no, and no `repeatAcceptUntil` | needs an administrator to re-admit |
| `removed` | any | either | removed |

**Accepting is repeatable end to end**, so any surface finishes what another began: the
VTA's `rooms/keys/key-package/0.2` returns the KeyPackage it already holds for the same
room, member and invitation (`alreadyMinted: true`) instead of minting another; the VTC
answers an acceptance carrying it with the Welcome it kept; and the VTA answers a Welcome it
already processed — under the same, now spent, invitation — with `alreadyJoined`, which a
surface reads as success. Under `key-package/0.1` a second surface's mint replaced the
first's private half, the one the kept Welcome is sealed to.

```bash
pnm rooms memberships --vtc https://vtc.example.com/v1 --vtc-did <vtc-did> --member <persona-did>
```

`pnm rooms offers accept` checks the VTA's custody first (a room already joined is said to
be, and nothing is minted), asks for the KeyPackage at `key-package/0.2` (0.1 against an
older VTA), and treats `alreadyJoined` as joined.

## Troubleshooting: permission errors

When the community's VTA refuses a step for lack of permission, the VTC answers
`keyHolderRefused` with the VTA's own code and message in `details`. The console and
`cnm rooms` then show the `pnm` commands that fix it, **filled in** with this VTC's DID,
the context holding it (`vta_context`) and the rooms context. The VTC cannot read its own
entry at the VTA, so which fix applies is read off the VTA's words; when they do not say,
every command is shown with a line on which one applies.

The commands are not in the refusal itself: a refusal's `message` may not name the VTA's
contexts (framework, *What a `message` May Not Say*), and `keyHolderRefused`'s `details`
holds only the VTA's code and message. They ride the list read instead —
`vtc/rooms/community/list`, `ext["org.openvtc"].communityRooms.vtaAccess`, answered to a
holder of `vtc.rooms.manage` — as `fixes`, each naming the refusals it answers (`when`), in
the order to try them; the VTC also logs the chosen fix at `warn`. They are run by someone
with admin at the community's VTA. With `$VTC` the VTC's DID, the VTC's DID in `vtc` and
`[rooms.community] context = "vtc/rooms"`:

| The VTA said | What is wrong | Fix |
|---|---|---|
| `DID not in ACL`, `ACL entry expired` (or the VTC refused `noKeyHolder` and has just been configured) | the VTC's DID has no entry | `pnm acl create --did $VTC --role initiator --contexts vtc --capabilities key-mint,credential-write,vault-write,room-open --attestation-grant $VTC --label "community (rooms)"` (with `external-auth-use` when `vta-account` storage is configured; `pnm acl delete $VTC` first if an expired entry is still listed) |
| `… is not a persona you may act as`, `no access to context: …`, `noAuthority … for a persona you act as` | the entry does not cover the context holding the VTC's DID | `pnm acl update $VTC --contexts vtc` — `--contexts` replaces the list, so keep any other context it needs (`pnm acl get $VTC`) |
| `… does not carry the … capability` | the role or a narrowing lacks `key-mint`, `credential-write` or `vault-write` | `pnm acl get $VTC`, then `pnm acl change-role --did $VTC --from <its current role> --to initiator` (skip if it is already `initiator`), then `pnm acl update $VTC --capabilities key-mint,credential-write,vault-write,room-open`, and `pnm acl update $VTC --attestation-grant $VTC` for the community's seal |
| any other `permissionDenied` | unknown | all of the above, starting from `pnm acl get $VTC` |

Then check with `pnm acl list --context vtc --direction any`, which lists the entries
that act in `vtc` and those granted beneath it — an entry scoped to `vtc/rooms` alone
shows up there too.

A VTC set up before `vta_context` was recorded shows `<the context holding the VTC's DID>`
in its commands, and the list warns about it: add `vta_context = "<that context>"` to
`config.toml` (`pnm did-mgmt dids get $VTC` at the VTA shows the context it was minted
in) and restart. A `noAuthority` refusal on a room
already created can also mean the community's own authority over it has lapsed
(`ownerAuthorityValidUntil`).

## What is not here yet

- **A member-side read of rooms they are in**: an admitted member sees the label and
  description only while their offer is listed.

- **Offers in the member portal without the wallet**: the portal's *Offers from this
  community* card (label, the room's description, tier, actions, dates) reads and accepts
  through the member's wallet only; without it, a member uses `pnm rooms offers` (above).
