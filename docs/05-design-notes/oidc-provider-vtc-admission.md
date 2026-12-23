# OIDC provider: admission from VTC membership (plan step 6a)

Status: **design for maintainer review (plan task 6a). Nothing is built.** It settles the open points of
[`oidc-provider.md`](oidc-provider.md) §3.4 ("Membership at a VTC") so that tasks 6b onward can be built from it. Where
this note and §3.4 disagree on `VtcMembers`, this note is the proposal and §3.4 is updated when the maintainers accept it
(§12).
Companion to: [`oidc-provider.md`](oidc-provider.md) (design) and [`oidc-provider-plan.md`](oidc-provider-plan.md) (steps).
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-19.

## 0. Summary

`VtcMembers` is the second `Admission` implementation. The members of one community, and no one else, can sign in; their
community role becomes the `groups` claim; a member removed at the VTC is refused at the next step and, through step 5,
loses access in apps that accept a logout token.

Decisions, in one place (each is argued below; assumptions are marked **Assumption:** where used and collected in §10):

1. **The provider needs no VTC change.** `vtc/members/list/0.2` and `vtc/members/show/0.1` already answer "is this DID a
   member, with which role" and the VTC defines "member" the same way on both (§1). The provider is given a VTC entry
   that holds **a custom administrative role with an empty ceiling and an empty approve scope**, which the VTC's two
   member reads accept and nothing else (§3). The built-in `approver` is not narrow enough: it approves every action.
2. **A local, in-memory member list** (`MemberCache`) refreshed by paging `members/list` every 60 s answers `known`;
   `decide` asks `members/show` for the one DID live each time (§2, §4).
3. **Subject continuity across a member's DID rotation** comes from the VTC's own rotation behaviour: a rotation moves the
   member row and keeps `joinedAt` and the status-list slot. The provider keeps a small durable ledger keyed by a digest
   of those two values, so the person keeps their `sub` with no operator step. An operator file covers members the ledger
   cannot follow (§5).
4. **Removal is learned by polling**, bounded by the refresh interval, and by any `members/show` that answers `notFound`.
   `Admission` gains one local, defaulted method, `standing`, so step 5 can tell "removed" from "cannot tell" (§6).
5. **Transport:** TSP, then DIDComm, then HTTPS, by what the VTC's DID advertises, through `vtc-client` (§7).
6. **Fail closed** on every doubt, and never send logout tokens because the VTC was unreachable (§8).

One item stays open for the owner of the community: whether a VTC's operators accept a sidecar holding a roster-reading
entry (§11).

### Investigated and assumed

| Part | Status |
|---|---|
| What `members/list` and `members/show` return, who may call them, how "member" is decided, how removal and rotation change the rows | **Investigated** in the code (§1) |
| What the built-in roles can do; that an empty-ceiling custom role is definable and passes both reads | **Investigated**: code and the `roles/define/0.1` schema (§3) |
| What `vtc-client` offers and its transports | **Investigated** (§7) |
| That the VTC's `status_list_index` is present and never reused for a member who joined through the join flow | **Partly investigated** (set in `join/orchestrate.rs`; reuse rule not read to the end). Assumed (§5) |
| That a custom role holder with community role `custom:oidc-provider` is accepted by the offline `vtc acl add` and reaches both reads | **Assumed** from reading the handlers; to be shown in the lab run (6e) |
| Poll interval, cache age, community size | **Assumed** (§2, §10) |
| That a real VTC and the provider interoperate end to end | **Not yet run**; task 6e |

## 1. What the VTC offers today (investigated)

Read at `aab4f822d` (this branch's base).

**The two reads.**

- `vtc/members/list/0.2` (`vtc-service/src/members/ops/read.rs`, `list_members_inner`): pages of `MemberResponse`
  (`did`, `role`, `label`, `joinedAt`, `statusListIndex`, `currentVmcId`, `extensions`, `personhood`, …), optional `role`
  filter, a signed cursor, `totalEstimate`. A member is **listed when it has a member row and an ACL entry**; a departed
  member's tombstoned row has no ACL entry and is skipped; a live row with no entry is skipped and warned.
- `vtc/members/show/0.1` (`show_member`): one `MemberResponse`, or the declared error `vtc/members/show:notFound`
  (`SHOW_ERR_NOT_FOUND`) when there is no member row **or** no ACL entry. The same test is used for
  `members/credentials` (`credentials.rs`: "two definitions of 'is a member' one route apart" is avoided on purpose), so
  list, show and credentials agree.
- The response carries **no expiry and no suspension** of the member. The VTC says the ACL is "the authoritative source
  of 'are you a member?'" and that members' ACL rows carry no expiry (`members/ops/renew.rs` header). An *administrative*
  entry can be suspended or expire; a member's membership does not, in this code.

**Who may call them.** Both handlers (`trust_tasks/community_tasks.rs`: `handle_members_list`, `handle_members_show`) call
`admin_with`, which resolves the signer's ACL entry (`AdminActor::resolve`) and requires `entry.admin.is_administrator()`
(`acl/storage.rs: auth_role_for`): **any administrative role**, no capability. `members/list` additionally asks
`admin_events::read_capability(Topic::Members)`, which is `None`. So the call needs an entry with *some* administrative
role and **nothing else**. A signer with no entry, an expired entry or a non-administrative entry gets `permissionDenied`
(`Forbidden`), the same refusal an unknown signer always gets.

**What the roles carry** (`acl/capability.rs`, `vtc-admin-roles.md` §6.1):

| Role | Ceiling | Approves | Fit |
|---|---|---|---|
| `approver` | none | **every capability** (`approve_ceiling` and `default_approve` are all) | too wide: it could approve role grants, removals and policy |
| `auditor` | `vtc.audit.read` | none | too wide: `audit/list` returns plaintext actor and target DIDs |
| `moderator`, `community-admin`, others | act | | far too wide |
| **custom role, empty ceiling, empty approve scope** | none | none | the narrowest the VTC can express |

A custom role needs a definition to count as administrative (`AdminAuthority::is_administrator`, VTI-ACL-011); the
`vtc/roles/define/0.1` schema states "an empty array defines a role that admits no capability" for the ceiling and "a
role that approves nothing" for the approve scope, and `roles::check_ceiling` only refuses additive capabilities, so an
empty definition is valid. Defining it is authority-defining and so parks for the community administrators' consent
(`role_tasks.rs`, `vtc-admin-roles.md` §6.2, §7): a one-time operator ceremony.

**Rotation** (`members/ops/rotate.rs`): the ACL row and the member row are *moved* to the new DID; the member row keeps
`joined_at` and `status_list_index` (the credentials are re-minted "reusing the existing status-list slot"); sessions on
the old DID are deleted; the old DID is recorded only in the audit log (`DidRotated { old_did, new_did }`), which needs
`vtc.audit.read`. The old DID no longer appears in any member read: `show(old)` is `notFound`.

**Removal**: the ACL row is deleted; a tombstoned or historical disposition keeps a member row without an entry, which is
not a member to either read. `members/removed` lists such rows but is also an administrator read; the provider does not
need it.

**Learning of changes.** The VTC has a live channel, `vtc/admin/events/subscribe` 0.6, with a `members` topic any
administrator may read, but it carries **hints only** (a topic changed, no DID, no record), is an HTTPS streamed response,
and ends after `STREAM_LIFETIME` (one hour) or when the entry changes. `vtc-client` has no method for it. It is a possible
accelerator (§6), not a requirement.

**Client.** `vtc-client` has `list_members(role) -> Vec<MemberRecord>` (follows the cursor; `MemberRecord` has `did`,
`role`, `joined_at`, `status_list_index`, `current_vmc_id`, `extensions`, no more) and the session constructors
`connect_tsp`, `connect_didcomm` and `connect`/`with_key` (HTTPS). It has **no `show_member`**.

## 2. The local member list

`MemberCache` in `vti-oidc-provider/src/vtc/cache.rs`:

```rust
pub struct MemberCache { /* RwLock<Snapshot> */ }
struct Snapshot {
    loaded_at: Instant,                      // of the last *complete* refresh
    members: HashMap<String, CachedMember>,  // key: did, normalised with vta_sdk::did_scid::identity
}
struct CachedMember { role: String, continuity: Option<ContinuityId> } // nothing else is kept
```

- **Refresh.** Every `refresh_secs` (default 60) and once at start, page `members/list` to the end with the client's
  cursor follow. The snapshot is replaced only when **every page succeeded**; a partial walk is discarded and the old
  snapshot stands (and ages). Single flight: one refresh at a time.
- **What is kept.** DID, role string and the continuity digest (§5). `label`, `extensions`, `personhood`, credential ids
  and times are read off the wire and dropped, never stored, logged or put in a claim.
- **`known(did)`** is true only when the snapshot exists, is younger than `max_age_secs` (default 600), the normalised DID
  is in it and its role is admitted (§4). No I/O. Before the first refresh, and when the snapshot is older than
  `max_age_secs`, `known` is `false` for everyone: `gate(Known)` answers a vague `Refused`.
- **What `known` cannot know.** A member who joined, or rotated to a new DID, in the last `refresh_secs` is not in the
  snapshot yet, so their first `gate(Known)` is refused vaguely and succeeds on a retry once the snapshot refreshes. This
  is the cost of the OobHost rule that `Known` does no I/O; the person sees an ordinary "try again". **Assumption:**
  a 60 s window is acceptable; fallback: `refresh_secs = 15` (the cost is the next bullet).
- **Cost.** One `list` walk per refresh: for a community of N members, ⌈N/page⌉ signed round trips, and the VTC counts
  the list once per walk (`count_listed`). **Assumption:** N is in the low thousands for the first communities, so a walk
  is a few seconds; fallback: raise `refresh_secs`, and for larger communities the narrow status read of §11 option B.
  The client's per-response size cap applies to each page.
- **Not persisted.** The snapshot is authority, so a restart does not bring back an old one: the provider is not ready
  (`/readyz`, plan 4a) until its first refresh succeeds. The ledger (§5) is the only durable part.

## 3. The entry the provider holds at the VTC

The operator gives the provider's DID one ACL entry:

1. Define the role once (a community administrators' action, because it is authority-defining):
   `vtc/roles/define/0.1` with `name = "oidc-provider-read"`, `ceiling = []`, `approveScope = []`.
2. Add the entry: `vtc acl add --did <provider DID> --role custom:oidc-provider --admin-role oidc-provider-read
   --label "OIDC provider"` (offline CLI; or `acl/grant` with the community administrators' approvals).

What the entry can do: call `members/list` and `members/show` (administrator, no capability needed). What it cannot: act
on anything (empty ceiling), approve anything (empty approve scope), read the audit log, the config, policy or credentials,
change a member. It is not a member (no member row), so it is not listed. Its community role is `custom:` (no implicit
grants) rather than `member`, so it is not a "member signer" for member-level reads either.

**Assumption:** the provider's own service DID is the one the VTC knows (`[identity] service_did`, note §3.9), so there
is one identity and one secret. Fallback: a separate `[vtc] client_did` with its own key in the provider's secret
store, at the cost of a second setup step.

**Assumption:** `vtc acl add` accepts `--role custom:…` with a custom `--admin-role` (read from `acl_cli.rs`:
`VtcRole::from_str`, `AdminRole::from_str` accept both; `refuse_unassignable` refuses only `application`). Fallback:
`--role member`, which also reaches the reads but makes the entry a "member signer" for member-only reads.

**What the provider learns from it.** The roster, as `MemberResponse`: DIDs, roles, join times, labels and the
`extensions` object, which a community may fill with operational state (the fleet manager's `fleet_index` is the example
in `vtc-client`). That read access is the one real grant, and the open item of §11. The VTC does not audit `members/list`
or `members/show` reads, so the VTC cannot show an operator who polled; the provider logs only counts.

**If the entry is lost.** If the VTC removes, suspends or lets the entry expire, the reads answer `permissionDenied`. The
provider must read that as "I can no longer ask", never as "this person is not a member" (§8).

## 4. `decide`, claims and the gate

```text
decide(did):
  did' = did_scid::identity(did)                         # no fragment, no did:scid src
  r = show(did')                                          # signed, live, bounded by `request_timeout_secs`
    r = notFound                    -> Refuse             # a definite "no"
    r = any other error or timeout  -> Err(Unavailable)   # includes permissionDenied
    r.did != did'                   -> Err(Unavailable)   # the VTC answered about someone else
  role = r.role; if role == "application" or not in admit_roles -> Refuse
  subject_key = continuity.resolve(did', r.joinedAt, r.statusListIndex)?   # §5; store error -> Unavailable
  groups = group_map(role)                                # §4.1
  Admit { groups, subject_key }
```

`decide` is called at every point note §3.7 lists (`gate(Proved)`, `gate(Decided)`, `complete`, `/authorize/resume`, every
use of the provider session, `/token`, `/userinfo`), so a removed member is refused at the next one. There is **no
positive cache** in `decide`: every call is one `members/show`. **Assumption:** that load is fine, because a sign-in
makes a handful of calls and token endpoints are called at app, not page, rate; fallback: `decide_cache_secs` (default 0),
a positive answer reused for at most that many seconds and never past a refresh that no longer lists the DID. Negative
answers are never cached.

### 4.1 Role to `groups`

`groups` is the role's wire string (`member`, `moderator`, `issuer`, `admin`, `custom:editor`), one entry, for clients
configured `groups = true`; nothing else is sent. `[vtc.group_map]` renames or drops (an empty string drops) a role:
`"custom:editor" = "editors"`. `admit_roles` (default: every role but `application`) lets an operator admit only some
roles. Roles are validated against the VTC's charset before use. **Assumption:** the community role is what apps want;
the VTC's separate "groups" feature (`vtc/groups/*`) and administrative roles are not mapped. Fallback: add a second map
from a group name to a claim in a later task.

## 5. Subject continuity

Note §3.6 derives `sub` from a `subject_key`; for the allow list it is the oldest DID of an entry. For a member the
VTC has the continuity but does not expose a member identifier or the old DID. What the code gives: across a rotation the
member row keeps **`joinedAt`** and **`statusListIndex`** (§1), and neither is chosen by the member.

**Ledger.** A keyspace `vtc_subjects` in the provider's own store (plan §1.3), two prefixes:

| Key | Value |
|---|---|
| `c:<continuity id>` | `{ subject_key, dids: [..all DIDs seen, bounded], first_seen }` |
| `d:<did>` | `<continuity id>` |

`continuity id = hex(SHA-256("vti-oidc-provider/vtc-continuity/v1" 0x00 joinedAt 0x00 statusListIndex))`, where
`joinedAt` is the exact RFC 3339 string the VTC returned. The slot is stored only inside the digest. A member with no slot
(`statusListIndex` null: added by hand with `vtc acl add`, not through the join flow) has no continuity id; its id is the
literal `did:<did>` and it has no automatic continuity.

`resolve(did, joinedAt, slot)`:

1. `cid` as above. If `c:<cid>` exists, the person is known: append `did` to `dids` if new, write `d:<did>`, return its
   `subject_key`. This is the rotation case; no poll is needed, because `show` itself carries the two values.
2. Otherwise this is a new continuity. If `d:<did>` already exists and points at a **different** continuity, or `did`
   equals the `subject_key` of a different continuity, the DID has belonged to someone else: **refuse** (`Unavailable`,
   reason `subject_conflict`, logged for the operator). Otherwise create `c:<cid>` with `subject_key = did`.
3. Operator file wins where it speaks (below). It also lifts the refusal in 1 and 2 for one case, "same person": the
   file names this DID, and the key it gives (the oldest `previous_dids` entry, or the DID itself) is the `subject_key`
   of the continuity `d:<did>` points at. That is a member who left and rejoined (see Limits): the new continuity
   inherits the key and `d:<did>` is moved to it. Any other file entry leaves the refusal in place.

The `subject_key` is the first DID the provider saw, so for a member who never rotated, `sub` is a function of their
DID exactly as for the allow list, and a person moved from the allow list to the VTC keeps their `sub`.

**Operator file** `[vtc] continuity_file` (optional): the allow-list entry's shape without admission,

```toml
[[continuity]]
did = "did:webvh:…:alice"          # the DID the VTC knows now
previous_dids = ["did:key:z6Mk…"]  # oldest first; the oldest is the subject_key
```

It admits nobody (a DID in it that the VTC does not list is refused); it only supplies `subject_key` where the ledger has
none or the member has no slot. A file entry that contradicts an existing ledger `subject_key` makes that DID fail
closed (`Unavailable`, `subject_conflict`), never silently rewrites a `sub`. Duplicate DIDs across the file are refused at
load, as in `AllowList`.

**Why not the alternatives.**

- *Read the audit log's `DidRotated`*: exact, but needs `vtc.audit.read`, which exposes every actor and target DID the
  VTC records. Rejected: far more than membership.
- *Diff the list and guess*: loses a rotation made while the provider was down; `show` carrying the digest does not.
- *Always operator-recorded*: what the allow list does. Kept as the fallback because it needs nothing from the VTC.

**Assumption:** `statusListIndex` is set for members admitted through the join flow, is stable across rotation and
renewal (read in `rotate.rs`, `renew.rs`), and a slot is not handed to a different later member. Fallback: the operator
file for every member who rotates, which is the allow list's rule.

**Limits, stated.** A removed member who is re-admitted gets a new slot and join time, so a new continuity (vtc-service
on `origin/main`: the admission ceremony's `create_membership` writes `Member::fresh`, `joined_at` = now, at
`members/mod.rs:228-231` and `ceremony/execute.rs:352-360`, and allocates a new revocation-list slot at
`ceremony/execute.rs:364-365` and `:391`; a tombstone keeps the old `joined_at`, `members/mod.rs:332-337`, but a rejoin
overwrites the row). With the same DID the `d:<did>` row still names the old continuity, so the default is to refuse
(`subject_conflict`): the DID might have changed hands. The operator says "same person" with a `[[continuity]]` entry for
that DID (`did = "<the DID>"`, plus `previous_dids` when the member had rotated before: the oldest is the key); the `sub`
is then the one they had. Without the entry, a member who had rotated gets no way back in under the old key. A lost ledger loses the mapping for
members who rotated; **the ledger is backed up with the subject secret** (plan 4c).

## 6. How a removal is learned

Three sources, none needing a VTC change:

1. `decide` gets `notFound` for a DID: definite.
2. A successful refresh no longer lists a DID that the previous snapshot listed: definite. A DID that moved under the
   same continuity (a rotation) is not "removed": its person is still a member, and the old DID is withdrawn only in the
   sense of §6.1.
3. (Later, optional) a `vtc/admin/events/subscribe` stream on topic `members` over HTTPS triggers an immediate refresh
   on any hint, so removal latency drops from `refresh_secs` to seconds. It needs a `vtc-client` method and a one-hour
   resubscribe; HTTPS only. Not in 6b to 6e.

**Latency.** A removed member is refused at the next `decide` (immediately, since `decide` is live). Their sessions in
apps end when step 5's sweeper next runs after a refresh: at most `refresh_secs` + the sweeper interval. The VTC itself
has already ended their VTC sessions.

### 6.1 The interface addition

Step 5 needs to tell "removed" from "cannot tell". Sending a logout token to every app because the VTC link was down
would turn a network fault, or an attacker who blocks it, into mass logout. So `Admission` gains one **local, defaulted**
method; nothing else in the interface changes:

```rust
pub enum Standing {
    Admitted,
    /// A definite answer from the source: the DID is not admitted now.
    Withdrawn,
    /// The source cannot say (no snapshot yet, snapshot too old, file unreadable). Never acted on.
    Unknown,
}

pub trait Admission: Send + Sync {
    fn known(&self, did: &str) -> bool;
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable>;
    /// Local, no I/O. Used by the back-channel logout sweeper (plan step 5).
    fn standing(&self, did: &str) -> Standing { Standing::Unknown }
}
```

`AllowList::standing`: `Admitted` if listed, `Withdrawn` if the file read and the DID is not in it, `Unknown` while the
file does not parse. `VtcMembers::standing`: `Admitted` if in a fresh snapshot, `Withdrawn` if the snapshot is fresh and
the DID is absent (a rotated-away DID is therefore `Withdrawn`: its credential no longer exists, the person signs in
with the new DID and keeps their `sub`), `Unknown` otherwise. Step 5 sends a logout token only for `Withdrawn`.
**Assumption:** the maintainers accept this one method; fallback: step 5 keeps its own record of "removed" fed by a
`broadcast` channel the provider owns, with the same rule that only definite answers count.

## 7. Transport

`VtcMembers` reaches the VTC as a client, so the repository's rule applies (TSP, then DIDComm, then REST;
`CLAUDE.md`, note §3.12, which until now said the provider makes no inter-component call). `vtc-client` carries all three
and does the session, reply-proof checking and retry (`vta_sdk::client::VtaClient`); the provider writes none of it.

- `[vtc] transport = "auto"` (default) reads the VTC DID's services: `#tsp` then `connect_tsp`, else a mediator then
  `connect_didcomm`, else the HTTPS base then `connect`/`with_key`. A value fixes one. The VTC DID and its HTTPS base
  are configured; the rest is resolved with the provider's own `did_resolver`.
- **Operator warning:** VTC admission over HTTPS (`transport = "https"`, or `auto` falling to HTTPS) does not verify reply proofs in `vtc-client` yet (a separate `vtc-client` security change is coming), so do not use it for a real community until that lands. Use `didcomm` or `tsp`.
- Over TSP or DIDComm the VTC takes the authcrypt sender as the signer, so the sender DID must be the provider's service
  DID (§3), and the key is the service identity key from the secret store.
- `vtc-client` is an in-house crate, so adding it follows the §0.3 rule for crates already in the workspace: from its
  workspace path, with features `tsp` and `didcomm` (which pull the VTA SDK's client and the TDK messaging stack), a row in
  plan §2.2 in the same PR. The features are off by default there and heavy; if the maintainers prefer, `tsp` and
  `didcomm` sit behind provider features and the default build speaks HTTPS only. **Assumption:** all three on, because
  the rule prefers the first two; fallback: HTTPS only until the maintainers decide.
- `vtc-client` has no `show_member`. **Assumption:** a ~25-line method (`task::MEMBERS_SHOW`, payload `{ did }`, decode
  `{ member }` or the `notFound` error) is added to `vtc-client` as its own small PR (6b-0); that is a change to another
  crate and so a stop-and-ask item for the implementer (plan §0.3). Fallback: the provider sends the signed document through
  the client's public `document` surface if one is exposed, else uses `list_members` with a `role` filter only (no live
  show: refresh-bound removal, weaker, not recommended).

## 8. Fail closed

| Situation | `known` | `decide` | `standing` | Ready |
|---|---|---|---|---|
| Before the first successful refresh | false | live `show` still works | `Unknown` | no |
| Snapshot older than `max_age_secs` (VTC unreachable) | false | live `show` | `Unknown` | no |
| `show` answers `notFound` | n/a | `Refuse` | n/a | yes |
| `show` times out, transport error, malformed reply, reply from another signer | n/a | `Unavailable` | n/a | no after N in a row |
| `permissionDenied` (the provider's entry was removed, suspended, expired, or the role definition deleted) | stale until `max_age_secs` | `Unavailable` | `Unknown` after `max_age_secs` | no, and an error log naming the entry |
| Reply's `did` differs from the DID asked about | n/a | `Unavailable` | n/a | |
| Ledger store error, `subject_conflict` | n/a | `Unavailable` for that DID | n/a | store error: no |
| Role not admitted, role `application` | false | `Refuse` | `Withdrawn` | yes |
| A partial list walk | the old snapshot stands | live `show` | old snapshot, until it ages | |

Rules: only the declared `notFound` is "not a member". Every other failure, including a refusal of the provider's own
authority, is `Unavailable`. A request is bounded by `request_timeout_secs` (default 5) and one retry; the refresh by
`refresh_timeout_secs` (default 30). The provider never admits from a stale snapshot, and never from the ledger alone.
No logout token is ever sent for `Unknown` (§6.1).

## 9. Threat model

| Threat | Mitigation |
|---|---|
| The VTC is compromised or lies | It is the community's authority and can admit anyone; stated, not mitigated. The reply's signer and `did` are checked (§8) |
| A network attacker blocks or alters the VTC link | TSP or DIDComm authcrypt, or TLS plus reply proof over HTTPS; blocking makes the provider refuse (fail closed), never admit; no logout storm (§6.1) |
| The provider host is compromised | It can already mint tokens (note §3.11); it additionally reads the roster. The entry can act on and approve nothing, so the VTC is not widened. Rotate the DID in the VTA and delete the entry at the VTC |
| A roster field is hostile (label, extensions) | Never stored, logged or sent as a claim; only the DID, a validated role string and the digest are used |
| A removed member keeps access | `decide` is live at every step; sessions in apps end through step 5 within one refresh and sweep |
| A removed member's DID is given to someone else (re-use of an old DID) | `subject_conflict` refuses a DID that is another continuity's `subject_key` or seen DID (§5), so the new holder cannot inherit the old `sub` |
| Account takeover through subject re-use after rotation | as above; the ledger never rewrites a `subject_key`, the operator file cannot contradict it silently |
| A member forces a rotation to obtain another `sub` | not possible: the VTC keeps `joinedAt` and the slot; the member does not choose them |
| Provider's VTC entry is lost or revoked | all `decide` fail closed, readiness fails, error names the entry (§8) |
| Over-broad VTC role given to the provider | the §3 role is empty; `check --config` cannot see the VTC's entry, so the lab run (6e) and README check by trying a forbidden verb (`audit/verify`) and expecting `permissionDenied` |
| The ledger is lost or copied | losing it changes rotated members' `sub`; it holds DIDs and digests only; backed up with the subject secret |
| Load on the VTC from polling | bounded by `refresh_secs`, single flight, per-request timeouts; the VTC rate limits as for any administrator |
| Logs | DIDs only as references, no roster fields, no digest of a slot |

## 10. Configuration

```toml
[admission]
source = "vtc"                      # "allow_list" (default) or "vtc"; one source per provider

[vtc]
did = "did:webvh:…:community"       # the community's DID
rest_url = "https://vtc.example.org" # optional; the HTTPS base when transport needs it
transport = "auto"                  # "auto" | "tsp" | "didcomm" | "https"
refresh_secs = 60
max_age_secs = 600                  # must be >= 2 * refresh_secs
request_timeout_secs = 5
refresh_timeout_secs = 30
admit_roles = ["member", "moderator", "issuer", "admin"]   # default: all but application; "custom:x" allowed
continuity_file = "/etc/vti-oidc-provider/continuity.toml" # optional
decide_cache_secs = 0               # §4; 0 = ask the VTC every time
[vtc.group_map]
"custom:editor" = "editors"
```

`check --config` adds: `source = "vtc"` requires `[vtc]`; `[admission] allow_file` and `[vtc]` are not both active; the
VTC DID resolves; `max_age_secs >= 2 * refresh_secs`; unknown keys refused. It does not contact the VTC; `check --online`
(6e) does one `members/list` with `limit = 1` and one forbidden verb.

## 11. Open item (cannot be settled by reading code)

**Does the community accept a sidecar that can read the whole roster?** Only the community's administrators can answer,
and it is hard to undo (the roster is read once it is read). Options:

- **A. The empty-ceiling custom role of §3 (recommended).** *For:* no VTC code change, so step 6 is not blocked on VTC
  release timing; the entry can act on nothing and approve nothing; the grant is explicit and revocable at any time.
  *Against:* it still reads labels and `extensions` for every member; the VTC does not audit these reads; the roster
  walk scales with the community.
- **B. A narrow `members/status` read added to the VTC** (DID in, `{ member: bool, role, joinedAt, slot }` out; a
  subscription or a delta-since cursor for changes), with a matching capability. *For:* least data to the provider, an
  audit row per read, no full walk. *Against:* a VTC change and a new Trust Task specification (specification editors,
  release timing), and `known` still needs a local list, so a delta read is also needed. Choose it if A is refused or the
  community is large.
- **C. The operator keeps the allow list in step by hand** (today's plan). *For:* nothing new at the VTC. *Against:*
  defeats the purpose; removal is slow and manual; not acceptable for community use.

Recommendation: **A**, with B as the fallback if the community will not grant the read or a walk becomes too costly. Step
6b proceeds on A; nothing in the provider's code depends on the choice except the client calls behind `MemberSource`.

Everything else in this note is an assumption with a same-tier fallback, listed next.

## 12. Assumptions (collected)

| Assumption | Where | Fallback |
|---|---|---|
| A 60 s refresh is acceptable; a just-joined or just-rotated DID may be refused once | §2 | `refresh_secs = 15` |
| A community has up to a few thousand members | §2 | longer interval; option B of §11 |
| `vtc acl add --role custom:oidc-provider --admin-role oidc-provider-read` reaches both reads | §3 | `--role member` |
| The provider's service DID is its VTC identity | §3 | a separate `[vtc] client_did` |
| `decide` asks the VTC every time | §4 | `decide_cache_secs` |
| The community role is the `groups` source | §4.1 | a second map in a later task |
| `statusListIndex` is set by the join flow, stable across rotation, never reused for another member | §5 | the operator file for rotating members |
| The maintainers accept `Admission::standing` | §6.1 | a provider-owned broadcast of definite removals |
| `tsp` and `didcomm` features of `vtc-client` may be enabled | §7 | HTTPS only until decided |
| A small `show_member` is added to `vtc-client` | §7 | the client's `document` surface, or no live show |

Replaces row "The VTC membership design" of note §6 and the two bullets of note §3.4 that said the narrow-role and polling
points were open: a narrow enough role exists today (§3), and polling is the removal notice (§6).

## 13. Tests

Fake VTC: an in-process `axum` service in `tests/support/fake_vtc.rs` answering `members/list/0.2` (paged, signed cursor
shape) and `members/show/0.1` (including `notFound` and `permissionDenied`) as documents, with scriptable members,
rotations and outages. Names state the behaviour; `vti_ses_021`/`022` ids where they apply.

- Admission: `a_listed_member_signs_in`, `an_unlisted_did_is_refused_at_every_step_of_3_7`,
  `vti_ses_021_a_member_removed_at_the_vtc_gets_no_further_code_token_or_userinfo`,
  `an_application_role_is_refused`, `a_role_outside_admit_roles_is_refused`, `groups_are_the_role_through_the_map`,
  `a_roster_label_or_extension_never_reaches_a_claim_or_a_log`.
- Cache: `known_is_false_before_the_first_refresh`, `known_is_false_when_the_snapshot_is_older_than_max_age`,
  `a_partial_walk_leaves_the_old_snapshot`, `a_removed_member_leaves_the_snapshot_at_the_next_refresh`,
  `a_new_member_is_known_after_a_refresh_not_before`, `refresh_follows_every_cursor_page`.
- Fail closed: `not_found_refuses`, `a_timeout_is_unavailable`, `permission_denied_is_unavailable_not_refusal`,
  `a_reply_about_another_did_is_unavailable`, `unreachable_vtc_refuses_every_sign_in_and_is_not_ready`,
  `an_unknown_standing_never_sends_a_logout_token` (with step 5), `a_malformed_reply_is_unavailable`.
- Continuity: `a_rotation_keeps_the_sub_with_no_operator_step` (the fake VTC moves the row, keeps `joinedAt` and slot),
  `a_rotation_is_followed_while_the_provider_was_down`, `a_member_without_a_slot_gets_a_new_sub_on_rotation`,
  `the_operator_file_supplies_the_subject_key_for_a_member_without_a_slot`,
  `a_file_entry_contradicting_the_ledger_fails_closed`, `a_did_that_is_another_members_old_did_is_refused`,
  `a_member_moved_from_the_allow_list_keeps_their_sub`, `the_ledger_stores_no_slot_in_clear`.
- Standing: `a_rotated_away_did_is_withdrawn`, `an_old_snapshot_is_unknown`, `the_allow_list_standing_matches`.
- Config: `config_refuses_both_admission_sources`, `config_requires_max_age_at_least_twice_refresh`,
  `config_refuses_unknown_vtc_keys`.
- Transport: `auto_prefers_tsp_then_didcomm_then_https` (selection logic over a stubbed DID document).
- Lab (6e, a real VTC, no PR): the entry of §3 reads `members/list` and `members/show`; `audit/verify` and a member write
  are `permissionDenied`; a rotation through `members/rotate` keeps the `sub`; a removal ends the next sign-in and, with
  step 5, sends a logout token to a fake app; stopping the VTC refuses sign-ins and sends no logout token.

## 14. Implementation tasks (6b onward)

Each is one PR unless marked; order is dependency order. Rules of plan §0 apply. Step 5 (back-channel logout) is
independent of 6 except for task 6c's `standing` use.

- **6b-0 (PR, `vtc-client`):** `VtcClient::show_member(did) -> Result<Option<MemberRecord>, VtcError>` (`None` on
  `vtc/members/show:notFound`, every other error is `Err`), through the same `document` path as `list_members`, with a
  test next to the existing ones in `vtc-client/src/send.rs`. Stop-and-ask: a change to another crate.
- **6b (PR):** `admission.rs`: `Standing` and the defaulted `Admission::standing`, `AllowList::standing`, tests
  `the_allow_list_standing_matches`. `config.rs`: `[admission] source`, `[vtc]` (§10), checks. Plan §2.2 row for
  `vtc-client`.
- **6c (PR):** `src/vtc/` `MemberSource` (the trait the fake implements: `list_page`, `show`), the `vtc-client` adapter
  with transport selection, `MemberCache` and the refresh task, `VtcMembers { known, decide, standing }` with §4 and §8,
  group map. Tests: admission, cache, fail-closed, transport, standing groups of §13; the fake VTC.
- **6d (PR):** the ledger and continuity (§5): `store.rs` keyspace `vtc_subjects`, `continuity.rs`, operator file, tests of
  the continuity group; `subject.rs` takes `subject_key` unchanged. `/readyz` includes the cache and ledger.
- **6e (no PR, results in 6d's body):** `check --online`; the lab run of §13 against a real VTC and the entry of §3.
- **6f (PR, docs):** crate README sections: define the role and add the entry (§3), what the provider can read, the
  migration from an allow list (continuity file), backup of `vtc_subjects`, removal latency, "VTC down" behaviour. Plan's
  `Status:` line. Note §3.4 and §6 updated to point here.
- **Step 5 uses `standing`:** its sweeper (5b) sends a logout token for `Withdrawn` only and re-checks after each refresh.
- **Later, optional (own PR):** the `members` events stream as a refresh trigger (§6, item 3), after `vtc-client` gains a
  subscribe method.

Acceptance (plan step 6): a member signs in; a non-member and a removed member are refused at every step of note §3.7; an
unreachable VTC refuses and sends no logout token; a rotated member keeps their `sub`; step 5 sends a logout token for a
removed member.

## 14.1 Lab results (task 6e, recorded 2026-12-19)

What was run, what was not. Nothing here is claimed beyond that.

**Run.** `vtc-service/tests/it/oidc_provider_entry.rs` drives the **real `vtc-service` router** in process (`MockVtc`,
HTTPS, the real `vtc-client`) with the entry of §3: the custom role `oidc-provider-read` stored with an empty ceiling, and
an ACL entry holding it. Result: `members/list` is answered, `members/show` for an unknown DID is answered with the
declared `notFound` (so `show_member` returns `None`), `audit/verify` and `members/admit` (a member write) are both
refused `permissionDenied`. The entry is written with `store_acl_entry`, which is what `vtc acl add` stores; the
`vtc acl add` command line itself was not run.

**Run against a scripted fake VTC only** (`vti-oidc-provider/tests/vtc.rs`, `src/vtc/tests.rs`): paging, `notFound`,
`permissionDenied` as unavailable, an outage refusing every sign-in and reporting not ready without withdrawing anyone,
removal refused at the next `decide`, a rotation (the fake moves the row, keeping join time and slot) keeping the `sub`,
and `check --online` (`ClientSource::check_online`).

**Not run: a real VTC in containers.** The pinned images (`vtc`, `vta`, `mediator`) are on this machine, but a VTC needs a
VTA grant, a mediator and provisioned DIDs for its setup (`openvti-starter/vtc-entrypoint.sh`), and the provider's DID must
then be resolvable by it; that is the 1e lab kit's job and was not duplicated here. So these were **not run** against a real
VTC: `vtc acl add --role custom:oidc-provider --admin-role oidc-provider-read` end to end; a rotation through
`members/rotate` keeping the `sub` (the continuity is proved against the fake, and the VTC's rotation keeping `joinedAt`
and the slot is read in `rotate.rs`, assumption of §5); a removal ending the next sign-in and (with step 5) sending a logout
token to a fake app; stopping the VTC refusing sign-ins; `check --online` against a real VTC and its DID resolution;
transport selection `auto_prefers_tsp_then_didcomm_then_https` over a stubbed DID document (only the configured-transport
mapping is tested).

## 15. References

`vtc-service/src/members/ops/read.rs` (`list_members_inner`, `show_member`, `acl_row`), `trust_tasks/community_tasks.rs`
(`handle_members_list`, `handle_members_show`, `admin_with`), `trust_tasks/mod.rs` (`admin_signer`, `resolve_admin_actor`),
`acl/storage.rs` (`auth_role_for`), `acl/actor.rs`, `acl/capability.rs` (`AdminRole`, `approve_ceiling`),
`acl/roles.rs`, `trust_tasks/role_tasks.rs`, `acl_cli.rs`, `members/ops/rotate.rs`, `members/ops/credentials.rs`,
`admin_events/mod.rs`; `vtc-client/src/lib.rs`; `vti-specs-vtc/trust-tasks/vtc/roles/define/0.1.bundle.json`;
[`vtc-admin-roles.md`](vtc-admin-roles.md).
