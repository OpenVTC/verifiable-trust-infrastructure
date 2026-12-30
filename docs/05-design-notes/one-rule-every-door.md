# One rule, every door: classify once, refuse the unclassified

**Status:** design agreed; the maintainers' [decisions of 2026-12-26](#decisions-2026-12-26)
are recorded below. The signing registry and several door censuses are built;
the shared key gate is not (see [Where each rule lives](#where-each-rule-lives)).
Origin: a review of the security findings of December 2026, in the VTA and in
the DID hosting service, which were nearly all one kind of bug.

Most of the authorization and key-lifecycle defects found this year were not
new mistakes. Each was a rule the code already enforced, enforced at some doors
and not at others, with nothing to notice when a door was added or a rule grew.
This note names that pattern, states five design rules that remove it, and
says where each lives in this workspace.

It sits beside [Key custody](key-custody.md), which is the first instance of
these rules (one chokepoint, a census pinning every call site), and generalises
it from "who may reach the seed" to "who may use a key for what, and which
documents a key may sign".

## The pattern

A security rule is a statement about a class of things: *a revoked key never
decrypts*; *a document carrying a person's approval is signed only after that
person verified*; *an empty context list means unrestricted only for an admin*.
The defects come from implementing the rule as a check at each place the class
is used, rather than once, where the class is defined.

| Symptom | Example |
|---|---|
| **Two lists that must agree, kept by hand** | Two modules each listing which document types need the member's approval; one is extended, the other is not. |
| **The same check copied into N paths, present in N − k** | A key the DID log marks `revoked` refused at boot and import, but still held over on live reload, and loaded at boot by a service that reads its document from the network rather than its own log (affinidi-webvh-service #561, reviews 4 and 5). |
| **A rule read from the current state only** | Revocation read from the current DID document, so a key revoked in entry N and dropped in entry N+1 is no longer known to be revoked. |
| **An absent value read permissively** | An empty `allowed_contexts` read as unrestricted for a role it does not unrestrict (#746, #769, #770). |
| **A gate that asks about the caller, not about what the caller named** | Found beside FTL-29904: a context check that let the caller choose the derivation path ([key-custody.md](key-custody.md)). |
| **A door added after the rule** | A new signing operation, transport or reload path that never learned an existing rule applied to it. |

Each of these passes review when the change is read alone. They are visible
only when someone asks "where else is this class handled?", which is the
question a reviewer is worst placed to answer and a test is best placed to.

## Five rules

### 1. Classify once, at the definition, and refuse what is unclassified

Every member of a security-relevant class gets **exactly one** classification,
in **one** table, next to where the class is defined. Every door reads that
table; no door keeps a list of its own. An item that is not in the table is
**refused**, unless this note says otherwise and a test stands in for the refusal.

- **Document types a key may sign.** One registry classifies the Trust Task
  types a VTA-held key can be asked to sign:
  - `Free`: any holder of the signing capability over the key may sign it.
  - `UserVerified`: only through `vault/sign-trust-task`, with item 7a user
    verification of exactly that document. Declining needs none.
  - `MemberOnly`: never through a general signing door. A wallet sign-in type
    is signed in the vault, under its sign-in gate. An own-device type is not
    signed by the VTA at all: the member signs it on their own device.

  The vault's gate and the refusal in the document-signing doors
  (`keys/sign-document`, `keys/derive-and-sign-document`, `rooms/keys/act`,
  `rooms/keys/seal`) read that one registry, so they cannot drift.
  Classification is by slug, across every version and fragment, so a new
  version of a gated task is gated the day it is pinned.

  Operations that do not take a typed document cannot read the registry. The
  signing-door census lists each with its reason: `keys/sign` frames the bytes
  under its own signing domain, `keys/sign-jws` makes only a JWS, and
  `keys/derive-and-sign` is super-admin only and confined to the
  delegated-identity subtree (decision 3).
- **Trust Tasks for retry.** `vta_sdk::retry_safety`: a census requires a row
  for every task.
- **Keyspaces for backup.** `vta_keyspaces` (`BACKED_UP` /
  `EXCLUDED_FROM_BACKUP`): a census requires every keyspace in one of the two.

The test that makes this hold is a census over the source of truth. For signing,
that is every pinned Type URI (`vti_specs::schema_index`). At run time:

- a registry slug the build does not pin is refused;
- a pinned slug with no row is allowed (decision 2);
- a document that is not a registry Trust Task (a credential, a private
  registry's type) is outside the classification, except that a gated slug is
  refused under any authority.

Two censuses hold it. One requires a row for every *approval-shaped* pinned slug:
an approval verb in its last segment, a `decision` or `evidence` payload member,
or an approval document to `vta_sdk`'s proof-purpose rule. Recognising approvals
by shape is a heuristic, so the other (decision 2) requires a decision for every
newly pinned type, whatever its shape: a gated row, or a line with a reason in
`signing_decisions.txt`. That one counts versions, because a new version's
payload can become an approval. Only a gated row covers a slug's later versions.

### 2. Make the dangerous output unconstructable without the check

Where a value is only safe after a check, the check returns a type, and the
value can only be built from that type. This is the
[typestate discipline](../../CLAUDE.md) the workspace already applies to
verified wire forms (`VerifiedBootstrapRequest`,
`VerifiedAuthorizationCredential`). It applies equally to *producing* a
security-relevant artefact:

- An approval is signed on a `VerifiedUserVerification`, which only item 7a's
  `verify` constructs and which is bound to the digest of exactly one document.
  This is built in the vault's signer. The signer also takes the "no user
  verification" case, for a document that declines, and checks it at run time.
- A decryption key is handed out as a `KeyFor<Decrypt>`, constructed only by
  the key-state gate (rule 3). This is planned.

Prefer this to rule 1 where the set of producers is small and in one crate.
Use rule 1 where the class is open-ended (every Trust Task type) or crosses
crates.

### 3. One gate per resource, asked for a purpose, deciding from its lifecycle

Code never fetches a secret, a key or a record and then decides whether it may
use it. It asks one gate for the resource *for a purpose*, and the gate alone
decides, from the resource's lifecycle state.

For keys, the states are those of the published conventions
(`vta/dids/_shared` §8 and §10; VTI-KEY-236), and the answer depends on the
key's role. A signing key (`operational`, `attestation`, `update`) signs only
while `active` and never decrypts. A `messaging` key never signs:

| `messaging` key state | Encrypt or send with it | Decrypt with it |
|---|---|---|
| staged (published, before the switch) | no | yes |
| active | yes | yes |
| retiring, still in the document | no | yes, by whoever holds it (the VTA or the holder of record) |
| retiring, removed from the document, before `holdUntil` | no | the holder of record only; the key owner may release it to that holder and do nothing else with it |
| retired | no | no |
| **revoked** | **no** | **no**, ever, at every door; it has no hold |

A key a holder of record does not hold is retired when its removal is published.

Three properties make the gate sound:

- **Monotonic memory.** A verified revocation is recorded in a persisted set
  that only grows, and the gate consults it together with the current document and, where
  the log is held, the full log history. A revocation seen once is never
  forgotten because a later document stopped mentioning the key. A backup
  carries the set, and a restore adds to it and removes nothing.
- **Compared by key material, not by id.** An id can be kept while its key
  changes, and one key can be listed under two ids (#3524).
- **Deletion only on verified evidence or the owner's instruction** (decision 1).
  A key its DID's unverified document marks revoked is suspended: refused at
  once for every use, recorded apart from the revoked set, and lifted only by an
  operator. Deleting a seed-derived key removes copies, not the key, so its
  record and derivation path are also marked unusable for good, as VTI-KEY-125
  requires for a retired `attestation` key.

In the VTA this gate is `operations::key_custody` together with the
own-secret resolver (`own_identity.rs`'s gated resolver); `own_secret_census`
and `key_custody_census` pin every bypass. In the DID hosting service it is
`did_hosting_common::server::revocation`, whose `revocation_door_census` pins
every function that reads a held key. Decision 4 makes them one crate.

### 4. Absent, unknown or unreadable means refuse

Every security-relevant decision is written so that its default branch
refuses:

- a registry type the build does not pin (rule 1);
- an unknown lifecycle state, or a log that cannot be read to check one;
- a missing scope field (R3.3: absence is the most restrictive reading);
- a `None` from `schema_index`, which means "not pinned", never "nothing to
  check";
- a resolver that times out, which fails the operation, while a resolver that
  answers "not released" skips the key.

Write the match so the permissive arm is the one that has to be spelled out.
A review then checks the justification for each opening instead of hunting for
each gap.

### 5. Test every rule at every door

For each rule, keep one test that enumerates the doors and asserts the rule at
each:

- *A revoked key never decrypts*: boot (own log and network document), live
  reload (including a reload that sees only a later entry), import, the
  held-over load, a restart after revocation within the grace period, each
  transport's listener.
- *An approval is signed only with user verification*: `vault/sign-trust-task`
  without a decision, and every door that signs a caller's document, over each
  transport.

The door list is itself pinned: a census that finds a new operation of the
relevant shape (a new handler taking a key id, a new reload path) fails until it
is added to the rule's door list. Name each test after the requirement it holds
(`vti_key_089_…`), so coverage can be read off the specification.

## Where each rule lives

| Rule | VTA | DID hosting service |
|---|---|---|
| 1. Signing registry | built: `vta-service` `operations::signing_classification`, read by every document-signing door; `every_approval_shaped_pinned_type_is_classified`; `operations::signing_decision_census`, a decision for each newly pinned type | n/a |
| 2. Typestate | built: `VerifiedUserVerification` in the vault's signer. Planned: `KeyFor<P>` | planned: `KeyFor<P>` from the shared gate |
| 3. Key gate | built: `operations::key_custody`, the own-secret resolver, and backed-up tombstones for the path or material of deleted keys. Planned: the shared crate | built: `server::revocation` (persisted set, deletion, union on restore). Planned: deletion only on verified evidence, then the shared crate |
| 4. Fail closed | review checklist item; existing `schema_index` census | review checklist item; an unreadable set or log is an error |
| 5. Every door | built: `operations::signing_door_census`; `decryption_hold_census`, `own_secret_census` and `key_custody_census` under `vta-service/tests/it/`. Planned: the remaining rules | built: `did-hosting-common/tests/revocation_door_census.rs` |

## Decisions (2026-12-26)

1. **A key is permanently deleted only on verified evidence, or on its owner's
   authenticated instruction. Otherwise it is suspended and an alert raised.**
   Verified evidence is the DID's own history, validated (a did:webvh log). A plain did:web document has
   no history and no signature, so it can suspend a key but not delete one.
   Reason: refusing a key at once is safe and can be undone; deletion cannot, and
   a false report must not destroy a service's identity.
2. **A pinned task type with no row stays allowed at run time, and CI requires a
   decision for each newly pinned type.** Types pinned before the check exists
   are recorded as a baseline.
   Built: `operations::signing_decision_census`. The baseline is frozen by digest,
   so it can only shrink.
   Reason: refusing them would break ordinary signing or need about 1,000 rows
   at once; deciding at pin time costs one line and does not depend on an
   approval looking like one.
3. **`keys/derive-and-sign`, which signs the caller's bytes as given, is accepted
   and documented now, and retired for document signing later.**
   Reason: it is limited to super-admins and to the delegated-identity subtree,
   and has callers. Documents belong in `keys/derive-and-sign-document`, which
   reads the registry.
4. **The key check is one shared crate, starting from the hosting service's
   module.**
   Reason: that module already has the persisted set, the deletion and the
   census, and separate copies are the pattern this note exists to remove.
5. **A signing capability must not also allow signing in as the DID that owns the
   key. Signing in needs a separate capability, specified first.**
   Reason: a delegate trusted to sign documents has not been trusted to act as
   the DID everywhere. GHSA-78hq-cmhh-4jh9 records that the capability allows
   this today; until it changes, follow the advisory's workaround.

## Order of work

Done: the signing registry and its doors' census; the hosting service's persisted
revoked set and door census; the CI decision for each newly pinned type
(decision 2).

1. **Hosting service: suspend instead of delete** on an unverified document
   (decision 1). No spec change.
2. **CI decision for each newly pinned type** (decision 2). Done. No spec change.
3. **Separate sign-in capability** (decision 5). **Spec first**: the VTI
   specification and the Trust Tasks capability registry, with a migration for
   existing grants; then the VTA.
4. **Shared key-gate crate** (decision 4), from the hosting module, with the
   state table above and comparison by material; adopted by the hosting service,
   then the VTA (closing #3524), then other services that hold keys. The VTA's
   custody gate today refuses a staged or retiring key for every use except
   release to its holder of record, so adopting the table changes it. No spec
   change.
5. **`KeyFor<P>`** (rule 2), from the shared gate. No spec change.
6. **A door census for each remaining rule** (rule 5). No spec change.
7. **Retire `keys/derive-and-sign` for document signing** (decision 3), once its
   callers have moved. **Spec first**: the published `keys/derive-and-sign` task.

## What this does not do

It does not replace review, and it does not define the sign-in capability of
decision 5: its name, its default grants and its migration are for the
specification (VTI-ACL-*). These rules make sure that once the answer is
written, it holds at every door.
