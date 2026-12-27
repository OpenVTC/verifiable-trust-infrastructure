# One rule, every door: classify once, refuse the unclassified

**Status:** proposal; rule 1 is built (`operations::signing_classification`), rules 2, 3 and 5 are partly built or planned (see the table below). Origin: a review of the security findings of December
2026, in the VTA and in the DID hosting service, which were nearly all one
kind of bug.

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
| **A gate that asks about the caller, not about what the caller named** | FTL-29904: a context check that let the caller choose the derivation path ([key-custody.md](key-custody.md)). |
| **A door added after the rule** | A new signing operation, transport or reload path that never learned an existing rule applied to it. |

Each of these passes review when the change is read alone. They are visible
only when someone asks "where else is this class handled?", which is the
question a reviewer is worst placed to answer and a test is best placed to.

## Five rules

### 1. Classify once, at the definition, and refuse what is unclassified

Every member of a security-relevant class gets **exactly one** classification,
in **one** table, next to where the class is defined. Every door reads that
table; no door keeps a list of its own. An item that is not in the table is
**refused**, not allowed.

- **Document types a key may sign.** One registry classifies every Trust Task
  type a VTA-held key can be asked to sign:
  - `Free`: any holder of the signing capability over the key may sign it.
  - `UserVerified`: only through `vault/sign-trust-task`, with item 7a user
    verification.
  - `MemberOnly`: only through `vault/sign-trust-task`, never through a
    `keys/sign-*` or `derive-and-sign*` operation.

  The approval gate in the vault and the refusal in every generic signing
  operation are derived from that one registry, so they cannot drift.
  Classification is by slug, across every version and fragment, so a new
  version of a gated task is gated the day it is pinned.
- **Trust Tasks for retry.** `vta_sdk::retry_safety` already works this way.
- **Keyspaces for backup.** `vta_keyspaces` (`BACKED_UP` /
  `EXCLUDED_FROM_BACKUP`) already works this way.

The test that makes this hold is a census over the source of truth. For signing,
that is every pinned Type URI (`vti_specs::schema_index`). The census fails CI
when an item is unclassified, so a new approval-bearing task cannot be signable
by default: its author is made to decide. For signing it asks for a row only
for an *approval-shaped* pinned slug (an approval verb as its last segment, a
`decision` or `evidence` payload member, or an approval document to
`vta_sdk`'s proof-purpose rule); a pinned slug that is not approval-shaped is
`Free` without a row, and a registry slug the build does not pin is refused at
run time. A row for each of the ~1,000 pinned slugs would bury the dozen that
matter.

### 2. Make the dangerous output unconstructable without the check

Where a value is only safe after a check, the check returns a type, and the
value can only be built from that type. This is the
[typestate discipline](../../CLAUDE.md) the workspace already applies to
verified wire forms (`VerifiedBootstrapRequest`,
`VerifiedAuthorizationCredential`). It applies equally to *producing* a
security-relevant artefact:

- An approval-bearing document (a consent decision, a step-up approval, a
  sign-in grant) is signed by a function that takes a `UserVerified` proof
  value. Only the user-verification flow constructs one. A new signing door
  that forgets the check does not compile.
- A decryption key is handed out as a `KeyFor<Decrypt>`, constructed only by
  the key-state gate (rule 3).

Prefer this to rule 1 where the set of producers is small and in one crate.
Use rule 1 where the class is open-ended (every Trust Task type) or crosses
crates.

### 3. One gate per resource, asked for a purpose, deciding from its lifecycle

Code never fetches a secret, a key or a record and then decides whether it may
use it. It asks one gate for the resource *for a purpose*, and the gate alone
decides, from the resource's lifecycle state.

For keys, the purposes are `sign`, `decrypt` and `decrypt-during-hold`, and the
states are those of [the key-change lifecycle](did-key-change-lifecycle.md):

| State | sign | decrypt | decrypt-during-hold |
|---|---|---|---|
| staged | no | yes | — |
| active | yes | yes | yes |
| retiring, before `holdUntil`, holder of record only | no | no | yes |
| retired | no | no | no |
| **revoked** | **no** | **no** | **no**, ever, at every door |

Two properties make the gate sound:

- **Monotonic memory.** Revocation is recorded in a persisted set that only
  grows, and the gate consults it together with the current document and, where
  the log is held, the full log history. A revocation seen once is never
  forgotten because a later document stopped mentioning the key.
- **Deletion, not only refusal.** When the gate learns a key is revoked, the
  key's secret is removed from the secret store, not merely skipped in memory,
  so no later path (a restart, a different service, a backup) can load it.

In the VTA this gate is `operations::key_custody` together with the
own-secret resolver (`own_identity.rs`'s gated resolver), and the census
`own_secret_census` / `key_custody_census` pins every bypass. A service that
holds keys of its own (the DID hosting service, the witness, the voting
service) should take the same gate from a shared crate rather than reimplement
it: the decision table above is method- and service-neutral.

### 4. Absent, unknown or unreadable means refuse

Every security-relevant decision is written so that its default branch
refuses:

- an unclassified type (rule 1);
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
  without a decision, every `keys/sign-*` and `derive-and-sign*` operation,
  over each transport.

The door list is itself pinned: a census that finds a new operation of the
relevant shape (a new handler taking a key id, a new reload path) fails until it
is added to the rule's door list. Name each test after the requirement it holds
(`vti_key_089_…`), so coverage can be read off the specification.

## Where each rule lives

| Rule | VTA | DID hosting service |
|---|---|---|
| 1. Signing registry | `vta-service` `operations::signing_classification` (`REGISTRY`, `general_signer_refusal`), read by `operations::keys::sign` (`sign_document`, `derive_and_sign_document`) and the vault's user-verification check (`operations::vault::sign_trust_task`); census over `vti_specs::schema_index` (`every_approval_shaped_pinned_type_is_classified`) | n/a |
| 2. Typestate | planned: `UserVerified` from the vault's user-verification flow; `KeyFor<P>` from the key gate | planned: `KeyFor<P>` from the shared gate |
| 3. Key gate | `operations::key_custody` + the own-secret resolver; planned: a persisted revoked set beside the identity's key records | planned: the same decision table, from a shared crate, with a persisted revoked set in the identity store |
| 4. Fail closed | review checklist item; existing `schema_index` census | review checklist item |
| 5. Every door | partly built: the signing-door census and `decryption_hold_census` under `vta-service/tests/it/`; a census per remaining rule is planned | planned: one test per rule in `did-hosting-common` |

## Order of work

1. The signing registry and its census (rule 1), with the generic signing
   operations and the vault deriving from it. Smallest change, largest class
   closed.
2. The persisted, monotonic revoked set and the purpose-asking key gate
   (rule 3), first in the DID hosting service, where the reviews found the
   copies, then shared with the VTA's resolver.
3. `UserVerified` and `KeyFor<P>` (rule 2), once the registry and gate exist
   to produce them.
4. A door census per rule (rule 5), added as each rule's test is written.

## What this does not do

It does not replace review, and it does not decide policy. Whether an
application entry should be able to sign in as a DID that holds more authority
than the entry does is a question about the authority model (VTI-ACL-*), not
about where checks live. These rules make sure that once the answer is decided,
it holds at every door.
