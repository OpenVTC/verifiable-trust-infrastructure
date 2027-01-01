# Key custody: who may reach the seed, and through which door

**Status:** implemented (VTA). Origin: FTL-29904 and the holes found beside it.

Every key the VTA holds is a pure function of the master seed and a BIP-32
derivation path. So **choosing a path is holding a key**. An authorization
check that asks "may this caller use a key in context X?" is worthless if the
caller also chose which key the record for context X names. This note records
the rules, the code that enforces them, and why each exists.

The rules themselves, stated for implementers, are the module documentation of
[`vta_keys::custody`](../../vta-keys/src/custody.rs). This note is the "why".

## What was wrong

FTL-29904 reported that a context-scoped admin (`role: admin` with a non-empty
context list) could list and rotate the instance-wide seed. Reviewing it turned
up four holes, all instances of one mistake: **a gate that asked about the
caller's role or context, never about the path or key the caller named.**

| # | Surface | What a context-scoped caller could do | Severity |
|---|---|---|---|
| 1 | `keys/seeds` list/rotate (REST, Trust Task **and** DIDComm) | Read the rotation history; rotate the whole instance's seed | High |
| 2 | `keys/create` with `derivationPath` | Derive **any** key (another tenant's, the VTA's own `did:webvh` update key), record it under its own context, then export it via `keys/export-secret`, whose scope check read the context the caller had just chosen | Critical |
| 3 | `keys/derive-and-sign`, `keys/derive-and-sign-document` | Sign as any path, including the VTA's update key (a new DID log entry) | Critical |
| 4 | `vault/proxy-login`, `vault/sign-trust-task` | Store a `did-self-issued` entry naming `{vta_did}#key-0` as its `signingKeyId`. The loader used `InternalAuthority` (no ACL) and signed as the VTA. Reachable with `VaultWrite` + `SignTrustTask`, which `initiator` holds | Critical |

The TEE deployment was spared #1's rotation only by a storage property: the KMS
seed store refuses a rotation (409), and that refusal came *after*
authorization had passed. #2–#4 were not blocked by anything.

## The rules

1. **Seed state is instance-wide.** Listing and rotating need unrestricted act
   authority (VTI-ACL-022). The specification assigns seed administration to no
   narrower authority, and where it is silent a node refuses (VTI-ACL-092).
2. **Root derivation material never leaves** except through backup
   (VTI-VTA-001, VTI-KEY-033). No door returns seed bytes or a BIP-32 root.
3. **A context's key is derived from that context's base and from no other**
   (VTI-KEY-030, VTI-KEY-032). A path belongs to the context with the *deepest*
   base strictly above it, because children nest under their parent
   (VTI-CTX-022).
4. **Only a super-admin chooses a path**, and a chosen path must still satisfy
   rule 3. Authority to choose is not authority to mislabel.
5. **`m/26'/9'` is the sign-only delegated-identity subtree.**
   `derive-and-sign*` may derive there and nowhere else; no key record may be
   created there.
6. **Checked at use, not only at creation.** A record that breaks rule 3
   (planted before the fix, or restored from a backup) is refused whenever it
   is derived, so it is inert.
7. **A key named by a context-scoped resource must be in that resource's
   subtree.** Loading "internally" is safe only when the VTA fixed the key id
   (`{vta_did}#key-0`). An id that came from stored caller data is held to the
   resource's context.
8. **The instance-secret subtree `m/26'/10'` is reserved** for the VTA's own
   instance secrets: no key record there, and no delegated signature.
9. **An existing key is recorded again only in the context that owns it.** A
   key named for a new record (a new `did:webvh`'s `signingKeyId` /
   `kaKeyId`) must have its record in the target context and a path that
   context owns by rule 3. A caller reaching two contexts could otherwise copy
   one's key into the other, under the other's holders. Rule 6 does not catch
   a child's path recorded in its parent (it is inside the parent's base), so a
   release applies this owner test to every derived record it exports.
   Ownership is evaluated against the contexts that exist at the time of the
   check, read whole (`key_custody::list_custody_contexts`, over
   `contexts::list_contexts_strict`): an unreadable context row refuses the
   check, audited, rather than being skipped, because a skipped child would
   hand its paths to its parent. A release of many keys reads them once.
10. **No path is handed out twice, over a restore too.** A restore puts the
    counters back, so it draws a random branch, and new paths are
    `{base}/{branch}'/{n}'` (`vti_common::store::branch`). A branch is an index
    from 2^30 on and a counter stops below that, so the two never meet. Go
    through `paths::allocate_path` and `contexts::allocate_context_index`; a
    plan pins the base in force with the counter (`paths::peek_pin`). Once a
    branch is in force, a chosen path (rule 4) from before it is refused unless
    a record has it.

Every refusal is audited (`key.custody_violation`,
`authority.instance_required`, outcome `denied`, reason in `detail`;
VTI-AUD-003) and logged at `error!` with `security_alert = true`. Delegated
signatures are audited with the path and a SHA-256 of what was signed
(VTI-VTA-006), for every transport, not only Trust Tasks.

## Where it is enforced

| Door | Code | Rules |
|---|---|---|
| Pure checks + `RecordKey` (holds the root privately; derives only at the record's own path) | `vta-keys/src/custody.rs` | 3–9 |
| Instance authority, per-record derivation, explicit paths, delegated identities, referenced keys, a key's own context, boot scan, all audited | `vta-service/src/operations/key_custody.rs` | 1, 3–7, 9 |
| Seed list/rotate gate (in the operation, shared by all three transports) | `operations/seeds.rs` | 1 |
| Every network-reachable derivation of a stored record (`get_key_secret`, `get_key_secret_internal`, `sign_payload`, holder keys, `did:webvh` key load) | `key_custody::derive_record_key` | 6 |
| A caller-named key for a new `did:webvh`, and every release (`keys/export-secret`, `vta/contexts/secrets`) | `key_custody::require_key_of_context` | 9 |
| Vault signing loaders + `vault/upsert` | `operations/vault/mod.rs`, `trust_tasks/vault.rs` | 7 |
| Boot-time scan (reports, never revokes) | `server.rs` → `key_custody::scan_key_custody` | 3 |
| Raw-access census | `vta-service/tests/it/key_custody_census.rs` | all |

**Gates live in operations, not transports.** The seed gate was an axum
extractor on REST, a role check on Trust Tasks and `Gate::Admin` on DIDComm:
three copies, all asking the wrong question, and none auditing a refusal. Now
each transport hands the authenticated claims to the operation, and the
operation decides and audits once.

## Rules for new code

- Never load the seed, build a BIP-32 root, or derive in network-reachable code
  except through `key_custody`. If no door fits, add one there. The census will
  otherwise fail and ask you to justify the raw call.
- Never accept a derivation path from a caller except through
  `authorize_explicit_key_path` (a record) or `derive_delegated_identity`
  (sign-only).
- Never pass a caller-influenced key id to `get_key_secret_internal` without
  `require_referenced_key_in_scope` first.
- Never compare derivation paths as strings: `m/26'/2'/1'` is a string prefix
  of `m/26'/2'/10'/0'`, which belongs to another context. Use
  `custody::is_strictly_within`.
- A role check (`require_admin`, `AdminAuth`, `Gate::Admin`) never answers a
  scope question. See also `acl-scope-semantics.md`.

## Key purposes (VTI-KEY-021)

Custody answers *who may reach* a key; it does not say *what the key is for*.
VTI-KEY-021 — "A key authorized for one purpose MUST NOT be used for another"
— needs the second answer, and the record had no place for it: "an Ed25519 key
in this context" was read as "may be an administrator's credential", so a DID's
own verification-method key could become an admin `did:key` (#3198).

Every key record now carries a **purpose the VTA sets on the path that creates
it** (`vta_sdk::keys::KeyPurpose`, rules in `vta_keys::purpose`):

| Purpose | Written by |
|---|---|
| `didVerificationMethod` | every DID mint and update: `did:webvh` (setup, TEE autogen, `vta/webvh/dids/create`, templates, added slots, rotation), `did:webs` (create, role keys, the committed next key), level-2 role keys other than `update`, the sealed-transfer key |
| `didUpdate` | `did:webvh` pre-rotation keys, the `did:webs` next key, a level-2 `update` key and its committed successor |
| `adminCredential` | provision-integration's admin mint, `vta create-did-key --admin` |
| `didKeyIdentity` | provision-integration's integration `did:key`, `vta create-did-key` without `--admin` |
| `freeStanding` | `keys/create`, `keys/import` |

A caller never chooses it. It is **storage only**: the shared `keys/_shared`
`KeyRecord` has no such member (`additionalProperties: false`), so
`wire_record` strips it as it strips `owner_handle`, and it survives a
`keys/rename` (the record moves whole).

Records written before purposes existed are backfilled at boot
(`backfill_purposes`) from the id the VTA stored them under: a DID URL other
than a `did:key`'s own is a key of that DID — sound because `keys/create`,
`keys/import` and `keys/rename` refuse such an id — and any other id is a
caller's free-standing key. A `did:key:<mb>#<mb>` record is left unmarked (it
was minted both as admin credentials and as integration identities, and
neither makes it another DID's key). Until the backfill runs,
`KeyRecord::effective_purpose` reads the same inference.

**A DID's keys are never renamed.** `keys/rename` refuses a key whose purpose
— recorded, or for an unmarked record read off its id — is `didVerificationMethod`
or `didUpdate`: such a key is named by its DID URL (`keys/_shared/0.2`
CONVENTIONS §6.1), and the VTA finds a DID's keys by those ids. The refusal is
in the operation (`operations::keys::rename_key`), so every transport shares it,
with one `key.rename` / `denied` audit row and a `security_alert` log line.
Renaming a key *to* a DID URL is refused too, so a rename never moves a key
into or out of a DID document. A `did:key`'s own key (an admin credential, an
integration identity) is not a DID document's key in this sense — no one
maintains that document — and is still renamed.

On the wire, `keys/rename/0.2` answers all three of its consumer item 3a
refusals with the declared `keys:invalidArgument` (trust-tasks-tf #1528): a
DID document's key, a DID-URL `newKeyId`, and a DID-URL `keyId` sent with
`keyOwner`. The order keeps the code from saying anything about keys out of
reach: `permissionDenied` (not an administrator) first; then the two request
shapes, decided before any lookup; then a key the caller cannot reach,
answered `keys:notFound` exactly as an absent one; and only then the
DID-document check. The refusal's message carries the fix, and `pnm keys
rename` prints it beside the code: address the key by its DID URL (`pnm keys
list`), run `pnm did-mgmt dids realign-keys <did>` if its record lost that id,
or rotate the DID's keys to replace it. `keys/rename/0.1` declares no such code,
so there the same refusals stay `malformedRequest`.

So the one case the backfill cannot recover — a DID's key renamed to a bare
name **before the upgrade**, which it marks `freeStanding` — can no longer
arise; it exists only in stores that did it before. `pnm did-mgmt dids
realign-keys <did>` repairs it for a `did:webvh`: it matches records to the
document's methods by public key, names each after its method again and
records `didVerificationMethod`, after which a rename is refused.

### A DID's key is never an ACL subject

The purpose is read where it matters most: no ACL entry is written for a
`did:key` whose key is a `didVerificationMethod` or `didUpdate` key the VTA
holds, in any status and whatever role is asked for
(`operations::acl_subject::refuse_a_did_documents_key`). Every writer asks it
first — `acl/grant` (and the v1 create it calls), the
`acl/swap-key` new subject (including provision-integration's claim
rotation), provision-integration's admin grant, and offline
`vta acl create`, `vta import-did`, `vta bootstrap-admin`,
`vta contexts create --admin-did`, `vta contexts reprovision --admin-key` and
`vta setup --from`. A refusal is logged with `security_alert = true`, audited
as `acl.subject_refused` (`denied`, the key id and purpose in `detail`), and
answered with the fix: a key of the subject's own, minted locally or by a
reprovision without `--admin-key`. The answer does not name the DID whose key
it is. A `did:key` the VTA minted as an admin credential or an integration
identity, a free-standing key, and every key the VTA does not hold are allowed.

Exporting a DID's verification-method secret to a context admin stays
allowed: `contexts create/bootstrap --did`, `fetch_context_secrets` and
`pnm messaging` hand a DID's keys to the service that operates as that DID,
under the `key-export` capability and audited (VTI-VTA-002/003); the
non-export requirements (VTI-KEY-110/112/113) bind attestation and update keys
only at assurance levels 2 and 3. What an export must not enable — the key
becoming an administrator's credential — is refused here instead.

## Known edges, deliberately left

- **A parent's allocated key can equal a child's base.** The parent allocator
  issues `{parent}/<n>'`, which is also child *n*'s base path. The key at that
  path is the parent's; the child's keys lie strictly below it. No export
  carries a chain code, so the child's keys cannot be derived from it. Tidying
  the allocators to use disjoint sub-branches would change every existing
  key's path and is not worth it.
- **The use-time check (rule 6) compares only against the record's own
  context's base**, not every descendant's. That is one lookup per signature
  instead of a full context scan. A record that breaks only the descendant half
  of rule 3 gives nobody new reach, because a parent's authority already covers
  its descendants (VTI-CTX-017). The creation check and the boot scan enforce
  the full rule.
- **Context-less key records** exist (keys a super-admin creates without a
  context, and some VTA-internal records) although VTI-CTX-001 says every key
  belongs to exactly one context. That divergence predates this
  work. Here, context-less records are reachable only by super-admin
  surfaces, and no context-less record may sit inside a context's subtree.
