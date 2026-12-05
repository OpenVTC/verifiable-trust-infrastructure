# HCP over agent memory: one store

**Status:** accepted 2026-12-05; nothing here is built yet. It reverses
[hcp.md](hcp.md) decision 24 ("`vta/memory/*` stays beside HCP in V0; a bridge
is deferred") and settles the item [hcp-plan.md](hcp-plan.md) §8 left open. The
questions in §10 are still open, several of them Keyring's to answer.
**Companion to:** [hcp.md](hcp.md) (§6 enforcement, §10 state and backup,
§11 decisions), [hcp-plan.md](hcp-plan.md), and
[appstate-store.md](appstate-store.md) (the versioned store `vta/memory`
is built on).
**Last updated:** 2026-12-05

---

## 1. The problem

A person's memories reach the VTA by two roads, and today they land in two
stores that never meet:

- **`vta/memory/*`** (put/list/get/delete 0.3): Keyring's "Your memories" and
  the agent plugin save and list text items, one slot per VTA context, in the
  `memory` keyspace.
- **`hcp/*`**: Keyring's "add a note" writes `hcp/entries/create`, and a
  Context Client with a grant reads `hcp/entries/query`, both against
  `hcp_entries`.

So a memory saved one way cannot be read back the other. In a live test on a
0.95.0 VTA, a granted HCP read returned no entries, because everything had
been saved through `vta/memory`.

Keyring's position: HCP is a way to grant access to content, not the content
itself. Keyring must also work with VTAs that do not serve HCP, so memories
should live in the one store every VTA has. HCP 2.0-draft-3 §1.4 allows this:
"An implementation MAY use any storage, indexing, ranking, or processing
architecture, provided its behavior as observed across an HCP binding or in an
export conforms."

## 2. Goal and non-goals

**Goal.** A memory saved from Keyring, from the agent plugin or from an HCP
client reads back from all three, wherever its provenance allows (§5). On a VTA
without HCP, `vta/memory` behaves exactly as it does today.

**Non-goals.**
- Changing the `vta/memory` or `hcp/*` wire formats. §8 lists the one new
  setting this needs.
- Making every context visible over HCP. Only the person's HCP context is (§4).
- Disclosing agent-written memories over HCP before the Memory Manager profile
  (H3). That is the condition in §5.

## 3. Data model: an entry is a memory item, with HCP's metadata beside it

### 3.1 What each side keeps today

| | `vta/memory` item | HCP entry (`EntryRecord`) |
|---|---|---|
| Identity | `(contextId, key)`, key up to 512 bytes, agent-chosen | `entryId`, provider-assigned |
| Content | `value`: text up to 64 KiB, opaque | `write`: `schema`, `subject`, `content {profile, value}`, `assertion`, `classification`, `record` |
| Version | the context's write counter: monotonic across all keys, used for `expectedVersion` and `sinceVersion` | linear per entry, from 1; every prior version kept whole until a hard delete |
| Deletion | a tombstone, reaped after the retention window (30 days) | withdraw: status `deleted`, versions kept; hard delete: everything erased, plus an `erased:` marker so a restore drops it again |
| Who wrote it | not recorded | `author`: the person, a client under a grant, or imported |
| Per-entry extras | none (`ext` on a put is not stored) | confirmations per version; the person's purpose narrowing; categories |

### 3.2 The rule

**The item's `value` is the entry's content. Everything else HCP needs sits
in a sidecar record beside the item.**

- The memory item is the only copy of the *current* content. A `vta/memory`
  reader sees the same text an HCP client is disclosed.
- The sidecar holds, per item:
  - the `entryId`;
  - the HCP version number;
  - the memory counter value it corresponds to;
  - the author and `declarationType` of each version;
  - categories;
  - the person's purpose narrowing;
  - confirmations per version;
  - status;
  - every prior version's content, because HCP 5.1 and 5.2.4 never delete a
    prior version.
- An entry's `schema`, `subject`, `content.profile` and `assertion` are
  rendered at read time:
  - `schema` is entry 2.0;
  - `subject` is the person's pairwise `subject.id` for the reading client, as
    today;
  - `content.profile` is the text profile;
  - `assertion.declarationType` comes from the version's writer (§5).

### 3.3 Where the sidecar lives

There were two options. **The recommendation is the second.**

1. **A reserved `ext` namespace on the item.** Not available without a
   specification change: `vta/memory` put 0.3 accepts `ext` but no
   `MemoryRecord` stores or returns it. Even if it did, every `vta/memory`
   client could read the metadata and overwrite it, including a writer able to
   forge `declarationType`.
2. **Sidecar rows in the `memory` keyspace itself, under their own prefix**
   (`hcpmeta:<contextId>\0<key>` for the head, and
   `hcpver:<contextId>\0<key>\0<hcpVersion>` for prior versions).
   - No `vta/memory` task can read or write these rows: memory's
     application-state layout scans only its own namespace prefix.
   - They share the keyspace's encryption at rest, its backup partition
     (`BACKED_UP`) and its context-deletion purge.
   - Because they share a keyspace with the item, a write updates both in one
     batch, so item and sidecar can never disagree after a crash. The
     implementation must confirm the store's batch spans both prefixes
     atomically, which a same-keyspace batch does.

### 3.4 One write path

Every write into the HCP context goes through one operation in `vta-service`,
whichever surface it came from:
- `vta/memory/put` or `delete`;
- `hcp/entries/create`, `revise` or `withdraw`;
- the governance tasks;
- `hcp/import`.

That operation:
- takes the context's application-state lock (`NamespaceLocks`), which both
  surfaces already use;
- checks whichever precondition the caller gave:
  - memory `expectedVersion` against the counter;
  - HCP `expectedVersion` against the entry's linear version (`hcp:versionConflict`);
- writes the item and the sidecar in one batch;
- records the writer of the new version.

What each surface's write means to the other:

| Surface and operation | Memory effect | HCP effect |
|---|---|---|
| `vta/memory/put`, new key | item created | entry created, version 1, `entryId` assigned |
| `vta/memory/put`, existing key | item overwritten | new HCP version; the old content kept in `hcpver:`; confirmations reset (HCP 3.8) |
| `vta/memory/delete` | tombstone | **withdraw**: status `deleted`, versions kept until a hard delete |
| `hcp/entries/create` | item created, under the key §4.2 gives it | as today |
| `hcp/entries/revise` | item overwritten | as today |
| `hcp/entries/withdraw` | tombstone | as today |
| `hcp/entries/hard-delete` | tombstone, value already gone | item, every `hcpver:` row and the head erased, and the `erased:` marker written (HCP 5.4.2) |
| `confirm`, `set-categories`, `restrict-purposes` | none | sidecar only; no new version, as today |

So a `vta/memory` overwrite in the HCP context is no longer destructive: the
prior text survives as an HCP version until the person hard-deletes the entry.
That is what HCP requires, and the note says so to `vta/memory` users of that
context (§8).

## 4. Which context, and which key

### 4.1 The person's HCP context

HCP sees exactly one context: **the person's HCP context**.
- Items in every other context stay `vta/memory`-only, as today.
- With no HCP context set:
  - HCP holds no entries;
  - `hcp/entries/create` is refused with the same code as a missing
    Management Client;
  - a query returns nothing, as it would today.

It is set the way the Management Client will be: in the VTA's own store, by the
person through Keyring, never by editing config. The natural place is the
`hcp/management-client/set` task being specified now: add a `contextId` member,
or define a sibling task.

**Keyring decides:** which slot is the person's HCP context. The recommendation
is the slot "Your memories" already shows, so the person sees one list.

### 4.2 Categories and keys: one prefix map, used both ways

Plain memories carry no category, and HCP-created entries carry no key. One
map, supplied by Keyring and stored with the HCP context, settles both:

```
preference/  -> general_preferences
contact/     -> contacts
health/      -> health
(default)    -> general_preferences
```

- **A plain `vta/memory/put`** takes the category of the longest matching key
  prefix, or the default. It is recorded in the sidecar at creation. A later
  `set-categories` changes the sidecar only, never the key.
- **An `hcp/entries/create`** gets the key `<prefix of its first category><entryId>`,
  so it lists beside items like it. A category with no prefix in the map uses
  `hcp/`.

**Keyring supplies:** the map and the default category. The categories must be
ones the VTA's HCP policy accepts.

## 5. Provenance: the condition

HCP's V0 provider accepts **person-declared** entries only. Holding
`model-inferred` ones obliges the Memory Manager profile (HCP 15.1), which
lands in H3 ([hcp.md](hcp.md) decision 11). One store does not change that.
What changes is that the VTA must now tell, for every item, who stated it.

| Writer of the version | `declarationType` | Over HCP before H3 |
|---|---|---|
| The person: the Management Client DID, through `vta/memory` or `hcp/*` | `person-declared` | disclosed |
| A Context Client under a grant (`hcp/entries/create` with a token) | as today | disclosed |
| Imported by `hcp/import` | the exported provenance, kept | as today |
| Any other ACL identity through `vta/memory`, i.e. an agent or the plugin | `model-inferred` | **withheld** from query, get and export; still a memory item |
| Unknown: written before writers were recorded (§9 phase 1) | treated as `model-inferred` | **withheld** |

The writer comes from the authenticated caller's ACL identity, never from
anything the item or the payload says. An agent cannot claim to be the person.

**What Keyring must accept:**
- Memories the agent plugin saves are visible in Keyring and in the plugin, but
  not to HCP clients, until H3.
- To make one shareable now, the person *adopts* it in Keyring: Keyring
  re-saves it as the Management Client. That is a new version, by the person,
  so person-declared.
- The note does not let an agent mark its own write person-declared: a
  self-assertion is exactly what the provenance rule exists to refuse.

A version's provenance is that of its writer. If the person adopts an agent's
item, its earlier versions keep their own provenance in the history.

## 6. Authorization: two gates over one item

Each surface keeps its own gate, and neither widens the other.

- **`vta/memory`**: the ACL entry, `MemoryRead` / `MemoryWrite`, the context,
  and the purpose of use (VTI-ACL-100 – 110), audited as `memory.*`.
- **HCP**: a grant's categories, actions and purpose, standing rules, the
  person's per-entry narrowing and the entry's validity, with disclosure
  audit, `ref`s and `useUntil` as today. Disclosure audit stays HCP's alone.
  Standing rules bind HCP Client Operators; they do not apply to ACL agents
  reading `vta/memory`.
- **The person's per-entry narrowing** (`restrict-purposes`) is the one
  restriction a person places on the *content*, so it also binds `vta/memory`
  reads.
  - A `vta/memory` read whose purpose is not permitted by an item's narrowing
    gets the item without its value, as a write-only caller does today (the
    `contextForbidden` behaviour in put 0.2).
  - VTI purpose names map to the DTG purpose IRIs through the configured
    `[[hcp.purposes]]`.
  - An unmapped purpose against a narrowed item is withheld: fail closed.

## 7. Semantics HCP still requires

- **Hard delete** purges the item, every `hcpver:` row and the sidecar head,
  writes the `erased:` marker, and ends any transfer naming the entry, as today.
  The memory tombstone it leaves carries no value.
- **A revision resets confirmations** and keeps the person's purpose narrowing,
  on either surface.
- **Withdraw keeps versions.** A memory tombstone is reaped after 30 days, but
  the HCP view of a withdrawn entry lives in the sidecar until a hard delete,
  as HCP 5.2.5 requires.
- **Export** (`hcp/export`, chunked included) renders every entry from items
  and sidecars: active and withdrawn, prior versions where asked, minus
  model-inferred until H3. What it emits is unchanged, so it conforms.
- **Import** writes items and sidecars through the one write path, keys by
  §4.2, and keeps exported provenance.
- **Concurrency**: one lock per context and both preconditions (§3.4). A
  `vta/memory` writer and an HCP writer racing on one item get, respectively,
  `versionConflict` with the current value (where its caller may read it) and
  `hcp:versionConflict`.
- **Size**: an entry in the HCP context is bounded by the memory value cap
  (64 KiB of text). HCP entries larger than that are refused at create,
  revise and import.
- **Profiles**: V0 entries are text. A non-text `content.profile` has no
  memory form. It is refused in the HCP context until a mapping is agreed (§10).

## 8. What changes

- **Specifications.**
  - HCP: none (§1.4).
  - `vta/memory`: none on the wire. Its prose should say that a maintainer may
    keep prior versions and withdrawn content of items in a context it exposes
    through another protocol, and that a delete there may be a withdrawal.
  - The new setting: the HCP context and its prefix map, as members of
    `hcp/management-client/set` or a sibling task, in trust-tasks-tf first.
  - The VTI specification's HCP proposal and divergence register name the store
    model.
- **vta-hcp**:
  - the entry store moves from `hcp_entries` to the item-plus-sidecar layout
    behind the same `HcpStores` methods, so the handlers, the query ranking,
    export and import keep their shape;
  - provenance is derived from the writer;
  - model-inferred items are withheld.
- **vta-service**:
  - the one write path (§3.4) is called by both `trust_tasks::memory` and
    `trust_tasks::hcp`;
  - `vta/memory` reads apply the person's narrowing in the HCP context;
  - every memory write records its writer (§9 phase 1);
  - a delete in the HCP context becomes a withdraw;
  - the context purge also removes sidecars.
- **Keyring**:
  - sets the HCP context and the prefix map;
  - "add a note" writes to that context, through `vta/memory/put` (works on
    every VTA) or `hcp/entries/create`;
  - shows one list, marking items not shareable over HCP yet, with "adopt".
- **The agent plugin**: reads and writes the same context through `vta/memory`
  as today. Its writes are model-inferred (§5).
- **Docs**: [hcp.md](hcp.md) §6, §10 and decision 24; the `MEMORY` keyspace
  doc comment.

## 9. Migration and phases

1. **Record the writer of every memory write**, on every VTA, with or without
   `hcp`.
   - Write a small per-version writer record in the `memory` keyspace.
   - This is what makes provenance knowable later.
   - It ships first, alone; it changes nothing observable.
2. **The one store, for new installs.**
   - The HCP context and prefix map setting.
   - The sidecar and the one write path.
   - HCP reads from items.
   - `hcp_entries` is still read for entries created before this phase.
3. **Migrate `hcp_entries`.** At boot, idempotent like `memory::migrate_legacy`:
   - each entry becomes an item in the HCP context under its §4.2 key, with a
     sidecar carrying its versions, author, confirmations, narrowing and status;
   - `erased:` markers move to the sidecar prefix;
   - a `migrated:` marker per entry makes a crash re-run harmless;
   - `hcp_entries` rows are left in place and never written again.
4. **Remove `hcp_entries`** one named release later, with its keyspace from
   the census and the backup partition.
5. **H3**: the Memory Manager profile discloses model-inferred items.

**Rollback.**
- Until phase 4, `hcp_entries` still holds every entry as it was at migration,
  so the previous release reads them.
- What it does not see are entries written after the migration. They remain
  memory items and come back into HCP's view when the new release is restored.
- A backup taken after phase 3 carries both, since `MEMORY` and `HCP_ENTRIES`
  are both `BACKED_UP`.
- A restore re-applies the `erased:` markers before anything is served, as
  today.

## 10. Decided with Keyring, and still open

Keyring answered the first round on 2026-12-05. Where an answer amends an
earlier section, it wins over that section's text.

### 10.1 Decided

1. **The slot (amends §4.1).** One slot, chosen by the person in Keyring and
   shown there as "Shared memory". Keyring creates it on first use, named
   "General" (renamable), and it is also the default slot agents save to
   unless the person names another. Keyring sets it with the HCP setting task
   and the person may change it later. **On a change:** the old slot's items
   stop being HCP entries; nothing is deleted, sidecars and versions included,
   and moving back restores them. A grant's disclosures that name an entry in
   the old slot keep their audit rows; a query no longer returns the entry.
2. **The setting is a list (amends §4.1).** It carries a list of HCP contexts
   (each with its prefix map), with exactly one entry for now, so a second
   slot later (a work slot beside a personal one) is not a wire change.
3. **The prefix map (amends §4.2).** The plugin's keys are `<type>/<slug>`
   with type `user`, `feedback`, `project` or `reference`, and history copies
   `archive/<type>/<slug>/v<n>`. Keyring writes its own items as
   `user/<slug>` so the plugin reads them.

   | Prefix | Category |
   |---|---|
   | `user/` | `general_preferences` |
   | `feedback/` | `general_preferences` |
   | `project/` | `goals_and_constraints` |
   | `reference/` | `general_preferences` |
   | `archive/` | **excluded**: never an entry |
   | default | `general_preferences` |

   The map supports **excluded prefixes**: an item under one is not an HCP
   entry at all, so the plugin's history copies do not each become an entry.
   An HCP-created entry takes the first prefix mapped to its category
   (`user/<entryId>` for `general_preferences`), so the plugin lists it. The
   map is stored with the HCP context in the VTA, which needs it to answer
   queries; Keyring only sets it.
4. **Adopt (amends §5).** Adoption is Keyring re-saving the item as the person,
   with or without edits; confirmation does not change the declaration type
   (HCP 3.8, invariant 12). Keyring shows it as "Keep as mine". **When an agent
   later overwrites an adopted item, the whole entry is withheld** until the
   person adopts it again: the current text is what is shared, and an earlier
   adopted version is never disclosed in its place. Keyring flags it as
   "changed by <agent>, keep as yours to share again".
5. **More than one HCP context:** one for now, shaped as a list (item 2).
6. **Items written before writer records:** no automatic "adopt all". Keyring
   has never written into a memory slot (its only `vta/memory` write is
   `credential/<id>` in its own context), so every existing item was written
   by an agent. Keyring offers a one-time review list ("N memories were saved
   before we tracked who saved them"), nothing pre-ticked, and adopts only what
   the person ticks.
7. **Provenance (§5) accepted.** HCP 3.7 also allows a client's
   `person-declared` write recorded with assurance `unverified`, or
   `authenticated` when the person confirms at write time ("what you told me",
   confirmed in Keyring). Keyring may ask for that path after the first
   release; nothing is built for it now.

### 10.2 Asked by Keyring

1. **Land phase 1 (the writer record) first and early:** every write before it
   has an unknown writer for good. Phase 1 needs no wire change.
2. **The writer DID on `vta/memory` reads:** a read-only `writer` on each item
   in `list` and `get`, so Keyring can show who saved what. A new version of
   each task in trust-tasks-tf first.
3. **For H3:** render `content.value` from the plugin's record (description
   and body) rather than its raw JSON, once Keyring publishes that record shape
   as a schema.

### 10.3 Still open

1. **Narrowing on `vta/memory` reads** (§6): withholding the value is the
   recommendation; refusing the item outright is the alternative.
2. **Non-text profiles** (§7): refuse in the HCP context, or store the content
   JSON as the item's text with the profile in the sidecar.
