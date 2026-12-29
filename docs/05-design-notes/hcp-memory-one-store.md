# HCP over agent memory: one store

**Status:** accepted 2026-12-05. Phase 1 (writer records) and phase 2 (the
setting, `hcp/context-sources/{set,get}/0.1`, with classification and the
provider exclusions; the sidecar, the one write path and HCP reads from
items, `vta-service`'s `operations::hcp_one_store`) and phase 3 (the
migration of `hcp_entries`, `OneStore::migrate_legacy`) are built; phase 4
waits a named release. It reverses
[hcp.md](hcp.md) decision 24 ("`vta/memory/*` stays beside HCP in V0; a bridge
is deferred") and settles the item [hcp-plan.md](hcp-plan.md) §8 left open. The
questions in §10 are still open, except those marked decided.
**Companion to:** [hcp.md](hcp.md) (§6 enforcement, §10 state and backup,
§11 decisions), [hcp-plan.md](hcp-plan.md), and
[appstate-store.md](appstate-store.md) (the versioned store `vta/memory`
is built on).
**Last updated:** 2026-12-06 (decision 12 amended: VC Evidence content; decision 22: who withdraws through `vta/memory`; decision 23: the per-client entry cap)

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
  - `content.profile` is the text profile, or the VC Evidence Profile for an
    entry whose content is a credential (§10 item 12), which the sidecar
    records;
  - `assertion.declarationType` comes from the version's writer (§5).

### 3.3 Where the sidecar lives

There were two options. **The recommendation is the second.**

1. **A reserved `ext` namespace on the item.** Not available without a
   specification change: `vta/memory` put 0.3 accepts `ext` but no
   `MemoryRecord` stores or returns it. Even if it did, every `vta/memory`
   client could read the metadata and overwrite it, including a writer able to
   forge `declarationType`.
2. **Sidecar rows in the `memory` keyspace itself, under their own prefix**
   (as built: `hcpmeta:<contextId>\0<entryId>` for the head,
   `hcpver:<contextId>\0<entryId>\0<hcpVersion>` for prior versions,
   `hcpkey:<contextId>\0<key>` naming the entry the item currently is,
   `hcpid:<entryId>` naming its context, and `hcpcnt:<contextId>\0<clientDid>`
   counting a Context Client's live entries there; §10 questions 11 and 23).
   - No `vta/memory` task can read or write these rows: memory's
     application-state layout scans only its own namespace prefix.
   - They share the keyspace's encryption at rest, its backup partition
     (`BACKED_UP`) and its context-deletion purge (which only the
     Management Client may run over a context holding entries, §6).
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
| `vta/memory/delete` | tombstone | **withdraw**: status `deleted`, versions kept until a hard delete; only by the Management Client or the entry's creator (§10 item 22) |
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

**Decided (wallet team, 2026-12-05):** the person's HCP context is the shared
"General" memory, and it holds only **the person's profile**. This replaces the
earlier decision that General ("Shared memory") is the default slot agents save
to:
- Each newly paired agent gets its own memory folder (a context), created at
  pairing, and saves there by default. Agents' folders are not sources.
- Facts reach General only when the person adds them on the phone: "Add to my
  profile?" on a saved memory, or accepting an agent's suggestion card. Agents
  do not save into General directly.
- Sharing a folder between agents stays possible, as an option.

### 4.2 Categories and keys: one prefix map, used both ways

Plain memories carry no category, and HCP-created entries carry no key. One
map, supplied by Keyring and stored with the HCP context, settles both:

```
preference/  -> general_preferences
contact/     -> contacts
health/      -> health
archive/     (excluded by the person)
credential/  (always excluded by the VTA)
(default)    -> general_preferences
```

`archive/` is an exclusion the person sets. `credential/` is a **provider
exclusion**: the VTA keeps it out of HCP whatever the setting says, because
agents keep credential material there that is not the person's context to
share. Those items now land in agents' own folders, which are not sources, so
the exclusion is defence in depth. It is a constant in the VTA
(`vta_hcp::context_sources::PROVIDER_EXCLUDED_PREFIXES`), applied first when an
item is classified, failing closed. `hcp/context-sources/get` reports it as
`providerExcludedPrefixes`, and a set mapping a prefix under it is refused
`prefixExcluded` with `excludedBy: provider` (trust-tasks-tf #1504).

- **A plain `vta/memory/put`** takes the category of the longest matching key
  prefix, or the default. It is recorded in the sidecar at creation. A later
  `set-categories` changes the sidecar only, never the key.
- **An `hcp/entries/create`** gets the key `<prefix of its first category><entryId>`,
  so it lists beside items like it. A category with no prefix in the map uses
  `hcp/`.

**Keyring supplies:** the map and the default category. The categories must be
ones the VTA's HCP policy accepts.

The setting is `hcp/context-sources/set/0.1` (trust-tasks-tf #1503, #1504),
from the Management Client in effect only, stored in `hcp_directives`
(`ctxsrc:setting`, backed up) with the signed request.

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

**In practice** (§4.1), writes to the source are normally the Management
Client's, so person-declared. Withholding model-inferred items is the
exception path: an agent given write access to General.
- Memories an agent saves land in its own folder, visible in Keyring and the
  plugin, not to HCP clients.
- To make one part of the profile, the person answers "Add to my profile?" (or
  accepts the agent's suggestion card): Keyring copies it from the agent's
  folder into General as the Management Client. That is a new item, by the
  person, so person-declared.
- The note does not let an agent mark its own write person-declared: a
  self-assertion is exactly what the provenance rule exists to refuse.

A version's provenance is that of its writer. The copy in General does not
change the agent's original, which keeps its own provenance in its folder.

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
- **Deleting a context that holds the person's entries** is the Management
  Client's alone (decided 2026-12-06). A context deletion purges every item,
  entry, prior version and sidecar of the contexts it removes, with no erasure
  marker and no `hcp.*` event (§10 item 16), so with the `hcp` feature
  `operations::contexts::delete_context` refuses it unless the caller is a key
  on the Management Client list in effect (`config`, `store` or
  `soleAdmin`), whatever the caller's admin scope.
  - A context holds entries when it is a source of the setting in effect or
    has any sidecar head (`hcpmeta:`), whatever the setting now says
    (`OneStore::holds_entries`). The whole subtree being deleted is checked,
    before anything is decided or removed.
  - Anyone else is refused `permissionDenied` with one fixed message
    (`operations::contexts::HCP_DELETE_REFUSED`). A failure reading the
    holdings or the Management Client list fails the deletion (closed). A
    subtree with no entries is deleted as before, and the list is not read.
  - Every path goes through the one operation: `vta/contexts/delete` (over
    every transport) and the offline `vta contexts delete`. The offline
    caller (`cli:context-delete`) is on no list, so it cannot delete such a
    context; the Management Client deletes it online, or hard-deletes its
    entries and takes it out of the setting first.
  - Deleting a source does not change the setting: a context created again
    under the same id is a source again.
  - An allowed deletion writes no `hcp.*` row. The only event that fits is
    `context.hardDeleted` (HCP 5.4.2), and a purge is not a hard delete: it
    writes no `hcperased:` marker, so a restore of an earlier backup brings
    the entries back.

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
  (64 KiB of text, or of serialised credential). HCP entries larger than that
  are refused at create, revise and import.
- **Profiles**: text, and a content credential under the VC Evidence Profile
  (§10 item 12). Any other content has no memory form and is refused in the
  HCP context.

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
  - creates each paired agent's folder at pairing;
  - offers "Add to my profile?" and suggestion cards, copying into General as
    the Management Client (§5).
- **The agent plugin**: reads and writes its own folder through `vta/memory`
  by default. A write to General, if granted, is model-inferred (§5).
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

## 10. Open questions

1. **Which slot** is the person's HCP context (decided, §4.1): General, the
   person's profile only; agents save to their own folders.
2. **The prefix map and default category** (§4.2). Keyring's to supply.
3. **Adopt** (decided, §5): "Add to my profile?" copies the item into General
   as the person. HCP 3.8 confirmation alone would not do it: it records a
   disposition, not a `declarationType`.
4. **Narrowing on `vta/memory` reads** (§6): decided, the recommendation
   (item 21).
5. **Non-text profiles** (§7; decided, item 12): text and VC Evidence
   content are stored, the credential as the item's text with the rest of
   the entry in the sidecar; anything else is refused.
6. **More than one HCP context**, e.g. a work slot and a personal slot. Out of
   scope here: one context per person.
7. **Writer records on items written before phase 1**: treated as
   model-inferred (§5) unless the person adopts them. Should Keyring offer a
   one-time "adopt all" for items it can show the person wrote?
8. **Excluded prefixes** (decided): the person's own (`archive/` in the
   examples) and the VTA's provider exclusions (`credential/`, always), which
   no setting can lower.
9. **Who counts as the person** (decided, trust-tasks-tf #1505). Any key on
   the Management Client list: a listed key adds each new device's key, so
   writes made by an earlier key of the person stay person-declared after a
   phone change. An admin never listed does not count; its writes are
   model-inferred and withheld, like an agent's.
10. **Current versus historic Management Client** (decided, #1505).
    Provenance is judged by the key history at the version's write time
    (`updated_at`), not by the list now: a write counts while a period of its
    writer covers it and no compromise mark reaches back to it
    (`vta_hcp::context_sources::provenance`). A key's writes after it leaves
    do not count.


11. **Sidecar keyed by entry** (decided, phase 2). The head is keyed by
    `entryId`, with an item index (`hcpkey:`), not by key alone: a key written
    again after its entry was withdrawn starts a new entry, while the
    withdrawn one keeps its versions until a hard delete (HCP 5.2.5). A hard
    delete leaves its marker as `hcperased:<entryId>` in `memory`, in the same
    batch; `erased_ids` and a restore's erase pass read both markers.
12. **What the one store holds** (question 5; decided for phase 2, amended
    2026-12-06 so that H3 works with the one store). Two forms of content,
    and nothing else:
    - **Text**: a `value` that is a string with nothing but `profile` and
      `language` beside it. The profile and language stay in the sidecar, so
      it renders as written.
    - **VC Evidence** (HCP 14, `vta_hcp::vc_evidence`): content under the VC
      Evidence Profile whose content evidence item carries the credential.
      The item's value is that credential, serialised as compact JSON exactly
      as it was verified: the provider verifies it (`eddsa-rdfc-2022`, its
      issuer's `assertionMethod` key, its status) at create, revise and
      import, before it is stored. The store refuses to hold one whose
      verification it did not stamp (a fault, not a refusal a caller can
      reach). The rest of the entry stays in the sidecar, which marks the
      entry's form (`Head::form`) as credential, so a read puts the credential
      back in its evidence item and restores the content profile, the
      evidence and their `verification` exactly. The proof therefore still
      verifies over what is read, and the status re-check before disclosure
      (HCP 14.7) reads the credential's `credentialStatus` as issued. A head
      and item that disagree (the form, or a credential no longer stamped
      verified) are served to nobody, as a version mismatch is.
    - **The bound** is the memory value cap, 64 KiB. The VC Evidence verifier
      already bounds a credential at 64 KiB of its compact serialisation
      (`MAX_CREDENTIAL_BYTES`), which is what the item stores and what the
      memory cap measures, so every credential that verifies fits its item;
      a compile-time assertion keeps the two bounds in that order. Nothing
      larger is needed: a credential the verifier accepts is already within
      it.
    - **What `vta/memory` sees**: a get or list of such an item returns the
      credential's JSON as the item's text value, under the person's
      narrowing like any item (§6, item 21); its writer is the issuer, the
      Context Client that wrote it.
    - **`vta/memory/put` on such an item is refused**, `permissionDenied`,
      whoever writes it, the Management Client included. A memory write
      cannot carry the issuer's proof of authorship (only the issuer revises
      an issuer-attested entry, HCP 3.7, 4.2.6), and treating it as a
      revision would either keep the issuer-attested mark over content no
      one verified or silently turn the issuer's statement into the writer's.
      The refusal is decided under the namespace lock before anything is
      staged. The safe option was chosen over "a revision that must pass
      verification" because `vta/memory` has no surface to present a
      credential as the issuer. A new credential reaches the entry only
      through `hcp/entries/revise` by its issuer (or an import), verified
      then. An item whose content is no longer the entry's version (written
      past the sidecar by an older release) is not refused: it is withdrawn
      as item 20 says, and the write starts a text entry judged afresh,
      never issuer-attested.
    - **`vta/memory/delete` on such an item withdraws the entry**, as for
      text (§3.4): the credential moves into the sidecar with the rest of
      the entry, status `deleted`, versions kept until a hard delete. A
      withdrawal writes no content, and the person withdraws an
      issuer-attested entry over HCP in the same way. Writer attribution
      (§5, item 16) and the narrowing (§6, item 21) are unchanged. Only the
      Management Client or the entry's writer (here its issuer, which holds
      no `vta/memory` access) withdraws it so (item 22).
    - An entry its credential's issuer revoked or suspended keeps its
      credential in the item (it is revised, HCP 4.2.4), so the memory
      surface treats it as above; only `deleted` moves the content into the
      sidecar.
    - **Migration** (item 18) moves a legacy VC Evidence entry the same way,
      provided its credential is stamped verified; one that is not stays in
      `hcp_entries`, as content with no memory form does.
    - **Hard delete** erases the item (the credential included), every prior
      version and the head, as for text (§7).

    Any other content is refused in the HCP context, `malformedRequest`,
    before anything is audited. Over 64 KiB is refused the same way, as is a
    mapped prefix that would make a created key over 512 bytes.
13. **No source** (decided, the spec's rule 6): `hcp/entries/create` (and an
    import's entries, each rejected) with no source is `permissionDenied`,
    refused before the audit row.
14. **How a withheld item reads** (decided, phase 2). A version written
    through `vta/memory` by anyone but a Management Client key in effect at
    the time is `model-inferred`, rendered with `confidence: "low"` (no model
    stated one; the lowest overclaims least). The store's ordinary reads never
    return it, nor its prior versions, so query, get, export and a Context
    Client's revise or withdraw cannot reach it: a path that forgets which
    view it wants gets the narrower one. Only the Management Client's own
    reads see it, and its get marks it, and a write by a compromised key,
    in `record.metadata.hiddenFromContextClients` (`model-inferred` or
    `compromised-key`; HCP 4.2 leaves `metadata` to the implementation). The
    writer is judged once, when it writes (any key of the list in effect,
    failing closed when none resolves); a later compromise mark is applied at
    read time as before.
15. **When an item becomes an entry** (decided, phase 2). Written into a
    source, at once; already there when its context joins or its key leaves
    an exclusion, at the next `hcp/context-sources/set` (run before and after
    the setting changes) or boot (`materialize`), category frozen then. A
    sidecar whose item no longer holds the version it names is served to
    nobody and logged.
16. **What a `vta/memory` delete records** (decided, phase 2). In the source
    it withdraws the entry, audited as `memory.delete` only: HCP's log records
    what was done over HCP. An HCP withdrawal's memory tombstone records no
    writer. A context purge removes the sidecars and leaves no erasure
    marker, as it leaves no memory tombstone; where the context holds
    entries, only the Management Client may delete it (§6).
17. **Transition** (decided, phase 2): entries in `hcp_entries` keep being
    read and written there until phase 3 moves them; an id the one store holds
    or erased is never served from `hcp_entries`, and a hard delete of such an
    id erases both copies.
18. **The migration** (decided, phase 3). Run at boot and after each changed
    setting, before items are materialized. With no source set nothing moves
    and `hcp_entries` keeps serving; the first set moves it. Each entry moves
    in one batch (item, sidecar, prior versions, `hcpid:`, and a
    `hcpmig:<entryId>` marker), so a crash re-runs harmlessly; an id with a
    `hcpmig:` or `hcperased:` marker is never served from `hcp_entries` again,
    whatever became of it since (a context purge does not bring the old copy
    back). A withdrawn entry moves as a sidecar holding its content, with no
    item. An entry whose content has no memory form, or whose key a live item
    already holds, stays in `hcp_entries` and is served from there, logged.
    `erased:` markers are copied to `hcperased:`; `hcp_entries` is never
    written, except that a hard delete of a moved entry erases its old copy
    too (HCP 5.4.2: every copy), which the rollback in §9 accepts.
    Concurrency (security review): each entry is re-read and moved under a
    lock for `hcp_entries` and then the source's namespace lock, always in
    that order; a revision, withdrawal or hard delete of an `hcp_entries`
    copy takes the first and re-checks that the entry was neither moved nor
    erased, so it is either moved with the entry or refused as a stale read.
    Boot runs the migration before anything is served. A run that leaves
    nothing to move writes `hcpdone:migration`, and later runs stop there; the run
    before a set changes the setting does not migrate (the run after does).
19. **Where an erased entry lived** (decided, security review). The
    hard-delete marker `hcperased:<entryId>` records the source context, the
    item key and the highest item version that held the content (a withdrawn
    head keeps that version as `held_up_to`). The restore carries the markers
    with their addresses across its wipe beside the ids, and before anything
    reads the store makes every item at a recorded address, at or below its
    version, a tombstone without a value; boot does the same before
    materializing. A backup taken before the delete, or before the item became
    an entry, so cannot bring the value back or have it minted as a new
    person-declared entry. A later write (a higher version) is kept. A store
    sealed under another storage key cannot be read before the wipe: then the
    ids alone are carried, and the restored markers' own addresses apply.
    Boot also finishes any hard delete a crash left half done in either store,
    and an entry erased in either store is never served.
20. **No entry is left stuck** (decided, security review). With the `hcp`
    feature every `vta/memory` put and delete goes through the one store,
    which decides under the namespace lock, from the setting then in effect,
    whether the item is or becomes an entry; an item that is an entry keeps
    its sidecar whatever the setting now says. An item a write reached past
    the sidecar (an older release) is withdrawn cleanly by its next write or
    delete: status `deleted`, versions kept, the content it no longer has left
    out, the key judged afresh. The Management Client's reads for a change
    (`entry_for_update`: governance, withdraw, hard delete) reach an entry the
    setting no longer covers (an exclusion over a mapped prefix included) and
    a drifted one, so the person can always erase it; no Context Client read
    does, and the listing and export are unchanged.
21. **Narrowing on `vta/memory` reads** (question 4, decided: withhold). An
    item that is an HCP entry the person (or its asserter) narrowed is read
    through `vta/memory` get and list without its value, its size and its
    writer, for a purpose the narrowing does not permit; the item is still
    listed, as a write-only caller sees it, and a conflict does not carry its
    value. The read's VTI purpose maps to a DTG purpose IRI through
    `[[hcp.purposes]]`: an IRI configured there maps to itself, a registered
    name to the configured IRI whose name segment is its kebab-case form
    (`taskExecution` → `…/purpose/task-execution/1`); unstated or unmapped is
    withheld. `list/0.1`, whose item requires a value, leaves such an item
    out. It applies whatever the setting now says.
22. **Who withdraws through `vta/memory`** (decided 2026-12-06). A
    `vta/memory/delete` that would withdraw an HCP entry (an item whose
    sidecar holds it, item 20's drifted item included) is served only for
    the person's Management Client, any key of the list in effect
    (`vta-hcp`'s `management_client`, from config, the stored list or the
    sole admin), or for the entry's writer: its **creator**, the DID the
    author record of version 1 names, read from the kept version where the
    entry has been revised since, where that author is a Context Client or
    a `vta/memory` writer. A Management Client author (the person's key,
    or the admin that imported it) holds no creator's right: it withdraws
    only while its key is on the list in effect, so a key removed from the
    list or marked compromised, even one that keeps its admin ACL, cannot
    withdraw what it wrote while listed. There is no creator either for a
    version written before writers were recorded, or where version 1 is
    not kept: then only the Management Client withdraws. Anyone else, another admin or an agent with `MemoryWrite` on
    the context included, is refused `permissionDenied` with one fixed
    message (`hcp_one_store::WITHDRAW_REFUSED`), the code a put over a
    credential item gets (item 12), decided under the namespace lock
    before anything is staged, so the item and the entry stay as they
    were. A failure reading the Management Client list or the kept
    version fails the delete (closed). A delete of an item that is not an
    entry is unchanged. The `vta/memory` put path is not narrowed by this:
    an overwrite keeps every prior version (§3.4). The writer is the
    creator, not the writer of the current version: otherwise anyone with
    `MemoryWrite` could overwrite an entry and then withdraw it as the
    writer of the new version. After such an overwrite the overwriter's
    delete is refused and the entry stays. `OneStore::memory_delete_with`
    takes the Management Client check; `OneStore::memory_delete` never
    takes the caller for the Management Client, so only a Context Client
    or `vta/memory` creator withdraws through it.
23. **The per-client entry cap** (decided 2026-12-06, security review of
    #3125). A Context Client under a write grant may create entries, and
    nothing bounded how many. The provider now caps the **live** entries
    (neither withdrawn nor erased) that one Context Client **created** in one
    context: `[hcp] max_entries_per_client` (`HcpPolicy::max_entries_per_client`),
    1 to 1000000, 10000 unless configured, refused at boot outside that
    range.
    - **Who counts.** The entry's creator: the author of version 1, where
      that is `EntryAuthorRecord::Client`, read from the kept version where
      the entry has been revised since (as item 22 reads it). A revision by
      the person or a `vta/memory` writer leaves the entry its creator's.
      The Management Client's creates (`Person`), imports (`Imported`) and
      `vta/memory` writes are never counted, and never refused by the cap.
    - **The refusal.** `unavailable` with `retryAfter` one hour ahead
      (`HcpError::EntryLimitReached`, `ENTRY_LIMIT_MESSAGE`): HCP 5.5's
      "rate limited", which `hcp/entries/create` 0.1 and 0.2 map to
      `unavailable` with `retryAfter` (Errors). Neither the HCP specifications
      nor the framework's SPEC §8.3 define a quota or resource-exhausted code,
      so no new code is sent. A denied `context.created` row records it;
      nothing is stored and no success row is written.
    - **The count.** One row per (context, client), `hcpcnt:<contextId>\0<clientDid>`
      in `memory` (`ClientCount`, naming both in the value; no row while
      zero), so a create reads one row rather than scanning the context. It
      changes in the same batch as every write that makes a client's entry
      live or not live: a client's create, a withdrawal over HCP or through
      `vta/memory` (its creator's), a drifted item's withdrawal (item 20), a
      governance change of status (`rejected`/`confirmed`), a hard delete and
      a restore's erasure, and the phase 3 migration. All of those hold the
      namespace lock already.
    - **No overshoot.** The create counts, writes the `context.created` audit
      row and stores the entry and its incremented count under one namespace
      lock (`EntryBackend::insert_client_entry`, which takes the audit write
      as a step), so concurrent creates cannot pass the cap and a refused one
      leaves no success row.
    - **Drift.** Boot rebuilds every row from the heads after the migration
      and materialization (`OneStore::recount`), so a count a crash or an
      older release left wrong is corrected before anything is served. A
      context purge removes its rows with its other sidecars.
    - **Without the one store** (`hcp_entries` alone, which holds no
      contexts; only `vta-hcp`'s own tests run so) nothing is counted. A VTA
      built with `hcp` always installs the one store.
