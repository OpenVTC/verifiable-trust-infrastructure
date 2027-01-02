# Key roles — implementation plan

**Status:** plan, step 0 of 15. **Resumed** by the maintainer on 2026-11-09,
together with a KERI (`did:webs`) implementation for our own identities —
personas first, node identities designed in (§2 decision 2). It was paused on
2026-10-30 and revised the same day for key assurance levels
(dtgwg-vti-spec#82, dtgwg-trust-tasks-tf#993, ready for review since
2026-11-09): single-key DIDs stay conformant as level 1, level 2 needs no
recovery key, identities are raised in place, and a threshold custodian is
added. Step 1 waits on those two merging, because it pins what they define. The
design itself — why, the model, benefits and implications — is
[key-roles.md](key-roles.md).

**Normative sources.** The VTI specification's *Key roles* chapter
(`spec/04-identity-keys.md`, dtgwg-vti-spec#79) and the method-neutral
`vta/dids/*` family (dtgwg-trust-tasks-tf#986, revised in #993):
`vta/dids/_shared/0.1` (`CONVENTIONS.md`, `key-roles.schema.json`,
`method-profiles/`), `create/1.1`, `upgrade/1.0`, and `update`,
`keys/{list,add,rotate,retire,revoke}` and `recover` at `1.0`. Where this note and
either disagrees, they are right and this note is the defect.

This note orders the work into reviewable PRs, maps each to the requirements it
satisfies and the Appendix F rows it closes, and records the decisions that are
ours to make (and the one that is not, §4).

---

## 1. Where the code stands

Read against Appendix F; every row below is *observed* there.

| Area | Today | Requirement it breaks |
|---|---|---|
| DID shape | `create_did_webvh` (`operations/did_webvh/mod.rs`) mints one Ed25519 key into `authentication` **and** `assertionMethod`, and uses that same key as the log's `updateKeys` | Conformant as level 1 (VTI-KEY-146); misses the SHOULD of VTI-KEY-196 (level ≥ 2 for a VTA, VTC, VTN) |
| Fragments | Positional (`#key-0`, `#key-1`), kept across rotation | VTI-KEY-150 (SHOULD) |
| `keyRoles`, `keyAssurance` | Absent everywhere | VTI-KEY-090, 095, 096, 197, 198 at level 2 and 3; nothing at level 1 |
| Update keys | `vta_keys::derive_pre_rotation_keys` derives successors from the seed under the context base; handles only, re-derived on use | Fine at level 2; VTI-KEY-116 (generated) at level 3 |
| Recovery key | None | VTI-KEY-116, 119, 128, 129, 205 — level 3 only |
| Generated keys | `vta_keys::internal` generates from the CSPRNG and keeps keys in `internal_keys` (excluded from backup) — but protected only by the store key, which is HKDF of the seed (`hardened_bootstrap::derive_storage_key`, `vta_tee::kms_bootstrap::derive_storage_key`), or by nothing in plain mode. Ed25519 / P-256 only | VTI-KEY-118 — level 3 only |
| X25519 | `derive_entity_keys` and `Bip32Extension::derive_x25519` derive an Ed25519 key at the path and publish its birational image | VTI-KEY-184, CONVENTIONS §5.1 |
| Rotation | `update/rotate.rs` replaces every method at once, keeps ids, re-derives from the seed, no staging/overlap, nothing distinguishes rotation from compromise | VTI-KEY-120–127 |
| Passkeys | `operations/passkey_vms` enrols onto any VTA-minted `did:webvh` the caller administers, the VTA's own included, with no role | VTI-KEY-154, 155, 191 (persona marks `authenticator`) |
| Approval | VTA step-up binds to a persona disclosure `previewId`; operation-bound step-up (`boundTo` digest) exists only in the VTC (`vtc-service/src/acl/bound_step_up.rs`); DTTE consent counts distinct approver DIDs | VTI-KEY-180–183 |
| Templates | `vta_sdk::did_templates` accepts `schemaVersion` 1–2 only; the VTA serves `vta/did-templates/*/3.1` | creation path (`create/1.1`, `upgrade/1.0`) |
| Verifiers | No verifier establishes a signer's level or applies a per-use minimum | VTI-KEY-199, 200, 201 |
| Pins | `vta/webvh/dids/update/1.0` and `rotate-keys/1.0` vendored with the stale note "superseded by 2.x", hence two `#[allow(deprecated)]` in `trust_tasks/conformance.rs`. The registry now marks both live (deprecation `None`) because 2.x is retired | — |

What is kept: the derivation tree, key custody (`operations::key_custody`,
`vta_keys::custody`), the webvh log machinery (`didwebvh-rs`), the template
renderer, DTTE consent, the backup partition. Level-1 DIDs keep the
`vta/webvh/dids/*` tasks, and the method-specific creation, until they are
raised (CONVENTIONS §3.1). Nothing existing has to change for the specification
to be met at level 1.

## 2. Decisions

1. **One new subsystem crate, `vta-key-roles`** (layer 2: `vta-sdk`,
   `vti-common`, `vta-keyspaces`, `vta-keys`). It holds what is method-neutral
   and pure: method profiles, the role registry, the document renderer, the
   key-role-identity check, the role-key store, preview plans and the recovery
   commitment. It is a subsystem, not spine, so it is inside the line
   `vta-service-decomposition.md` draws. Orchestration (the handlers, the
   webvh log append, publication) stays in `vta-service/src/operations/dids/`.
   Wire types are the generated `vta_sdk::specs::vta::dids::*`; nothing is
   hand-written.
2. **Two eligible profiles: webvh, then webs.** `did:scid:vh` rides webvh
   (same log). `did:webs` is eligible with the key-role designation extension
   (VTI-KEY-173; `affinidi-did-webs` 0.9.1 implements it) and is implemented
   second, after webvh, starting with personas. Its change authority is the
   KEL key state: routine role-key changes are interaction events, and
   rotation at level 3 needs the recovery custodian through the weighted next
   threshold (`nt: ["1/2","1"]` over `[R′, K]`, webs profile §2). Witnesses are
   KERI witnesses, which `vti-witness` will host. It is built on **KERI v2**
   and is **alpha** (decided 2026-11-10): positions and the keripy conformance
   rule are in [did-webs-keri-v2.md](did-webs-keri-v2.md). `did:key`, `did:jwk`,
   `did:peer` and `did:web` get profiles that say *ineligible* and the criteria
   missing, so the refusal is a statement (CONVENTIONS §18), not a fall-through.
3. **Role keys by level.** At **level 2**, `attestation` and `update` keys are
   **derived** from the seed under the context base, at role paths of their own
   (VTI-KEY-110 permits it): no new storage, no KEK, and a restore brings them
   back with no extra step. At **level 3** (VTI-KEY-118), they are generated and
   AES-256-GCM-wrapped under a *role-key KEK* that is random, not derived from
   the seed, and never in a backup:
   - **TEE:** a KMS data key whose release is bound to the enclave measurement,
     its ciphertext an environment-bound `bootstrap` row → `enclave`.
   - **Hardened / plain with a secret-manager seed backend:** a second secret
     in the same backend under its own name → `encryptedAtRest`.
   - **Plain with a config / plaintext seed backend:** a file beside the store,
     mode 0600 → `software`, and every preview warns `protectionBelowPolicy`.

   The KEK is held by a new `RoleKeyKek` door in `vta-key-roles`; the wrapped
   rows live in a new keyspace `role_keys` listed in `EXCLUDED_FROM_BACKUP`.
   A restore reports each lost level-3 role key (as `internal_keys` already
   does); the remedy is `vta/dids/recover`, never the backup (VTI-KEY-117).
4. **X25519 is derived for its role alone** (VTI-KEY-184). Planned as 32 bytes
   HMAC-domain-separated at the role's own path and clamped; **narrowed in step
   5** to the image of an Ed25519 key derived at a fresh path for the
   `messaging` key alone and published nowhere, which VTI-KEY-184 permits and
   every existing secret door re-derives (see *Step 5, as built*). The
   birational derivation of a *published* key stays only for the level-1 paths
   that published it, which keep working until raised.
5. **Preview plans are first-class rows** (`dids_plans` keyspace, excluded from
   backup: a plan does not survive a restore, and its pending keys are
   destroyed). A plan holds the canonical request digest, the base version, the
   pending key handles, the resulting document and its expiry (default 1 h). A
   sweeper expires them and destroys pending generated keys.
6. **Bound step-up is ported from the VTC, not reinvented.**
   `vtc-service/src/acl/bound_step_up.rs` already does refuse →
   `details.stepUpRequest` (approve-request 0.5 with `boundTo`) →
   approve-response 0.7 → mark → redeem. The digest helper moves to
   `vti-common` (it is already `task_consent::domain_digest`); the VTA binds to
   `(type URI, previewId)` under a new domain tag `vta/dids/step-up/v1\0`. A
   session elevation never satisfies it (VTI-KEY-180).
7. **The recovery key (level 3 only) is an Ed25519 key** (webvh profile §9),
   carried as a `RecoveryCommitment` with its proof of possession: a signature
   over `vta-dids-recovery-commitment/v1 ‖ 0x00 ‖ previewId`. The VTA keeps only
   `hash(K)`, the label and the declared `custodian` kind, never the public half
   once the commitment is computed, and renders `hash(K)` as
   `keyAssurance.recoveryCommitment`. It refuses a key that matches any public
   key it holds (key records, role keys, webvh handles) — "a recovery key it
   generated, it always can" tell. A threshold group's key is an ordinary
   Ed25519 key here.
8. **Breaking changes are taken, not shimmed.** Old task versions stop being
   served where the family supersedes them (`create/1.0` → `1.1`); level-1 webvh
   tasks stay served for level-1 identities only and answer `unsupportedVersion`
   for a key-role one.
9. **Level determination is one function, in `vta-sdk`.** VTI-KEY-199's cap
   (declared level, capped by `keyRoles`, the recovery commitment's presence in
   `nextKeyHashes`, witnessing, and a fall in the history ⇒ level 1) is a pure
   function over a resolved document and its log, used by every verifier we
   ship and by the VTA itself before a raise or a recovery. The per-use minimum
   (VTI-KEY-200) is configuration, with a default of 1 so that nothing that works
   today stops working.
10. **Custodians in order of cost.** A separately held key (`pnm recovery-key`,
    decided — §4) first; a second VTA after `recover` lands, since it reuses the
    same `RecoverySigningRequest` sent by DIDComm/TSP instead of out of band; the
    FROST threshold custodian last, only after its ceremony tasks
    (`vta/threshold/*`, CONVENTIONS §19) are specified, over an audited FROST
    implementation (the Zcash Foundation's `frost-ed25519`, RFC 9591), never a
    hand-rolled one.

## 3. Steps

Each step is one PR against `main`, built on the previous one merged. "Closes"
means the Appendix F row is updated in step 13, citing the PR.

| # | PR | What | Requirements | Appendix F |
|---|---|---|---|---|
| 0 | `docs(design-notes)` | This note | — | — |
| 1 | `feat(vta)!` | **Pins and the eligibility gate.** Pin `vta/dids/create/1.1`, `vta/dids/upgrade/1.0`, the rest of `vta/dids/*/1.0` and `vta/did-templates/{create,get,list,update}/3.2`; re-resolve `vta/webvh/dids/{update,rotate-keys}/1.0` to the registry's live bundles and delete both `#[allow(deprecated)]`. New crate `vta-key-roles` with `MethodProfile` (`webvh`, `scid:vh`, `webs` eligible in the specification, but held by the VTA only once its creation lands — until then it holds no `webs` profile and refuses with `methodNotEligible` (VTI-KEY-171); `key`, `jwk`, `peer`, `web` ineligible with `missing`; anything else: no profile), `methodNotEligible` with `details.missing`, and `methodParameters` validation against the profile's schema (`methodParameterUnsupported`). | VTI-KEY-170, 171, 172, 173 | — (none recorded) |
| 2 | `feat(sdk)` | **Levels, for verifiers.** The `KeyAssuranceLevel` type, `keyAssurance` parsing, and VTI-KEY-199's level determination over a resolved document and its log, in `vta-sdk`; a per-use minimum (VTI-KEY-200) in verifier configuration, default 1; VTI-KEY-201 (judge an artefact by its key's level). Persona documents: `keyRoles.authenticator` read, every other key by relationship (VTI-KEY-191). No behaviour changes at the default. | VTI-KEY-191, 197–201 | — |
| 3 | `feat(key-roles)` | **The role model and the document.** The registry of CONVENTIONS §2.1 (role → relationship, origin by level, custody); a renderer from role keys to `verificationMethod`, relationships, top-level `keyRoles` and `keyAssurance` (with the VTI-KEY-096 and VTI-KEY-198 terms in `@context`) and CID `revoked`; fragments derived from the key; the key-role-identity check (`notKeyRoleIdentity` for level 1, never a guess). `vta/webvh/dids/update/1.0` and `rotate-keys/1.0` answer `unsupportedVersion` for a key-role identity. | VTI-KEY-070–075, 090–096, 197, 198, 150 | KEY-150 (rendering half) |
| 4 | `feat(vta)!` | **Preview plans and preview-bound step-up.** As before: `dids_plans` store, plan digest, `previewStale`, one outstanding plan per identity/role/caller, expiry sweeper that destroys pending keys; a step-up hold answered as `create/1.2` requires — a `trust-task-next-step` whose hint is an `approve-request/0.6` payload bound to type + `previewId` (no `sessionId`), or, with no `previewId`, the stored preview — never the `stepUpRequired` error `create/1.1` used; approve-response 0.7 marks the plan. Step-up policy by level (§6.5: SHOULD for a level-2 create, which this VTA takes). The plan model is `vta_key_roles::plan`; the store is `vta-service`'s (`operations::dids::plans`), keeping the crate free of I/O. | VTI-KEY-180; VTI-APV-013; CONVENTIONS §6.1–6.3 | KEY-180 (half) |
| 5 | `feat(key-roles)!` | **Role keys by level.** Level 2: derived at role paths, in the backup, `inBackups: true`, `exportable: false` except by backup. Level 3: `role_keys` keyspace (excluded from backup, census updated), the role-key KEK of §2.3 per deployment, generation of Ed25519, P-256, ML-DSA-44/65 and X25519 role keys, `ProtectionClass` reported truthfully, `neverExportable`. Both: `keys/export-secret` → `neverExportable`, `keys/set-exportability` → `notPermittedForThisKey`, `keys/revoke/0.1` → `boundToIdentifier`; native X25519 for `messaging`; every door through `key_custody`. | VTI-KEY-110, 112, 113, 116 (origin), 118, 184; CONVENTIONS §5.5 | KEY-110/118 |
| 6 | `feat(key-roles)` | **The recovery commitment (level 3).** `RecoveryCommitment` verification (PoP over the `previewId`), `custodian` recorded in custody only, own-boundary refusal, webvh commitment `nextKeyHashes = [hash(R(n+1)), hash(K)]` with `keyAssurance.recoveryCommitment = hash(K)`, the carry-forward invariant in the one function that builds a key-role log entry, the witness requirement (`witnessRequired`). SDK helper to sign a PoP; `pnm recovery-key` per §4. | VTI-KEY-116, 119, 128 (commit side), 129, 205 | KEY-116/119/128/129 (VTA half) |
| 7 | `feat(vta)!` | **`vta/dids/create/1.1` and `vta/dids/upgrade/1.0`.** Template `schemaVersion` 3 in `vta_sdk::did_templates`; serve `vta/did-templates/*/3.2`; `templateNotKeyRole`; built-in key-role templates for a VTC, a VTN, a VTA and a persona; `assuranceLevel` 2 or 3; mint per role origin and level at preview time; render; commit; apply atomically; publish (R2.1). `upgrade`: fresh keys for every tightened role, `previousKeys` retire/revoke, new routine authority, `keyAssurance`, refuse a non-raise (`assuranceLevelMismatch`), re-sign status lists, `followUp`. Audit `did.create`, `did.upgrade`. **Level 2 is reachable from here.** | VTI-KEY-095, 096, 116, 119, 146–149, 150, 184, 197; CONVENTIONS §3.5, §4 | KEY-196 row (creation and raise paths) |
| 8 | `feat(vta)` | **`keys/list`, `keys/add`, `vta/dids/update`.** As before, plus `assuranceLevel` in `keys/list` and `keyAssurance` refused in `update` (`keyMembersManaged`), witness removal at level 3 refused. | VTI-KEY-103, 150; CONVENTIONS §7, §11 | — |
| 9 | `feat(vta)` | **`keys/rotate`.** As before, plus: `recoveryCommitment` level 3 only; replacement authorized by the current recovery key (`useRecoveryKey`, `awaitingRecoveryProof`, `recoveryProof`), the quorum path only for a lost key (gated by step 12; refused until it lands). | VTI-KEY-120, 122, 124, 125, 134, 181, 184 | KEY-120–127 (rotation half) |
| 10 | `feat(vta)` | **`keys/retire` vs `keys/revoke`.** As before; `scope: boundary` level 3 only (`assuranceLevelMismatch` below it, with the deactivate-and-replace instruction). | VTI-KEY-120, 121, 123, 125, 126, 127, 128, 133, 182 | KEY-120–127 (revocation half), KEY-128 |
| 11 | `feat(vta)` | **`vta/dids/recover/1.0`** (level 3 only). As before; establish the level before recovering; route a `RecoverySigningRequest` to a `vta` custodian's DID by DIDComm/TSP where declared. | VTI-KEY-117, 128 | KEY-116/119/128 (recover) |
| 12 | `feat(vta)` | **Approvals floor.** As before, with the revised VTI-KEY-181: two approvers for a lost-key replacement and for a raise to level 3; none beyond the custodian's proof for a recovery-key-authorized replacement. | VTI-KEY-180, 181, 182, 183 | KEY-180–183 |
| 13 | `feat(vta)!` | **Passkeys are `authenticator` keys; clients.** Enrolment only on a persona, bound in `keyRoles.authenticator` (the persona's only `keyRoles` entry); `VtaClient` methods for the family; `pnm dids create --level`, `pnm dids upgrade`, `cnm dids …`, with errors that name the fix (`notKeyRoleIdentity` → "raise it with `dids upgrade`, or create a new identity"). | VTI-KEY-154, 155, 191 | KEY-154 |
| 14 | spec PR (dtgwg-vti-spec) | **Appendix F.** Move each row to *implemented* (or narrow it) with the PR numbers. | — | all of the above |
| 15 | `feat(...)` | **Second-VTA and FROST custodians** — deferred until the `vta/threshold/*` ceremony tasks are specified (CONVENTIONS §19). A crate over `frost-ed25519` (RFC 9591): dealerless DKG with transcript agreement, signing with single-use in-memory nonces, identifiable abort, refresh, liveness; shares in the excluded keyspace under the level-3 KEK; the VTI-KEY-211 boundary rules checked at group formation (no ACL subject approving at t participants). | VTI-KEY-206, 210–221 | KEY-205 row (custodian kinds) |

**Step 5, as built (level 2).** `vta_key_roles::role_keys` decides what a
change may mint (`plan_mint`): at level 2 every role is derived; a level-3
request is refused with `vta/dids:unsupportedKeyType` rather than minted
derived in place of generated. `vta-service`'s `operations::dids::role_keys`
mints at preview time through a new custody door,
`key_custody::mint_role_key` — the caller names a context and an algorithm,
the VTA allocates a fresh path under the context's base (re-checked against
every context's base) and only the public half leaves — and holds the key in
the plan as a `PendingKey` (its path and public key; no key record, no
custodian record, so nothing can use it). `activate_and_complete` takes only a
`ClaimedPlan`, writes each key's record and its custodian record
(`RoleBinding`, `role_binding:<key id>` in the `keys` keyspace, so a level-2
key and its record are in the VTA's own backup together) in one batch, then
spends the plan; a crash between the two leaves the plan claimed, never
reaped, and a retry recognises its own records. The plan sweep destroys a
reaped plan's keys through `key_custody::destroy_pending_role_keys` (audited
`did.keys.pendingDestroyed` by public key, never by path — §12's
`did.keys.destroy` is a retired key's) and keeps, with a security alert, a plan
whose keys a custodian record binds. `keys/export-secret` answers
`neverExportable`, `keys/set-exportability` `notPermittedForThisKey` and
`keys/revoke` `boundToIdentifier` for a bound key (CONVENTIONS §5.5).

Decided in step 5:

- **The `messaging` key is the X25519 image of an Ed25519 key derived at its
  own fresh path, for it alone, and published nowhere** — which VTI-KEY-184
  (as narrowed) and CONVENTIONS §5.1 permit — not decision 4's native X25519
  derivation. Every existing secret door (the DIDComm and TSP resolvers,
  `RecordKey`) re-derives X25519 this way, so a native derivation would need a
  derivation marker carried through each of them; this keeps one way. Decision
  4 is narrowed accordingly.
- **The update key's successor is minted as a key of its own** (`KeySlot::Successor`),
  derived at its own path, so the commitment a method writes (webvh
  `nextKeyHashes`) names a key the VTA already holds a record for once applied.

Left for later steps: level 3 (the `role_keys` keyspace, the role-key KEK,
generated keys, `ProtectionClass`).

**The use gates on a bound key** landed before step 7
(`vta_key_roles::key_use`, applied by `key_custody::require_key_use`): an
`attestation` key signs only an attestation artefact of its own identity
(VTI-VTA-009), and only through `vta/dids/attest/0.1`
(`operations::did_attest`), which parses one (the Appendix F row for
VTI-VTA-009 / VTI-KEY-111 is narrowed accordingly, dtgwg-vti-spec#189); an
`update` key signs only its own
identity's history (VTI-KEY-113); an `operational` key signs through the
general doors and its identity's messaging, never a history entry; a
`messaging` key serves only its identity's messaging. The signing oracle's
chokepoint (every `keys/sign*` task and a room's credentials), the holder-key
doors, the vault entry signer, the collection loader and the `did:webs` signer
call it; a `keys/sign*` refusal is each task's `failedPrecondition`. Building a
new `did:webvh` from caller-named keys refuses a bound key outright
(`require_unbound`). Not gated by role, because no caller chooses the key:
the VTA's own keys (`self_keys` — its boot-time DIDComm/TSP secrets) and
`derive-and-sign*`, confined to `m/26'/9'`; but the internal loaders refuse an
`update` and an `attestation` key (`require_internally_loadable`). The
`did:webvh` key-role update of step 8 calls the gate with
`KeyUse::HistoryEntry`, and a VTA whose own identity is at level 2 or 3 issues
its credentials and provisioning's authorization credential through the
attestation door, from their caller, rather than the self-key signer
(post-quantum design note, step 9 slice 4).

**Step 7, as built (level 2, creation).** The pinned versions are
`vta/dids/create/1.2` and `vta/did-templates/*/3.2` (template `schemaVersion`
3), so the row's `create/1.1` reads as 1.2.

- `vta_sdk::did_templates`: `schemaVersion` 3 is a *key-role template* — a
  `keyRoles` layout, no `keys`, no key member or key placeholder in its
  document (`validate::check_key_roles`). `render()` refuses one;
  `render_key_role_document` renders its non-key members. Built-ins
  `vtc-key-roles`, `vtn-key-roles`, `vta-key-roles` (attestation, operational,
  messaging, update; `keyAssurance.minimum: 2`) and `persona-key-roles` (no
  attestation), kept out of `BUILTIN_NAMES`, which callers walk to render
  level-1 documents. `vta/did-templates/*/3.2` is served beside 3.1; only 3.2
  stores or returns a v3 template.
- `operations::did_webvh::key_roles`: the preview checks context (`notFound`
  for one the caller cannot reach), `KeyMint`, eligibility and
  `methodParameters`, the level (level 3 `unsupportedKeyType`; a recovery
  commitment at level 2 `assuranceLevelMismatch`), the template
  (`templateNotFound`, `templateNotKeyRole`, `assuranceLevelBelowTemplate`) and
  the layout (`notApplicableToRole` for `authenticator`, or one missing
  operational / messaging / update). It mints every key pending
  (`mint_pending`), renders the document (`vta_key_roles::render`), and **signs
  the first log entry at preview time** with the new update key, committing its
  successor. The entry, and for a hosting service the URI it reserved, are the
  plan's `prepared` artefact: the preview shows the exact DID and document, the
  approval binds them, and an apply never computes a second identity (the SCID
  is not deterministic across attempts). A hosting service therefore reserves
  a path at preview; an abandoned preview leaves that reservation to the host's
  own expiry.
- The apply (same request plus `previewId`) is held for the plan-bound step-up
  at level 2 (`dids_step_up::hold_for_step_up`), except under a service's
  `context-did-create` (decision D5 below); once approved it claims the
  plan, **publishes first** (hosting service, or `selfPublish` artefacts), then
  commits locally — DID record and log, the update-key handles, then the keys'
  records with the plan spent (`activate_and_complete`) — and audits
  `did.create`. A failed publish releases the claim. An apply that dies after
  publishing leaves the plan `Applying`; the same request resumes it once
  `APPLY_LEASE_SECS` have passed (`Plan::check_resume`, `PlanStore::resume`) and
  republishes the same entry. A request with no `previewId` and no `dryRun` is
  held with the preview (`hold_with_preview`).
- `witnesses` and `scidAlsoKnownAs` / `presentAs: scid` are refused
  `methodParameterUnsupported` rather than dropped.
- `vta/dids/create/1.2` is `Keyed` in `vta_sdk::retry_safety`.

**Not yet:** `vta/dids/upgrade/1.1` (a raise needs the webvh update path, whose
new update key is constrained to the committed `nextKeyHashes`), and the use
gates on bound keys above, built separately; this step must not merge before
them. (The raise was built in step 8c-iii, below.)

**Services at level 2, slice 2, as built (provision-integration mints
key-role templates).** `provision/integration` accepts a `schemaVersion` 3
template and creates a level-2 `did:webvh` integration through the creation
above — `did_webvh::key_roles::create_provisioned_identity`: the same checks
`create_key_role_identity` makes (context access, `KeyMint`, eligibility,
`methodParameters`, the level floor and the layout), the same `preview` (keys
minted pending, the first entry signed by the new `update` key, its successor
committed), then claim, publish (hosting service, else serverless at `URL`)
and commit. No wire member changes; `DID_METHOD=webs`, `DID_METHOD=scid` and
`SCID_ALSO_KNOWN_AS=true` are refused before anything is minted.

- **The step-up (decision D5).** VTI-KEY-180 says a step-up SHOULD precede a
  level-2 creation. A provisioning already rests on the operator's
  out-of-band context grant to the holder, and that grant counts as the
  step-up **when the holder presents it itself**: the caller is the holder
  the signed request names (`auth.did == request.holder()`), and the plan is
  claimed without a step-up. A standing context admin (or super-admin)
  relaying a request another key signed holds a grant of its own, not the one
  made for this provisioning: it is refused (`Forbidden`) before anything is
  minted, naming the two ways forward — grant the holder the context and let
  it send its own request, or create the identity with `vta/dids/create`,
  which holds for the step-up. (The provisioning wire has no step-up hold, so
  a relayed request cannot take one; the offline `vta bootstrap
  provision-integration`, which relays as the local CLI principal, is refused
  the same way.) `vta/dids/create` waives the step-up in one case, a service
  entry whose `context-did-create` makes the identity the primary DID of a
  context that has none (VTI-CTX-043; `key_roles::service_grant`): the
  capability is for opening contexts unattended. The claim records the entry
  (`Plan::service_entry`), so a resend or the reconciler finishes under it. Relaying a
  holder's request stays with provision-integration —
  `create_provisioned_identity` takes a
  `provision_integration::ProvisioningGrant`, made only by
  `ProvisioningGrant::for_holder`, whose field is private to that module.
- **Resumable (R2.1).** After the preview and before the claim, the creation
  is recorded in `dids_plans` as `provision:<holder>\0<request id>` (the
  request's signed nonce): the plan's `previewId` and the identity it
  creates. A resubmission of the same signed request reads it and never mints
  a second identity: a plan never claimed (or handed back after a failed
  publish) is claimed; a claimed one is refused while its lease
  (`APPLY_LEASE_SECS`) may still be live, then resumed, publishing the same
  entry again and committing; a committed identity (plan spent, DID record
  present) is returned as created and sealed; only a plan that lapsed or was
  set aside unpublished is minted afresh. The record carries the request's
  digest, and a request whose id was first used for a different request is
  refused `previewStale` on every branch, a committed identity's included
  (#3378 re-review, L-C). Once the bundle is sealed the record keeps it
  (`sealed`, an hour) and the same request gets that bundle again, never one
  sealed again (L-A); the record is written by compare-and-set before the
  nonce is spent (the seal itself only checks the nonce is unspent), so a
  racing copy finds the first answer and returns it (L-B), and a process that
  dies between the seal and the record leaves the request answerable. The
  storage sweeper drops expired answers (`sweep_sealed_provisions`), spending
  the request's nonce first (#3387 review, L3), so an answer whose response
  and nonce spend were both lost is never followed by a second mint; a request
  whose nonce is spent and whose answer is gone is refused before anything is
  minted. Copies of one request racing are serialised from reading the record
  to the claim, so the second resumes the first's plan rather than
  superseding it. An admin rollover — the claim rotation of the holder's
  bootstrap entry (`claimBy`, VTI-CLT-014) onto its successor
  (`acl::rotate_claim_onto`, VTI-CLT-029), or the holder's retirement —
  happens only once the answer is recorded (#3387 review, S1; L-D): the
  rotation is checked in full before the seal (`acl::check_claim_rotation`)
  and written after the record
  (`provision_integration::rollover`), from a `rollover:<holder>\0<request
  id>` row written in the same batch as the answer. So a lost response is
  fetched again by the holder, which still authenticates, and the
  resubmission performs the owed rollover once. The limit: a response lost
  *after* the rotation cannot be fetched again, since the holder's entry
  moves off its key in one atomic step (VTI-CLT-025). A rollover that fails is alerted,
  audited and recorded (`attemptedAt`), and the reconciler retries it each
  pass (`rollover::settle_pending`); one never attempted (the process died) is
  performed after `ROLLOVER_GRACE_SECS`, leaving the holder that long to fetch
  its answer (L1). A failure between the commit and the seal is audited
  (`provision.integration` failure) and logged naming the live DID.
- **Abandoned creations** (#3378 review, S2). `PlanStore::stalled` returns
  creation plans too. The reconciler (`reconcile_creation`) leaves one until
  its claim is `APPLY_LEASE_SECS + CREATION_GRACE_SECS` old, then: a DID
  record here means the commit stopped after its publish, so it finishes the
  commit; a self-published creation (whose entry leaves the VTA only in the
  answer) is set aside, and the plan sweep destroys its pending keys. A hosted
  one is set aside only on positive evidence of absence (#3387 review, M1):
  `did/info` names no head **and** the public log URL answers not-found, on
  two reads at least `CREATION_GRACE_SECS` apart with nothing else read
  between (`judge_creation`, the `absent:<previewId>` row). Any other reading
  — a head, any served log content, an error, a missing URL — is Waiting or
  Published, and resets the wait. One whose host serves its entry is kept,
  claimed, and alerted (`Reconciled::Published`), never dropped — the same
  request commits it. A creation (here or through `vta/dids/create`) whose
  publish was attempted and then handed back or lapsed is never reaped on the
  lapse alone (#3387 review, L2): the attempt is counted before the publish
  (`publish_counted`), the plan sweep keeps such a plan, and the reconciler
  reads its host (`reconcile_released_creation`) — held again as a stalled
  claim when the host serves it, reaped only once its absence is confirmed. `vta key-roles plans discard` takes
  a stalled creation only when nothing can have published it (self-published,
  not committed); a hosted one is left to the running reconciler, which reads
  the host.
- **Authority.** Otherwise unchanged: an admin of the target context (a
  super-admin included), who is also the holder. The specification makes no level-2 creation super-admin only;
  the separate rule that a VTA whose own identity is at level 2 signs the
  authorization credential through `vta/dids/attest` (`sign-attestation`)
  still applies, and is about the VTA's level, not the integration's.
- **The bundle.** `SealedPayloadV1::TemplateBootstrapKeyRoles`, additive: the
  integration's keys by role (`RoleKeyMaterial`) — the `operational` and
  `messaging` keys only, ML-KEM-1024 included when the template has it, each
  read back through `get_key_secret` on the sealed channel — plus the
  document (`keyRoles`, `keyAssurance`) and the `did.jsonl`. Never the
  `attestation` or `update` key or the committed successor (VTI-VTA-033,
  VTI-KEY-110, VTI-KEY-111, VTI-KEY-113, VTI-KEY-115): those are
  never-exportable and stay in the VTA, which keeps the DID's history.
  Producer, opener and both `bootstrap open` printers run
  `RoleKeyMaterial::check_deliverable`; the producer also checks each key's
  `publicKeyMultibase` against the method the document publishes under its
  id. The private keys travel as `SealedPrivateKey`, and the pair-shaped
  copies a consumer that predates key roles reads (`SlotKeyPair`,
  `SecretEntry`) are zeroized on drop. The bundle seals at the version the
  request names (v1, v2 or v3).
- **Consumers.** `vta_sdk::provision_client::response_to_result_v2` accepts
  the variant: `ProvisionResultV2::role_keys` carries the full set, and the
  pair an older consumer reads is lifted from it (operational as the signing
  key, X25519 messaging as the key-agreement key). The VTC's setup consumes
  such a bundle, but its default template is unchanged: a level-2 VTC has no
  attestation key to sign credentials with until slice 3, and its local
  derivation root would be its operational key (VTI-KEY-114).

**Step 8, split.** Its tasks are not one change. `keys/list` reads; `update`,
`keys/add` and `upgrade` each append a key-role log entry — under did:webvh
every entry reveals the committed update key, signs with it (through
`key_custody::require_key_use` with `KeyUse::HistoryEntry`) and commits a fresh
successor minted pending in the entry's plan — so they share a foundation that
`keys/list` does not need. Step 8 is therefore three PRs: **8a** `keys/list`;
**8b** the key-role log append and `vta/dids/update`; **8c** `keys/add` and
`upgrade` over it.

**Step 8a, as built (`keys/list`).** Only `vta/dids/keys/list/1.1` is served:
no client sent 1.0, and decision 8 takes the break (1.0's `KeyType` cannot name
`mldsa87`). `vta_key_roles::listing` is the public projection, read from the
verified log oldest first: each role's keys from `keyRoles` (never guessed; a
level-1 head is `notKeyRoleIdentity`), `active` keys in document order, then —
with `includeEnded` — `retired` ones, and a `revoked` method the document still
lists always; the `update` role is the head's update keys in force (`active`)
and its `nextKeyHashes` (`committed`, no public half), `recoveryCommitted` when
the declared recovery commitment is among them. The level is
`establish_levels`' over the log (VTI-KEY-199). `operations::did_webvh::key_roles_list`
answers `notFound` alike for an absent and an unreachable identity, refuses the
`monitor` role (`permissionDenied`, a narrowed cell), refuses an ineligible
method `methodNotEligible`, and adds custody — from the key's `role_binding`
and key record — only for a context `admin` or `super-admin`. Every refusal is
audited `did.keys.list`. `includeHistory` answers `rotations: []` and no
`pending` key is listed: nothing served yet records a rotation or previews a
change to an existing identity; 8b and 8c add both.

**Step 8b, as built (the log append and `update`).** `vta/dids/update/1.1` and
`1.2` are both served (1.2 differs only in the `KeyType` a preview may name).
The shared step is `operations::did_webvh::key_role_append`; `update` is
`operations::did_webvh::key_roles_update` over it.

- **What every entry does.** It reveals the update key the head committed —
  found among the identity's own `update` custodian records by hash in the
  head's `nextKeyHashes`, never by a path or key id a caller names — is signed
  by it, and commits a fresh routine successor (VTI-KEY-116, VTI-KEY-124). The
  successor is minted at **preview** time through `mint_pending` /
  `key_custody::mint_role_key` (`has_context_access`, refusals audited), held
  pending in a plan whose subject is the identity (`PlanSubject::Identity`),
  roles `[update]`, `base_version_id` the head; the sweep destroys it if the
  plan lapses.
- **Signing at apply, not preview.** Unlike a creation, whose DID derives from
  its first entry, an update's entry is signed only once the plan's step-up is
  approved and the plan claimed: nothing the identity's update authority signs
  exists before a human approved it (VTI-KEY-180). The approval still binds
  everything that matters — the document, the key revealed, the successor
  committed; only `versionTime` (and so the `versionId`) is fixed at signing.
  The signature goes through the signing chokepoint:
  `keys::sign_history_entry` → `sign_payload_bytes` with
  `KeyUse::HistoryEntry { did }` (a new parameter of the chokepoint; every
  `keys/sign*` door and a room's credentials pass `GeneralSigning` as before),
  so `key_custody::require_key_use` admits only an `update` key bound to that
  identity and audits a refusal with `security_alert`. `sign_history_entry`
  and the append go through `key_custody::require_bound_key_use` first, which
  refuses an **unbound** key too (deny by default): `require_key_use` passes
  unbound keys because level-1 doors (a `did:webs` key event, a collected
  identifier's messaging) legitimately use them, and these doors serve
  key-role identities only. The bytes are signed by
  custody's record key through `vta-signing` and recorded `keys.sign` (detail
  `historyEntry did=… base=… previewId=…`) before the signature leaves. The
  operation also checks the key itself before building anything.
  `didwebvh-rs` builds the `eddsa-jcs-2022` proof around that signer; log
  proofs and update keys stay Ed25519. The whole log with the entry is verified
  before it leaves.
- **Crash safety (R2.1), the plan as the anchor.** Claim (`Applying`, never
  reaped) → sign → hold the signed entry in the plan
  (`PlanStore::set_prepared`) **before** publishing → publish the full log →
  commit locally (log, record, published marker — each idempotent; the base
  version's webvh key handles superseded) → `activate_and_complete`
  (successor's key record with `KeyPurpose::DidUpdate` and its
  `role_binding`, then the plan spent). A resume (same request, after
  `APPLY_LEASE_SECS`, even past the plan's expiry) republishes the *same*
  entry, never a second one. A refused or timed-out publish is not taken at
  its word, and neither is a read-back that does not confirm (R1.1: a failed
  send may still land): the host's head is read back (`did/info`); serving the
  entry, the apply goes on; serving anything else — the base, nothing, no
  answer — the plan stays claimed and the caller is told to resend. A plan
  that **holds a signed entry** (`Plan::holds_signed_entry`) is never
  released, aborted or reaped, whatever its state, so the successor its entry
  commits to is never destroyed. While any plan for the identity is in flight
  (`Plan::is_in_flight`: `Applying`, or holding a signed entry), every other
  preview or apply of it is refused: the claimed one may already have revealed
  the very key the other would, and two entries at one version are a fork
  (CONVENTIONS §6.4). The refusal names neither the other caller nor its
  preview; only a caller's own earlier change is named, by `previewId`, so it
  can resume it.
- **No webvh key handles, and the single-key path refuses.** A key-role
  identity gets no webvh key handles, at creation or update: handles are what
  the single-key update path (`update::run_update`) signs with, and they would
  be a second way to the update key around the `HistoryEntry` gate, the bound
  step-up and the in-flight rule. `run_update` — the one choke point of
  `webvh/dids/update`, `rotate-keys`, agent names, passkey-VM enrolment and
  revocation, the room anchor and the service patchers — refuses a key-role
  identity in the operation (`UpdateDidWebvhError::KeyRoleIdentity`,
  `malformedRequest`; audited `did.update` denied, `code=keyRoleIdentity
  path=single-key`, logged `security_alert`), failing closed when the head
  cannot be read; `rotate_did_webvh_keys` refuses it before minting anything
  too. The `webvh/*` transport's own refusal stays as the first answer.
  `pre_rotation_count` is the single-key path's setting and is not set.
- **`update` itself.** Context `admin` / super-admin (`notFound` alike for
  unreachable or absent, `permissionDenied` for a reader in the context);
  `notKeyRoleIdentity` for level 1; `versionConflict` on `expectedVersionId`;
  `methodParameters` validated against the profile, then **every member
  refused** `methodParameterUnsupported`: `witnesses` because there is no
  witness collection for key-role entries yet (level 2's VTI-KEY-129 is a
  SHOULD this VTA already reports unmet with the `noWitnesses` warning, so
  this is not a new divergence), `watchers` and `ttlSeconds` because of the
  specification gap below; level 3 refused `assuranceLevelMismatch` (this VTA
  updates level 2 only); a document changing `verificationMethod`, a relationship,
  `keyRoles`, `keyAssurance` or their `@context` terms refused
  `vta/dids/update:keyMembersManaged` (`vta_key_roles::update`); a request
  changing nothing but the update key refused `malformedRequest` (that is
  `keys/rotate`). `documentNotWritable` is unreachable under did:webvh and
  baselined. Every outcome is audited `did.update`, a stored preview
  `did.keys.preview`. `Keyed` in `retry_safety`.

**Specification gap: a preview cannot show a method-parameter change.**
`IdentityChangePreview` (`vta/dids/_shared/0.3`) has members for the document
and for key movements, but none for a change of `watchers`, `ttl` or
`witnesses`. A step-up approves the preview (VTI-KEY-180), so an approver
would approve a change it cannot see — disarming the watchers, say. This VTA
therefore refuses every `methodParameters` member of `update` with
`methodParameterUnsupported` ("may not change after creation" is the closest
declared meaning) and changes only the document. It is a refusal, not a
silent behaviour, so no Appendix F row; the fix is upstream — a
`methodParameters` member (before / after) of `IdentityChangePreview` — and
then `EntryChange` regains the fields with their preview.

**Follow-ups of 8b:** the in-flight check scans every plan
(`PlanStore::in_flight_for`) — fine while the sweep keeps the keyspace to live
previews, an index by subject if not; an entry whose post-publish schema check
fails answers `internalError`, not a declared code; the revealed (spent)
update key stays `KeyStatus::Active`, since the key status model has only
`Active` / `Revoked` — `committed_update_key` never selects it again, because
it is no longer in the head's `nextKeyHashes`, but a `retired` status would
say so in the record.

**Deferred to 8c:** `keys/add` and `upgrade` over the same append (each only
decides its `EntryChange` and the keys it mints beside the successor); witness
collection for key-role entries; resuming a stuck `Applying` plan at boot or
from a sweeper rather than only by the caller resending (done in 8c-ii); `keys/list` showing a
pending plan's keys and `rotations` (an update records the movement of the
update key in the log, which `includeHistory` can now read).

**Step 8c-i, as built (`keys/add`, `keys/list`'s pending keys and changes).**
`vta/dids/keys/add/1.1`, `1.2` and `1.3` are served
(`operations::did_webvh::key_roles_add`); 1.1 and 1.2 differ only in
`KeyType`, so a 1.1 request naming `mldsa87` is refused
`vta/dids:unsupportedKeyType` rather than answered with a type its response
cannot name.

- **Declared codes (CONVENTIONS §17).** The task reaches two family codes
  that 1.1 and 1.2 do not declare: `methodNotEligible` (a held identity under
  a method with no key-role profile, such as did:key) and
  `assuranceLevelMismatch` (a level-3 identity, to which this VTA, with no
  role-key KEK, could add only a derived key — a lower level). 1.3 declares
  both (tt-tf #1538) and is sent them. A 1.1 or 1.2 caller is sent the code
  its version declares for the same refusal (`key_roles_add::as_declared`):
  `notKeyRoleIdentity` (such an identity was not, and cannot be, created with
  key roles) and `unsupportedKeyType` ("cannot be minted for the role's
  custody", which is this VTA's position at level 3, and the code `create`
  sends for a level-3 request). No version emits an undeclared code, so no
  Appendix F row is needed. The audit row records the code that was sent.

- **The apply is shared.** `key_role_append::claim_and_append` is the step-up
  hold check, claim, resume past the lease, the release of a plan whose change
  cannot be built, and the append, for every task over the log; `update` and
  `keys/add` each give it only a closure building the `EntryChange` from the
  claimed plan. `keys/add` publishes the plan's **own** document — the one the
  approver was shown — never one recomputed at apply.
- **What `keys/add` mints and publishes.** At preview, through `mint_pending`
  (so `key_custody::mint_role_key`, `has_context_access`, refusals audited):
  the added key, at the role's level-2 origin (derived) and an algorithm
  CONVENTIONS §2.2 admits for the role — ML-DSA-44/65/87 or Ed25519 for
  `attestation` and `operational`, X25519 only for `messaging`; anything else
  `unsupportedKeyType`, never substituted (VTI-KEY-184) — and the update
  successor (Ed25519). The document is re-rendered with the key
  (`vta_key_roles::add::add_key`: level 2 only, the head must round-trip
  through the renderer, the key goes after its role's last key, revoked
  methods stay last). The preview names all three changes — `addKey`,
  `rotateUpdateKey`, `commitUpdateKey` (VTI-KEY-180). On activation the added
  key's record (`KeyPurpose::DidVerificationMethod`) and `role_binding` are
  written beside the successor's; an operator `label` rides in the plan's
  `PendingKey` (a new optional field) and becomes the key record's label.
- **Authorization (CONVENTIONS §7).** `operational` and `messaging`: a context
  `admin` (read through `has_context_access`) or super-admin; `attestation`:
  super-admin only; `update` and `authenticator`: `notApplicableToRole`.
  Unreachable is `notFound`, a reachable caller without the cell
  `permissionDenied`. The bound step-up is taken for every role (MUST for
  `attestation`, SHOULD — taken — for the others); the quorum §6.5 recommends
  for `attestation` is step 12's floor. Level 3 is `assuranceLevelMismatch`.
  Every outcome is audited `did.keys.add` (a refused `attestation` addition
  logged `security_alert`), a stored preview `did.keys.preview`. `Keyed` in
  `retry_safety`.
- **`keys/list`.** The custody projection lists each live plan's keys
  (`pending`, `rotationId` = the plan's `previewId`, no `publishedInVersionId`)
  in their roles, and, with `includeHistory`, `rotations` is the plans awaiting
  their approval (`pendingApproval`, with `initiatedBy`) followed by every change
  the verified history records, role by role, newest first
  (`vta_key_roles::listing::rotations`: the update role's movement each
  entry — `recovery` when a recovery commitment was spent — and an added,
  replaced or revoked method of the other roles, `addition` / `planned` /
  `compromise`). The public projection states neither pending keys nor plans.
  Only a `Pending` plan whose bound step-up is unanswered is `pendingApproval`.
  An approved plan, or one being applied, is in none of `KeyChangeState`'s
  states: it is not awaiting approval, and nothing of it is published, so it
  is not `staged`. It is left out of `rotations` until the history lists its
  published entry, and its keys stay listed `pending` under its `rotationId`.

**Step 8c-ii, as built (a stalled change: the reconciler and the operator
escape).** A plan left `Applying` held the identity until its own request was
resent; a caller that never resends wedged the identity, and VTI-KEY-182
requires that a revocation for compromise not be blocked by a pending change.
`operations::did_webvh::key_role_reconcile` adds two ways out. Neither signs
anything: an entry, if the plan holds one, was signed under the approval the
plan carries and is the only entry either will publish.

- **The reconciler** (in the service, spawned at start: first pass after 30 s,
  then every minute). Each identity plan claimed longer ago than
  `APPLY_LEASE_SECS` is taken over (`PlanStore::take_over`: a compare-and-set
  re-stamping the claim, under the identity's `DID_UPDATE_LOCKS` entry, so a
  live apply finishes first and a resending request and the reconciler cannot
  both win) and settled: no held entry → released with its approval (nothing
  signed, nothing published); local head = the entry → commit (idempotent) and
  activate; local head = the base and self-published → commit and activate
  (the entry never left the VTA); hosted and the host serves the entry →
  commit and activate; the host serves the base → publish the same full log
  again while fewer than `REPUBLISH_ATTEMPTS` (5) attempts are recorded, the
  applying request's own included (a caller's resend still publishes past the
  cap, and records its attempt, which moves the evidence window on); no answer
  → wait; any other head, local or hosted → left, `security_alert`. Audited
  `did.keys.reconcile`; a plan stuck past its attempts or diverged alerts and is
  audited once, then at most daily. Every time is read from the clock when it
  is stamped (the claim, the host read, the attempt immediately before the
  send), never once per pass. A caller's resend after the reconciler completed
  the change is `previewStale`; it reads the result with `keys/list`.
- **What is recorded** (`obs:<previewId>` in `dids_plans`,
  `plans::Observation`): every publish attempt — the apply's and the
  reconciler's — counted **before** it is sent, so a crash after the send
  still counts it; the last version the host was read serving, with when; the
  last alert. Dropped with the plan; the sweep drops orphans.
- **The operator escape** (offline, VTA stopped): `vta key-roles plans list`,
  and `vta key-roles plans discard <previewId> --reason …`. `discardable`
  refuses within the lease, when the identity's local history holds the entry
  (it is completed by starting the VTA, never discarded), when the local head
  is neither base nor entry, and — hosted — unless a publish attempt is
  recorded and a read of the host serving the **base** was recorded at least
  `DISCARD_QUIESCENCE_SECS` (600) after it; a host serving the entry or
  anything else refuses too, and so does an entry with no recorded attempt
  (one signed before attempts were recorded may have been sent at any time).
  Self-published needs only the local head at the base. Since the reconciler
  reads before it sends, that evidence exists only once its attempts are
  spent. A plan whose identity is no longer held is discarded only with
  `--identity-missing`, and its keys are destroyed at once: there is no
  identity to fork.
- **Quarantine, not destruction (R1.1).** A publish sent through a messaging
  transport may be delivered after any read-back. Destroying the successor at
  the discard would turn such a late landing into an identity committed to a
  key nobody holds — unable to publish again, even the revocation for
  compromise VTI-KEY-182 says must never be blocked, and contradicting
  VTI-KEY-180's "exactly the previewed change or nothing". So the discard is
  one compare-and-set moving the plan, its entry and its keys intact to
  `quarantine:<previewId>` (`PlanStore::quarantine`), then the audit row
  (`did.keys.discard`, actor break-glass, with base, entry, caller, attempts,
  host head, reason and each pending key's derivation path — never key
  material; undone if the row cannot be written), then a `security_alert`. A
  quarantined plan holds the identity against nothing, and its keys are never
  signed with or activated. Each reconciler pass judges it: the host serves its
  entry after all and the local head is still the base → **adopted** (back to
  a claimed plan, committed and activated in the same pass); the local head
  moved past the base to a different entry — committed, when hosted, only once
  the host confirmed it, so the quarantined entry can never be served →
  **superseded**, keys destroyed through `key_custody`, row dropped; otherwise
  kept. **For step 10:** a revocation for compromise must not wait on a
  pending change (VTI-KEY-182). A merely `Pending` plan is superseded, and
  an in-flight one is set aside when the revocation is applied (step 8c-iv,
  below).
- **A claimed plan the identity moved past is superseded (#3237).**
  A quarantined plan holds nothing, so a change B can be built on the same
  base. If the quarantined entry then lands late and is adopted, B's base is
  behind the local head, and the host can never serve B: hosted entries are
  committed locally only once the host confirmed them. Left `Diverged`, B
  would hold the identity against every change for ever, including a
  compromise revocation (VTI-KEY-182). So `settle` treats a claimed plan whose
  local head has moved past its base onto a different entry as superseded. It
  moves the plan to quarantine in one compare-and-set, destroys its pending
  keys through `key_custody`, drops the row and alerts with `security_alert`.
  - "Moved past" means the base is an entry of the head's own verified log
    with a later entry after it, and the plan's own entry is not in the log.
    A head behind the base, a log that does not contain the base, or a line
    that cannot be read stays `Diverged`, for an operator.
  - `settle_quarantined` judges a quarantined plan by the same rule.
- **An unreadable held entry is kept, not destroyed.** A quarantined plan
  holding an entry this build cannot read is not "nothing signed": the entry
  may still land. So it is kept with its keys, and an alert is raised;
  `prepared: None` alone counts as nothing signed.
- **A host's word for its head is not enough (#3239 review).** Adopting a
  quarantined entry, or completing a claimed one because the host names it as
  its head, can end in another plan's keys being destroyed. So before either,
  the reconciler reads the log the host serves at its record's `didUrl`, where
  resolvers read it (`WebvhHostClient::served_log`). The URL is vetted as a
  peer endpoint and read through the hardened foreign-fetch client, capped at
  4 MiB. The reconciler acts only if that log is exactly the local log with
  the entry on top. A host that names an entry it does not serve gets nothing
  adopted or completed, and nothing is destroyed.
- **Audit.** A superseded plan's `did.keys.reconcile` row records
  `base=`, `entry=` and `head=`, whether it was quarantined or claimed. The
  `security_alert` is raised after its keys are destroyed. An unreadable
  quarantined entry is alerted and audited (`outcome=kept
  reason=unreadableEntry`) once, then at most every `REALERT_SECS`.
- **Which destroyed pending keys stay derivable.** A *discarded* plan's
  `did.keys.discard` row records each pending key's `context/path@seed`. This
  is deliberate, so that a quarantined successor can be recovered. Once such a
  plan is superseded, its keys are "destroyed" only in that their handles are
  dropped from the plan: anyone holding the seed and the audit log can derive
  them again. A *claimed* plan superseded directly (`supersede_claimed`) was
  never discarded, so no row records its paths, and `did.keys.pendingDestroyed`
  records only public keys. Either way the keys were never published or
  activated, which is why this is acceptable. Do not rely on this kind of
  destruction where key destruction is a requirement (compare VTI-KEY-125).

**Step 8c-iv, as built (#3240: a stuck plan never blocks a revocation for
compromise).** Three states of a claimed plan holding a signed entry were
left `Diverged` (or erred on every pass), and both `refuse_in_flight` and
`discardable` refused while they stood, so a revocation for compromise waited
on them, against VTI-KEY-182:

1. the local head is the base, and the host names a version that is neither
   the base nor the entry. A lying or broken host can cause this whenever it
   likes;
2. the local head is behind the base, or the base is missing from the local
   log (after a restore, say);
3. the held entry cannot be read by this build.

**Design: shape (a) — the revocation supersedes the stuck plan**, with an
audited operator exit for each state as well. A revocation removes authority
and cannot gain any (the specification's rationale for VTI-KEY-182), so it
takes no evidence about the stuck plan: it sets it aside, and the quarantine
rules decide the plan's keys afterwards.

- **Who asks.** A change carries a `key_role_append::ChangePurpose`: `Routine`,
  or `CompromiseRevocation`. Today the latter is `vta/dids/upgrade` with
  `previousKeys: revoke` (its `compromisedSince` is the compromise). Step 10's
  `keys/revoke` will pass it too, through `claim_and_append_for`.
- **Preview.** `refuse_in_flight_for` lets the revocation through (the plans it
  passes are logged), and `PlanStore::preview_with_id_for(.., past_in_flight)`
  holds it even beside an applying plan of the same caller and role (no
  `rotationInProgress`). Nothing is set aside at preview: it has no approval.
- **Which plans.** Every other plan in flight for the identity, whatever role
  it changes. VTI-KEY-182 speaks of "a pending, staged or overlapping change
  *to the same role*"; this is broader, by choice rather than by the
  requirement: the identity has one linear log, and any plan in flight holds
  the version the revocation needs.
- **Apply, in two halves (#3242 review).** Once its one approval is given
  (VTI-KEY-182 allows no more), and under the identity's update lock:
  1. **Before it signs**, after its own head checks (`VersionMovedPast`, or on
     a resume the head being its base or entry),
     `key_role_reconcile::prepare_for_compromise` runs every check that can
     refuse it past the plans, and changes nothing:
     - a plan whose entry is in the local log but not at its head refuses it.
       That entry is committed here and is never set aside;
     - the fork guard below.

     A plan whose entry is the local head (the apply died before activating)
     is completed, as the reconciler would complete it.
  2. **Once its entry is signed** and matches what was approved (the raise
     door and the preview binding both passed),
     `key_role_reconcile::set_aside_for_compromise` quarantines every other
     plan in flight with its entry and keys, as a discard would quarantine
     it. It re-runs the checks first, locally only (#3242 re-review). The
     host is read only in the first half, and what that read established
     (`CompromiseClearance`) is carried over under the same lock, so a
     transient host failure cannot refuse a revocation whose signature is
     spent. It is all or nothing:
     - each plan is audited `did.keys.discard` with
       `reason=compromiseRevocation supersededBy=<previewId>`, the caller and
       each pending key's path, and logged with `security_alert`;
     - if a plan cannot be quarantined or audited (a refusal or a storage
       error alike), every plan that may have been quarantined is put back
       and the revocation is refused;
     - if the revocation's entry is then not held, `undo_set_aside` puts them
       back, audited.

     The undo is exact. Each plan goes back to `plan:` as it was, with the
     outstanding-plan (`open:`) rows the quarantine removed, so it again
     refuses routine changes with `rotationInProgress`. The sweep drops an
     observation only when its plan is neither in `plan:` nor quarantined (one
     compare-and-set on both), so what was recorded of a plan survives.

     A raise whose set-aside fails after it signed is set aside itself, as a
     mismatched raise is (#3241), naming the rotate-then-raise recovery. Its
     key's one admission is spent, so released it could only be refused at
     the door.

  A revocation refused **before its entry is held** therefore sets nothing
  aside. One refused after (the host refusing the published entry) leaves the
  plans set aside, by design: its entry is held and resumed (R2.1). Before
  this, a revocation refused after the set-aside (`VersionMovedPast`, a
  signing failure, the raise door) left unrelated plans quarantined, and the
  keys of those that had signed nothing were destroyed on the next pass.

  **Fail safe: the `aside:` mark.** Each plan is quarantined with a mark
  naming the revocation, in the same compare-and-set
  (`PlanStore::quarantine_aside`). The mark is dropped in the write that holds
  the revocation's entry (`PlanStore::set_prepared_past`), or by the plan
  being put back. A marked plan is never judged by the quarantine rules, so
  its keys are never destroyed. The reconciler puts it back on each pass
  (`Reconciled::Restored`), with a `security_alert` while it cannot. So a
  plan the undo could not put back (a storage error), or one left by a crash
  between the set-aside and holding the entry, is restored rather than lost.
  `undo_set_aside` tries every plan and names those it could not put back.
  The alternative, keeping such a plan until an operator acts, was rejected:
  the plan was set aside for a revocation that did not happen, so putting it
  back is always what the operator would do.

  **The reconciler judges what is there under the lock.** It lists the
  quarantined plans before taking an identity's update lock, then reads each
  row again under the lock (`settle_quarantined`). A plan put back in the
  meantime, by an undone set-aside or an undone discard, is no longer
  quarantined, and nothing of it is destroyed. Before this, the listed copy
  was judged and its keys destroyed before the compare-and-set that would
  have failed. The offline discard takes the same lock.

  Nothing more is needed from the host, because nothing is destroyed. The
  quarantine rules then decide: adopted if the host serves the entry exactly
  while the local head is still its base; superseded once the identity has
  moved past it; otherwise kept, holding nothing. A no-entry plan is
  destroyed on the next pass, since nothing was signed.
- **The one guard: a base the local log no longer holds (state 2).** The
  stuck plan was built on a version this VTA once held. If its log no longer
  holds that version, the log may be behind what was published (a restore),
  and the update key the local head committed may already be revealed by a
  published entry. A revocation built on it would then be a second entry at
  one version, signed by one key: a fork. So in that case the revocation goes
  ahead only when the host is read serving **exactly** the local log
  (`served_log`, the #3239 exact-log compare). Otherwise it is refused before
  anything is signed or set aside (`Conflict`, `security_alert`), naming the
  cause: the log here must first be brought up to the published one. It is
  refused because of the stale log, not because of the pending change. Any
  change built on that log would fork, plan or no plan. A self-published
  identity in this state is refused for the same reason: its published log
  cannot be read here.
- **Never destroy keys a log the host serves commits to.** A superseded plan's
  keys are destroyed only when its identity has moved past its base, and,
  hosted, only once the host is read serving exactly the local log, which does
  not hold the plan's entry. This applies to a quarantined plan
  (`settle_quarantined`) and to a claimed one (`supersede_claimed`) alike. A
  host serving any other log, or none, leaves the keys where they are: kept in
  quarantine, or the claimed plan reported `Diverged`. Without this, a host
  that accepted the revocation's log but served the stuck entry's would have
  had the keys that entry commits to destroyed.
- **The reconciler gathers the exits' evidence.** In state 2, and for an
  unreadable entry (state 3, now `Reconciled::Unreadable` rather than an
  error on every pass), it reads the host's head and records it beside the
  plan. Both are alerted as stuck, once and then at most every
  `REALERT_SECS`. State 1 was already recorded.
- **The operator exit per state (`discardable`, offline).** Each exit is a
  quarantine, so keys are kept and a late landing is adopted. Self-published
  identities need nothing beyond the lease. Hosted ones need the following,
  always with a recorded publish attempt and a host read taken
  `DISCARD_QUIESCENCE_SECS` after it:
  1. a read of the host serving any version but the entry;
  2. the same;
  3. a read of the host serving exactly the local head. An entry nobody can
     read might be any version after it.

  A plan whose entry the local log holds, at its head or anywhere in it, is
  never discarded. For an unreadable entry, the plan's `versionId`, read on
  its own, still counts for this.
- **Limits.**
  - A level-1 identity whose stuck change is itself a signed raise has spent
    that key's one admission (`KeyUse::RaiseEntry`). The compromise raise is
    refused at the raise door (`permissionDenied`) before anything is set
    aside. The recovery is the operator exit for the stuck change, then a
    level-1 rotation, then a new raise.
  - A quarantined plan whose base is missing from the local log is never
    "moved past", so its keys stay quarantined, holding nothing.
  - **Equivocation is bounded by the host, not prevented.** A stuck plan whose
    base is the head (state 1, or an unconfirmed publish) holds an entry at
    the version the revocation signs, revealing the same update key. This VTA
    commits locally only what the host takes. But if the stuck entry was ever
    served, only the host's refusal of a log that does not extend its own
    keeps both from being published. That is inherent in VTI-KEY-182: the
    revocation cannot wait to learn whether a hostile host holds the stuck
    entry.
- **Tests.** In `trust_tasks::dids_update`, one per state:
  `a_compromise_revocation_proceeds_past_*` shows the revocation is applied,
  the log stays linear, the stuck entry is in no log, and the keys survive a
  host serving the stuck entry's log. `each_stuck_state_has_an_operator_exit_3240`
  covers the exits. In `dids_upgrade`, `a_compromise_raise_proceeds_past_a_stuck_change_vti_key_182`
  covers the served task end to end. Tests that a revocation refused before
  its entry is held sets nothing aside:
  - `a_refused_compromise_revocation_sets_nothing_aside` (`VersionMovedPast`);
  - `a_compromise_raise_refused_at_the_door_sets_nothing_aside`, which
    asserts the door's own `permissionDenied`;
  - `a_change_whose_entry_the_log_holds_is_never_set_aside`.

  Tests of the undo and the stale copy:
  - `a_set_aside_the_undo_cannot_put_back_keeps_its_keys_until_the_reconciler_does`
    injects an audit failure that also occupies the plan's row;
  - `an_undone_set_aside_puts_the_plan_back_exactly`;
  - `a_quarantined_plan_put_back_before_the_lock_is_not_destroyed`.

  A refusal by the signing chokepoint (the raise door, a key-role refusal) now
  reaches the caller with its own code. Through didwebvh-rs it used to surface
  as `malformedRequest`, "Couldn't generate Data Integrity Proof".

**Two refinements of the raise binding (#3241).** A signed raise that does
not match its preview is now set aside (`PlanStore::set_aside`: aborted, so
the sweep destroys its keys), not released: the level-1 key's admission is
spent, so a resend could only be refused at the door. The refusal is
`previewStale`, and names the recovery: rotate the level-1 key with
`vta/webvh/dids/rotate-keys`, then preview again. A resend is `previewStale`.
`raise_matches_preview` now also refuses any `parameters` member other than
`nextKeyHashes` and `updateKeys` (`deactivated`, `witness`, `watchers`, `ttl`,
`portable`, …). Until now that held only because this VTA builds the entry
(VTI-KEY-180).

**Step 8c-iii, as built (`upgrade`: a raise from level 1 to level 2).**
`vta/dids/upgrade/1.1` and `1.2` are served by one handler
(`trust_tasks::dids_upgrade`) over `operations::did_webvh::key_roles_upgrade`.
A 1.1 layout cannot name `mldsa87`: its schema refuses one as a malformed
request.
- **Who and what.** The caller must be a super-admin (CONVENTIONS §7). An
  identity not held here is `notFound` before anything else. The identity must
  be held under a method with a key-role profile (`methodNotEligible`, served
  under did:webvh only) and be a single-key identity, raised to level 2. Other
  requests are refused:
  - a level 3 target is `unsupportedKeyType`: this VTA has no role-key KEK, so
    nothing at level 3 can be minted;
  - a target not above the identity's level is `assuranceLevelMismatch`;
  - a recovery commitment at level 2 is `assuranceLevelMismatch`;
  - `methodParameters` are `methodParameterUnsupported`;
  - a layout naming `update` or `authenticator`, or omitting `operational` or
    `messaging`, is `notApplicableToRole`;
  - an algorithm the role does not take is `unsupportedKeyType`, never
    substituted;
  - a stale `expectedVersionId` is `versionConflict`;
  - a `compromisedSince` after the request is
    `vta/dids/upgrade:compromiseTimeInFuture`.
  Every refusal is audited as `did.upgrade`, with `security_alert` on a denial.
- **The change.**
  - Every role in the layout is minted fresh at preview time as a pending key
    of the plan, with a routine Ed25519 successor that the entry commits.
  - `previousKeys` settles every method of the level-1 document:
    - `retire` removes it;
    - `revoke` keeps it with `revoked: compromisedSince` (CONVENTIONS §9.1);
    - `keep` keeps the single `authentication` key as the `operational` key and
      binds it to the role at activation. The key must be one this VTA derived
      in the identity's context (else `unsupportedKeyType`), and no other
      `operational` key of its algorithm is minted.
  - The preview lists `retireKey`/`revokeKey`, `addKey`, `rotateUpdateKey`,
    `commitUpdateKey` and `declareAssuranceLevel` (VTI-KEY-180). Its warnings
    are `roleKeysInBackups`, `noWitnesses`, `singleKeyRole`, `selfPublish` and,
    on revoke, `attestationReissuanceRequired`.
  - The apply is held for a step-up bound to the preview (`KeyChange::Upgrade`)
    and goes through the shared append (`key_role_append::claim_and_append`),
    with the same crash-safety steps as every key-role entry.
- **Who signs the raise: `KeyUse::RaiseEntry`.** A level-1 identity's update
  authority is its single key's. That key is held by a webvh handle, and no
  role holds it, so `require_bound_key_use` refuses it everywhere. The raise
  is the one entry it may still sign, through a door of its own rather than a
  bypass of the gate:
  - **Asking for it.** The append's caller asks for it by
    `EntryAuthority::RaiseFromLevelOne`; it is never inferred from the head.
  - **Finding the key.** `level_one_authority` finds the key by the head's own
    commitments: `nextKeyHashes` under pre-rotation, otherwise the update keys
    in force. It resolves the key under the identity's context base.
  - **Signing.** `operations::keys::sign_raise_entry`, the signing chokepoint,
    signs through key custody (`derive_record_key` over a transient record,
    never stored). It refuses a handle whose path derives another key, and
    records `keys.sign`.
  - **Admission.** First, the chokepoint calls
    `key_custody::require_raise_key_use`, which admits the key only if all of
    these hold:
    1. it is bound to no role (`role_keys::binding_for_public_key`; an
       unreadable custodian record refuses);
    2. the head declares level 1;
    3. it is the head's own authority;
    4. it has never been admitted before. This is a compare-and-set marker,
       `raised:<did>\0<public key>` in `dids_plans`, written before the key is
       derived.
  - **No other door.** `check_use` refuses `RaiseEntry` to every role, and
    `require_key_use` / `require_bound_key_use` refuse it to every key, so no
    door but this one admits it.
  - **Audit.** Every refusal is audited as `key.role_use_refused` and logged
    with `security_alert`. The admission is audited as `key.raise_use` and also
    logged with `security_alert`.
  - **After the entry.** Once it is committed, every active handle of that key
    is superseded, whichever version installed it
    (`webvh_keys::supersede_handles_of_key`). The head is now level 2, so the
    key passes no gate again.
  - **Without pre-rotation.** The raise is the entry that switches pre-rotation
    on: it commits the successor and restates no update keys.
  - **Only for a raise in flight.** Before admitting the key, the chokepoint
    also requires a claimed `vta/dids/upgrade` plan of the identity, the one
    the signer names, computed on the head being signed over and holding no
    entry yet. Anything else asking for the level-1 key is refused, audited,
    and spends no admission. `key_custody_census::the_raise_door_has_one_caller_each`
    pins `sign_raise_entry` as the only caller of `require_raise_key_use`, and
    the append's raise signer as the only caller of `sign_raise_entry`.
- **`keep` and the update key.** Without pre-rotation, the single key is
  usually also the update key in force, and the raise restates no update keys.
  `keep` would then leave one key as both the `operational` key and the update
  key (VTI-KEY-071, VTI-KEY-147), so it is refused as `notApplicableToRole`.
  The refusal names the fixes: `retire` or `revoke`, or a level-1 rotation
  first. Under pre-rotation, the raise reveals a committed key, and `keep` is
  served. At activation, the kept key's level-1 record, which no role holds,
  is marked revoked. Only the bound `operational` record of that material
  stays usable, because an unbound record would pass `require_key_use`.
- **A crash between the admission and the held entry.** The marker is written
  before the signature. A process that dies after the marker and before
  `set_prepared` leaves a key that will not be admitted again, and a claimed
  plan that cannot sign. That plan holds no entry, so it is discardable once
  its lease runs out (`vta key-roles plans discard`). While it stands, the
  level-1 path refuses the identity. Recovery takes three steps:
  1. Discard the plan.
  2. Run a level-1 rotation (`vta/webvh/dids/rotate-keys`), which moves the
     authority to a fresh key.
  3. Preview a new raise.
  The marker is per key, so the new key is admitted. This trades a recoverable
  stall for the guarantee that the key signs once.
- **"Once" is per store.** The marker lives in `dids_plans`, which is
  `EXCLUDED_FROM_BACKUP`. A VTA restored from a backup taken before the raise
  has no marker, and holds a level-1 head on which the key would be admitted
  again. The host still serves the raise, so the restored store is behind
  the host's log, like any restore that predates a published entry. So the
  guarantee is that the key signs at most one raise per store's lifetime, not
  across a restore. Restore does not yet re-read the served log before the
  first key-role write. That is a recorded limitation, not a mitigation.

- **Divergence candidates, not yet in Appendix F:**
  - `followUp` (`statusListsToResign`, `artefactsToReissue`) is not reported:
    the signing record cannot count the status lists and artefacts the retired
    key signed.
  - `retire` is applied without an overlap period: the level-1 key leaves the
    document in the raising entry.
- **The level-1 path beside a raise.** The level-1 update path
  (`update::run_update`, `rotate-keys`, and every internal patcher that goes
  through them) reads the key-role plans: `WebvhDeps` carries `plans_ks`. It
  refuses an identity with a key-role change in flight
  (`key_role_append::refuse_in_flight`), audited as
  `code=rotationInProgress path=single-key` with `security_alert`. A level-1
  entry written beside a held raise would fork the log at its base, with one
  key signing two entries at one version.
- **The level-1 path cannot raise.** That path also refuses a new document
  that declares `keyRoles`, or a key assurance level above 1
  (`vta_key_roles::is_single_key_identity`). The refusal is audited as
  `code=keyRoleIdentity path=single-key document=keyRoles`. Only
  `vta/dids/upgrade` raises an identity, under its super-admin gate, the bound
  step-up and `KeyUse::RaiseEntry`.
- **Nor can the single-key create.** `create_did_webvh` refuses a document
  that is not a single-key identity's, wherever it came from:
  - a caller's `didDocument`, checked before anything is minted;
  - a stored template's document, checked before its keys are minted, and
    again once rendered;
  - the genesis of a pre-signed `didLog`.

  Each refusal is audited as `code=keyRoleIdentity path=single-key
  source=<didDocument|template|didLog>` with `security_alert`. There is no
  import of a foreign key-role log. Upload refuses a schemaVersion 1 or 2
  template whose document declares `keyRoles` or `keyAssurance`, and the
  single-key create refuses a schemaVersion 3 template. Key-role identities
  come from `vta/dids/create` (VTI-KEY-195, VTI-KEY-197).
- **A raise is the previewed change or nothing (VTI-KEY-180).** Before a
  signed raise is held in its plan, three checks run:
  - its document must be the previewed document;
  - its `nextKeyHashes` must be exactly the plan's successor commitment;
  - its `updateKeys` must be the revealed committed key under pre-rotation,
    and none restated without it.

  Otherwise it is neither held nor published, and the refusal is audited as
  `code=previewMismatch` with `security_alert`.

**Step 9, as built (`keys/rotate` at level 2).** `vta/dids/keys/rotate/1.1`
and `1.2` are served by one handler (`trust_tasks::dids_keys_rotate`) over
`operations::did_webvh::key_roles_rotate`, through the shared append
(`key_role_append::claim_and_append`). 1.2 differs only in the `KeyType` it can
name: a 1.1 request whose successor would be `mldsa87` — named, or kept from
an `mldsa87` predecessor — is `vta/dids:unsupportedKeyType`. Both are `Keyed`
in `retry_safety`.

- **Who.** CONVENTIONS §7: `operational` and `messaging` for a context
  `admin` or a super-admin; `attestation` and `update` for a super-admin only.
  Unreachable is `notFound`, a reachable caller without the cell
  `permissionDenied`. `authenticator` is `notApplicableToRole`, and so are the
  members that are not for the role asked (`replace`, `keyType`,
  `activatesAt`, `overlapUntil`, `autoRetire` for `update`; a recovery
  commitment for any other role). The plan-bound step-up is taken for every
  role (MUST for `attestation` and `update`, SHOULD for the others, §6.5).
- **`update` (VTI-KEY-124).** One entry that changes nothing but the update
  authority: it reveals the committed routine successor, is signed by it and
  commits a fresh one, minted pending at preview. No overlap (§10.3). The
  preview lists `rotateUpdateKey` and `commitUpdateKey`; the response's
  `rotation` is `planned`, `completed`, its predecessors the update keys in
  force at the base and its successor the revealed key. This is the entry
  `vta/dids/update` refuses as "a change of nothing but the update key".
- **`attestation`, `operational`, `messaging` (VTI-KEY-120, VTI-KEY-122).**
  Phase 1 of §10.2. `replace` names the predecessors (absent: every key of the
  role in use; a key not in use or not of the role is `keyNotFound`). One
  successor per predecessor is minted at preview, at the predecessor's
  algorithm unless `keyType` names another (VTI-KEY-184: never substituted;
  one the role does not take is `unsupportedKeyType`), and the document is
  re-rendered with each successor after its role's last key
  (`vta_key_roles::rotate::stage_successors`, over `add::add_key`): the
  predecessors stay. The preview lists one `addKey` per successor, then the
  update authority's two movements.
- **The switch is a schedule, not a log entry.** Each successor's
  `PendingKey` carries a `Switch` (the predecessor it replaces, the requested
  `activatesAt` / `overlapUntil`, the horizon, `autoRetire`), so whichever path
  activates the plan — the apply, or the reconciler completing an interrupted
  one — writes the same rows. At activation, after the entry is durable
  (R2.1), `role_keys::activate_and_complete` writes in its one batch a
  `KeySchedule` for both keys (`role_schedule:<key id>` in the `keys`
  keyspace, beside the custodian record, so in the VTA's own backup with the
  key it governs). The switch is fixed then, at `activatesAt` but never before
  the publishing change's cache horizon: publication time plus the longer of
  the document's `ttl` and the 24-hour verifier cache cap of VTI-KEY-134
  (`VERIFIER_CACHE_CAP_SECS`). An apply that is late defers the switch; it
  never brings it inside the horizon. A requested `activatesAt` inside the
  horizon as computed at preview, or an `overlapUntil` not after the switch, is
  `vta/dids/keys/rotate:overlapTooShort`. With no `overlapUntil`, the overlap
  is one cache cap.
- **The use gate holds both keys to it.** `key_custody::require_key_use`,
  after the role's own rule, reads the key's schedule
  (`vta_key_roles::rotate::check_schedule`): a `staged` successor is used for
  nothing before the switch, and from the switch the `retiring` predecessor
  signs nothing again (VTI-KEY-122), audited `key.role_use_refused` with
  `security_alert`. A schedule row that cannot be read refuses
  (VTI-KEY-074). The switch needs no scheduled action, so
  `did.keys.activate` is not written.
- **A retired key is used for nothing** (VTI-KEY-122, VTI-KEY-125; a
  maintainer's rule: "when a key has been retired, it can't be used").
  `key_custody::require_key_in_force` refuses, audited `key.role_use_refused`
  with `security_alert`, a key whose record is not `active` (retired by a
  rotation, an upgrade's `previousKeys: retire | revoke`, `keys/retire` or a
  revocation), a key a schedule holds out of use (`staged`; `retiring` from
  the switch; `retired` from `overlapUntil`, whether or not the entry removing
  it has been published), and a key whose record or schedule cannot be read.
  It sits at every point key material is reached: `require_key_use` (bound
  or unbound key), the derivation every derived key goes through
  (`derive_record_key` and its siblings, which also read the record in hand),
  `get_key_secret_internal` / `get_key_signer_internal` (the VTA's own signers
  and the collected sessions, imported keys included), the export door, and
  the offline derivation (`derive_record_key_offline`: `vta keys secrets`, the
  offline DID document and status readers), which an operator's shell reaches
  with the VTA stopped.
  The signing oracle and the other doors already refused a non-`active`
  record; they now also pass the derivation check. The census test
  `vti_key_125_a_retired_key_is_refused_at_every_door` walks every door with a
  key an upgrade retired, and `vti_key_125_past_overlap_until_a_key_is_used_for_nothing`
  does the same with a predecessor past `overlapUntil`, an `operational` and a
  `messaging` one (no decrypt). Add a row to `every_door_refuses` with every
  new door.
- **Retirement is recorded with the change.** Before this, an upgrade's
  `previousKeys: retire | revoke` removed the level-1 keys from the document
  but left their records `active`, so the sign oracle would still sign with
  them. `role_keys::activate_and_complete` now retires, in the batch that
  records the change, every record named by a `retireKey` / `revokeKey` of the
  plan's changes (by key id, and by material among records no role holds),
  compare-and-set — the path step 10's `keys/retire` and `keys/revoke` will
  take. **Every record of the material, and only the identity's**
  (`role_keys::removal_scope`; #3244 re-reviews). Every active record of the
  key material a change takes out (`retireKey` / `revokeKey`) or binds to a
  role (`keep`'s kept key) must go with it, or the private key stays usable
  under another record. A record is the identity's own when it is `Derived`,
  named under the identity's DID and of the identity's context (the context
  the plan mints in), or when it is another record of the same secret:
  derived, same context, at the derivation path of one of the identity's
  keys (paths compared parsed, so `05'` and `+5'` are `5'`), and of equal
  material or the same seed generation (a record with none reads as
  generation 0, as the seed store does;
  `a_legacy_records_seed_generation_is_generation_zero`). That covers the named record `vta/webvh/dids/create` leaves
  beside the `{did}#key-0` it writes when given `signing_key_id` / `ka_key_id`
  (whose `{did}#key-*` records now carry each named key's own seed
  generation), and an X25519 record at an Ed25519 key's path, whose secret is
  converted from it. Material is compared as decoded multicodec bytes, never
  as the multibase string a document spells it with, and the stored key of
  every record the change names by id joins it, so a method re-encoded in
  another base (`u…`) hides no record
  (`a_reencoded_key_still_reaches_every_record_of_its_material`,
  `every_record_of_the_same_secret_is_retired`). Nobody outside a super-admin
  can plant one: the path is under the context's base and the VTA allocates
  it, and `keys/create` refuses an explicit path a retired, revoked or
  retiring record holds, for either key type, audited as a custody refusal
  with `security_alert` (`a_new_key_is_never_made_at_a_retired_keys_path`).
  It accepts an explicit path only in its canonical form
  (`malformedRequest` otherwise, naming it), and compares paths parsed, so
  no second spelling of a retired path gets past
  (`a_retired_keys_path_is_refused_however_it_is_spelled`). A derived key's
  record deleted with its `did:webvh` or its context leaves a tombstone,
  `retired_path:<canonical path>` in `keys` (so it is backed up), which the
  same check reads: the path stays refused once no record names it
  (`key_custody::delete_key_record`, compare-and-set on the record it
  deletes; `a_deleted_keys_path_stays_refused`,
  `a_deleted_identitys_key_paths_are_tombstoned`,
  `a_purged_contexts_key_paths_are_tombstoned`). An imported or internal
  key has no path to tombstone, so its deleted record leaves
  `retired_material:<hex of its multicodec material>` instead (keyed by
  material, so a later record under the same id never overwrites it), which
  `keys/import` reads (`a_deleted_imported_keys_material_is_never_imported_again`,
  `a_purged_contexts_imported_key_material_is_tombstoned`). The deletion is
  the one step that can be refused (`Conflict`, a record that kept changing),
  and it writes nothing when it is: a `did:webvh` deletion deletes the key
  records before the DID record and fails on a refusal, so a retry finds the
  DID and finishes, and a context purge deletes each record before its
  material, so a refused key is left whole for the next purge. A tombstone is keyed by
  the path alone and has deliberately no exit — not even after a seed
  rotation: it costs only a super-admin's choice of that explicit path, and
  omitting `derivationPath` (the VTA allocates a fresh one) is always the
  way round it. The retired-path check runs before the canonical-form check,
  so a re-spelled retired path is refused and audited as the custody refusal
  it is. `keys/import` likewise refuses material a retired, revoked or
  retiring record holds or a tombstone names (which carries the deleted
  key's public key), and the X25519 key converted from such an Ed25519 key,
  audited with `security_alert`
  (`importing_a_retired_keys_material_is_refused`). Both sides are expanded,
  so an Ed25519 import is refused when a retired X25519 record holds the key
  converted from it, and a pre-#1743 record's raw, unprefixed 32-byte key is
  read by its `key_type` as that type's multicodec material
  (`importing_the_ed25519_key_of_a_retired_converted_x25519_key_is_refused`,
  `a_pre_1743_raw_key_is_compared_by_its_records_type`); a tombstone written
  before tombstones recorded `keyType` has a raw key read as either type. The
  check runs again once the imported record is stored, and if a retirement
  landed in between the import is undone — the record removed only while it
  is the one the import wrote, then its secret — and refused whatever the
  undo meets; a record changed meanwhile is never removed blind, but whatever
  record now holds the import (followed by material and creation time, so a
  rename is caught) is revoked compare-and-set, and alerted
  (`an_import_retired_between_its_checks_is_undone`,
  `an_import_undo_never_erases_a_concurrent_change`,
  `an_import_renamed_during_its_undo_is_revoked_under_its_new_name`). The
  offline `did:key` import (`--private-key-file`) holds the same rule:
  it refuses a record already at the key's id that is not the same active key
  of the context, and retired material, and writes only where no record is
  (`the_offline_did_key_import_never_brings_a_revoked_key_back`). A retirement landing
  after that meets the imported record as a foreign active record of its
  material (below). A record that cannot be read, or whose public key does
  not decode, is deleted without a tombstone, with `security_alert`: there is
  nothing to tombstone it by. **Restore is an exception** to VTI-KEY-125:
  restoring a backup taken before a deletion brings back neither its
  tombstones nor anything that refuses the deleted key's path or material
  (and may bring back the record itself); recorded here rather than
  silently.
  Those are retired. Any other
  active record of the material — another context's, an imported key, the
  VTA's own, another identity's bound key — is **foreign**: a document names
  keys by their public halves, which are public, so retiring it would reach a
  key the identity does not hold, and leaving it would leave the key usable.
  The change is refused (`taskFailed`, `security_alert`, naming no record, nor how many) at
  preview, before anything is minted, again at apply before anything is
  signed, and again before the entry is held; one met only after publication
  is alerted and left
  (`vti_key_125_a_raise_retires_every_record_of_the_level_one_keys`,
  `a_raise_is_refused_while_another_context_holds_the_level_one_key`,
  `a_change_never_retires_a_key_that_is_not_the_identitys_own`). A concurrent
  label edit or rename fails the batch's compare-and-set; the batch is
  rebuilt from fresh reads, up to three attempts, rather than stalling the
  plan with its keys still `active`. The other side holds too: every write of a key
  record that was read first is conditional on it being exactly as read
  (`key_custody::record_as_read` / `rewrite_record_as_read`, or a batch with
  the same `require_unchanged`) — `keys/rename`, `keys/revoke` (which writes
  `revoked` before it destroys an imported secret, so a lost race destroys
  nothing), `keys/set-exportability`, `webvh/dids/realign-keys` (one batch over
  the whole plan) and a `did:webs` rotation's commit of its next key (which
  carries the key's status as it stands, never forcing `active`). None of
  them carries a stale `active` copy over a retirement that landed meanwhile,
  nor writes under an id a rename has just left
  (`a_revocation_during_set_exportability_is_never_overwritten`,
  `a_revoke_that_loses_its_race_destroys_nothing`,
  `a_revocation_during_the_repair_is_never_overwritten`). Writes that set
  only `revoked` (a promotion's history record, `did:webs`'s retired key) or
  create a fresh record are not read-modify-writes of a live record and stay
  as they are. **For step 10:** `removal_scope` skips a
  record bound to the identity even when the change names it by id — right
  for the upgrade, whose bound keys are its own pending ones — so `keys/retire`
  and `keys/revoke`, which retire a bound key, must retire it themselves
  rather than route through it, or they would retire nothing.
- **No crash window between publishing and retiring** (R2.1). Before the
  entry is held, the records it will retire are marked
  `retire_pending:<key id>` → `{previewId, did}` in the `keys` keyspace, and
  `require_key_in_force` refuses a marked key. Activation spends the marks in
  its batch, so a crash after the publish leaves the removed keys refused,
  never usable. The marks are lifted only where the plan's entry is known
  never to be committed: the apply did not hold it (and the plan, read again,
  holds no entry another attempt held — a stalled attempt never lifts a live
  one's marks), the reconciler hands back a plan that signed nothing, the
  sweep reaps a plan, the host never took it, it was superseded, or the
  identity is gone. A stalled or quarantined plan keeps them: availability is
  given up, never the rule. **Backup**: `keys` is backed up and `dids_plans`
  is not, so a restore brings marks without their plans; and a crash between
  two writes can leave one too. The reconciler, shortly after boot and every
  pass, resolves every mark whose plan is gone, under the identity's lock: if
  the identity's document no longer lists the key, or the identity is gone,
  the record is retired. If it lists it, the mark is **never lifted
  automatically**, hosted or self-published: a restored head can predate an
  entry the plan already published, which may be the one removing the key,
  and nothing the VTA reads settles it — a host can hold that entry while
  serving exactly the older log, and publish it later, validly signed, and a
  self-published log may already have been put elsewhere (#3252 review). So
  the mark is kept, the key stays refused, and it is alerted on every pass;
  the decision is the operator's, through the audited `marks lift` below
  (the operator side is in `docs/02-vta/backup-restore.md`).
  "Lists" is by the key's own id, or by its material under a method whose
  record no role binding holds; after a `keep` raise the material is listed
  under the role's id, so the named record is a second record of the role's
  key and is retired (VTI-KEY-071). Each mark is spent compare-and-set
  against the plan it names, so a mark a later plan wrote meanwhile is never
  spent for an earlier one. Audited `did.keys.retirementResolved` with
  `security_alert` (`orphaned_pending_retirements_are_resolved`,
  `an_orphaned_mark_on_a_listed_key_is_kept_whatever_the_host_serves`,
  `an_orphaned_mark_is_spent_only_for_its_plan_and_by_its_own_listing`,
  `a_released_or_reaped_plan_lifts_its_pending_retirements`). Offline, `vta
  key-roles marks list` shows every mark and `vta key-roles marks lift
  <keyId> --reason …` lifts one whose plan is gone (refused while the plan
  exists), audited first: a lift that cannot be audited does not happen.
- **Messaging keys follow the same phases.** VTI-KEY-122: a retiring
  `messaging` key "MUST NOT be used to encrypt". The identity's messaging
  session (the collector's ATM, and `send_as`) holds one secret set that it
  encrypts, authcrypts as the sender and decrypts with, so a staged or retiring
  messaging key is not loaded into it at all: `KeyUse::IdentityMessaging` is
  refused outside the active phase like every other use. What that gives up is
  decrypting a message encrypted to the predecessor *alone* after the switch,
  which only a sender whose copy of the document predates the successor's
  publication by more than the cache horizon sends; a sender with the current
  document encrypts to every `keyAgreement` key, the successor among them.
  Decrypting such a message is a MAY (the `KeyLifecycleState` text: "a
  retiring `messaging` key still decrypts until retirement"), encrypting with
  a retiring key a MUST NOT, and the session cannot do one without the other,
  so the MUST wins. Past `overlapUntil` there is no MAY left: a retired
  messaging key decrypts nothing.
- **Collected identifiers follow the switch.** A collection session loads its
  keys once, when it opens, and the switch changes no document, so its key is
  `Candidate::session_fingerprint`: the document's fingerprint, the rotation
  phase of every published key at the time, and whether its record has been
  retired or revoked (or its retirement is pending) — so a session drops a
  key's secret once it retires. Each session runs a watcher
  (`collector::watch_key_force`) that sleeps to the next switch or overlap
  end of its keys (`Candidate::next_key_boundary`), or one second
  (`KEY_FORCE_POLL`) at most, recomputes the fingerprint and, if it moved,
  cancels the session (its inbound loop stops answering, so it signs and
  encrypts nothing more) and kicks the collector to close and reopen it with
  the keys in force. The watcher also closes the session's socket itself, so
  the messaging layer's own sends (pickup acknowledgements) stop with it, and
  a handler already running checks the session before it encrypts or sends
  its answer, so nothing in flight answers after the switch (the Trust Task
  answer itself is signed through `get_key_signer_internal`, which checks
  force at that moment). A switch is met within a second, not within the
  collector's 30 s pass; a retirement off the clock within the poll, and at
  once where the operation kicks the collector (`vta/dids/keys/rotate` and
  `vta/dids/upgrade` on apply, `keys/revoke`). The fingerprint is taken before
  the keys load, so a switch passing during the load leaves the session stale,
  never current with the wrong keys
  (`vti_key_122_a_session_stops_signing_with_the_predecessor_at_the_switch`).
- **The VTA's own identity is refused.** The VTA signs as itself (Trust Task
  proofs, its DIDComm sender, VCs, sealed-transfer assertions) with the keys
  `NodeKeyIds::from_document` picks, the first of each role, through
  `get_key_secret_internal` / `get_key_signer_internal`, which do not read a
  schedule. A rotation appends the successor, so the VTA would sign with the
  retiring key forever after the switch. `rotate()` therefore refuses the
  configured `vta_did`, under any of its forms (`taskFailed`, `conflict`, a
  message naming the reason), for every caller and role, audited
  `reason=ownIdentity` with `security_alert`. So, for the same reason, are
  `vta/dids/upgrade` of the VTA's own identity (any `previousKeys`: `keep`
  too retires the unbound level-1 record of the material it binds) and
  `keys/revoke` of a record `self_keys` names (`taskFailed`, audited
  `ownIdentity`). The VTA's own secrets live in two holders, under the ids boot loaded: the
  shared secrets resolver, which Trust Task reply proofs, the audit
  checkpoint signer and the bridge's document signer read at each use; and
  the live messaging session's own copy (`connect_once` loads it into the
  session's `TDKSharedState`), which DIDComm authcrypt and TSP sealing and
  signing use. The one door that still replaces an own key while the VTA
  runs, `did:webs`'s `rotate_did_webs_role_keys` (which answers
  `own_identity`, compared on the stored record's canonical DID, so the
  caller restarts; no network door reaches it today), takes each replaced
  key — the retired `attestation` or `operational` key, and the replaced
  `messaging` key, which VTI-KEY-122 forbids encrypting with — out of both
  holders straight after the publish that removes it, before any record is
  written, so no failed write returns with it live
  (`WebsDeps::identity_secrets`, an `OwnSecretHolders` read at that moment),
  logged `security_alert`, "restart required". A reconnect racing the
  rotation is serialised with it by one async lock
  (`did_webs::OWN_SECRETS_LOCK`): `connect_once` holds it from copying the
  own secrets until its session is installed (`set_messaging`), and the
  rotation holds it while it removes the keys from every holder. So either
  the rotation finishes first and the copy finds nothing, or the session is
  installed first and the rotation reaches it — the new session never
  authenticates to its mediator, drains its outbox, encrypts or signs with a
  retired key (`a_rotation_waits_for_a_connect_in_progress_and_reaches_its_session`).
  Two belts stay: the holders are read twice, and `connect_once`, once its
  session is installed, drops any own key the shared resolver no longer
  holds. The legacy `webvh/dids/rotate-keys` of the VTA's own `did:webvh`
  (not a key-role identity, so outside the refusal above) hot-swaps instead:
  its successors keep the method ids `#key-0` / `#key-1`, and after the
  commit it takes every rotated id out of every holder and installs the
  successors under the same lock (`own_identity::replace_own_secrets`), so
  the live session stops signing, authcrypting and decrypting with the
  replaced keys at once rather than at its next reconnect; a key whose
  successor could not be derived is left out, with `security_alert`
  (`an_own_webvh_rotation_waits_for_a_connect_in_progress_and_reaches_its_session`).
  The swap runs whatever the promotion of the records returns (the boot
  recovery finishes a failed one, and meanwhile each method record still
  holding a replaced key is revoked compare-and-set, best effort;
  `a_failed_promotion_still_swaps_the_vtas_own_live_secrets`). It runs at the
  local commit, before the entry is published to a host: until the publish
  lands, a peer resolving the old document encrypts to the replaced
  key-agreement key, which the VTA no longer decrypts with, and verifies
  against the replaced signing key, which no longer signs — availability given
  up across the publish, the remote-first trade-off made in the key's favour.
  The swap also ends the live mediator session, which a replaced key
  authenticated, so it reconnects with the successors (*Step 10d, as
  built*).
  The first-enable DIDComm handshake's short-lived session, which no holder
  list reaches, holds the lock from its copy of the secrets until it ends,
  with each of its two caller-timed network stages capped at 20 s in code
  (`handshakeTimeoutSeconds` has no maximum in the pinned schema); with the
  mediator's resolution, the fixed 10 s ACL setup and the bounded teardown the
  hold is about 55-60 s at worst. Taking the replaced messaging key out of
  the VTA's own holders also stops it decrypting what was already sent to
  it, which VTI-KEY-122 would permit: those frames stay queued without a key.
  That is availability given up, not a rule broken.
  **The switch to the new ids** (PQC step 9 slice C): the running VTA's own
  ids are one value, `AppState::own_keys` (`own_identity::LiveOwnKeys`),
  shared by the reply signer, the bridge's document signer, the audit
  checkpoint, the live prover and the mediator connect, each of which reads
  one snapshot per operation. Once the event is published and committed, a
  running VTA loads the keys its stored document now lists — exactly as boot
  does, through key custody and the one ML-KEM-1024 loader
  (`own_key_switch::load_own_live_keys`) — and `own_identity::switch_own_keys`
  installs them under `OWN_SECRETS_LOCK`: new secrets in, the ids swapped
  whole, the old material retired for good (`RETIRED_OWN_SECRETS`, checked by
  `own_secret`, the gated SDK resolver and `sign_as_authentication`, so a copy
  a request in flight took fails cleanly), the old ids out of every holder,
  the session ended (it reconnects on the one socket with the new keys). No
  restart (`rotating_this_vtas_own_role_keys_switches_to_the_new_ids_in_process`).
  The document is read with no fallback (`self_keys::self_keys_strict`): a
  switch that cannot read it takes every key held out of use — withdrawn,
  not retired, so a retry whose read lists the material under a new id
  installs it; material a successful read proves unlisted is retired for good
  (#3342 review, S1) — and leaves the switch owed — not ready, retried with
  bounded backoff — rather than keep the
  conventional `#key-0`/`#key-1`, which after a raise are the retired keys
  (`an_unreadable_own_document_after_a_rotation_leaves_the_old_keys_refused_everywhere`).
  A crash between the publish and the switch recovers at boot, which reads
  the same document (`a_boot_after_an_own_rotation_loads_the_new_ids_and_not_the_old`).
  Only a caller with no running VTA (offline, `identity_secrets` without live
  ids) still drops the replaced keys and asks for a restart
  (`rotating_this_vtas_own_role_keys_asks_for_a_restart`, for each role).
  **Before any of these refusals is lifted**, `self_keys` must pick the key the schedule makes active, and the
  internal signer doors must call the schedule half of the use gate (they
  now do: `require_key_in_force`), and the VTA's own DIDComm / TSP identity
  must reload its secrets at a switch and at a retirement — which
  `own_key_switch::switch_to_own_document` now does, hooked into the own
  completion of a webvh / did:scid entry (`rotate::try_complete_own_rotation`)
  and the did:webs role rotation, and the raise of the VTA's own identity at
  `vta/dids/upgrade/1.3` (`own_raise::switch_in`; 1.1 and 1.2 keep
  `OWN_IDENTITY_UPGRADE_REFUSAL`); the retire/revoke doors keep their refusal
  (`OWN_IDENTITY_REFUSAL`) until they call it. A restart loads only keys in force, because boot derives them
  through `derive_record_key`.
- **Recorded, not changed:**
  - *No upper bound on `activatesAt` / `overlapUntil`, and no abort before
    step 10.* The specification sets only a lower bound. One approved request
    with a far-future `activatesAt` keeps the successor staged, the predecessor
    the only key in use, and the role `rotationInProgress` until its
    `overlapUntil`. Step 10 must give a rotation an abort, and its revocation
    for compromise must end the schedules it supersedes (VTI-KEY-182). The
    abort landed in 10a (`keys/retire` of the successor); the revocation's is
    10c.
  - *A downgrade or restore onto an older build ignores `role_schedule:`
    rows*: a staged key becomes usable at once and a retiring key signs
    again. Rolling back past this build is unsupported anyway: an older build
    cannot read a plan written with `PendingKey.switch`, because `PendingKey`
    is `deny_unknown_fields`.
  - *One unreadable schedule row refuses every rotation*, of every identity,
    because `schedules_for` scans them all and fails closed. That is
    availability, never a key used past its phase.
- **One rotation of a role at a time.** While any schedule of the role holds it
  (until its `overlapUntil`), a second rotation of that role is
  `rotationInProgress` (§6.4). Other roles, and the update authority, are not
  held by it.
- **VTI-KEY-182.** A rotation is a routine change (`ChangePurpose::Routine`).
  Before it is published it is a plan like any other: a revocation for
  compromise previews past it and sets it aside when applied (8c-iv), and a
  resend of the rotation is `previewStale`. Once published it holds no plan,
  so it blocks nothing. **For step 10:** a revocation of a key on either side
  of a schedule must end the schedule (the superseded rotation is recorded
  `aborted`, §6.4) in the same batch that activates the revocation, or a
  revoked successor's schedule would outlive it.
- **Level 3 and the recovery paths are refused, never accepted on one
  approval.** A recovery commitment (`recoveryCommitment` or
  `thresholdRecoveryCommitment`) below level 3 is `assuranceLevelMismatch`,
  which is what the task declares for it. A level-3 identity — which this VTA
  cannot create, and holds only if one is restored here — is refused for every
  rotation with `unsupportedKeyType` ("cannot be minted for the role's
  custody"): with no role-key KEK it cannot mint that level's routine
  successor. That covers both ways to replace a recovery commitment: authorized
  by the current recovery key (`useRecoveryKey: true`, answered
  `awaitingRecoveryProof` with a `RecoverySigningRequest`, then
  `recoveryProof`: needs step 6) and, with the recovery key lost, by the
  quorum of §6.5 (step 12). `useRecoveryKey` or `recoveryProof` without a
  commitment, `recoveryProof` without `useRecoveryKey: true`, and both
  commitments at once are `malformedRequest`. `recoveryCommitmentRequired` and
  `recoveryProofInvalid` are therefore unreachable here, and baselined in the
  error-code census with that reason.
- **Audit.** Every outcome is `did.keys.rotate` (role, `previewId`,
  `rotationId`, `newVersionId`, predecessors, successors, `activatesAt`; a
  refusal its code, with `security_alert` for `attestation` and `update`), a
  stored preview `did.keys.preview`. No response, plan, schedule or audit row
  carries key material; a test derives the successor's private half and
  searches all four for it.
- **Phase 4 (VTI-KEY-125).** Retiring the predecessor at `overlapUntil` is
  a second log entry: by request with `keys/retire` (10a), or, when the
  rotation recorded `autoRetire`, by the VTA itself on the initiator's
  authority (`did.keys.autoRetire`, 10b — see *Step 10b, as built*). Between
  `overlapUntil` and that entry the predecessor stays published and is used
  for nothing (`retired` in the gate). Destroying a retired attestation key is
  not done at level 2 (a derived key; see 10a's *Not destroyed*). The
  response states the schedule, and `keys/list`'s custody projection reads
  the key `retiring` (with `retireAfter`) and its successor `staged` (with
  `activatesAt`) from the schedules; the public projection lists both as
  `active`, which is what a resolver sees (§11). The history alone records
  the phase-1 entry as an addition; since 10e the custody projection states
  the rotation in its place while its schedules stand (*Step 10e, as built*).
- **Tests** (`trust_tasks::dids_keys_rotate`):
  `vti_key_124_update_rotates_to_its_committed_successor_at_level_2`,
  `vti_key_122_an_operational_key_is_staged_then_switched_at_level_2`
  (preview equals apply, the gate before and after the switch),
  `a_role_with_a_rotation_staged_or_overlapping_is_rotation_in_progress`,
  `vti_key_184_attestation_is_a_super_admins_and_keeps_the_algorithm`,
  `a_level_1_identity_rotates_once_raised_to_level_2` (`notKeyRoleIdentity`
  at level 1, then the raise, then both shapes),
  `a_stale_preview_is_preview_stale_and_publishes_nothing`,
  `schedules_and_members_out_of_place_are_refused`,
  `vti_key_181_a_recovery_commitment_below_level_3_is_refused`,
  `level_3_rotations_and_the_recovery_and_quorum_paths_are_refused`,
  `vti_key_182_a_pending_rotation_never_blocks_a_compromise_revocation`
  (awaiting approval, being applied, staged),
  `no_key_material_in_responses_plans_schedules_or_audit`,
  `vti_key_122_a_collection_session_is_rebuilt_at_the_switch`,
  `the_vtas_own_identity_is_not_rotated`,
  `replace_naming_one_key_twice_is_malformed`,
  `vti_key_125_past_overlap_until_a_key_is_used_for_nothing`,
  `vti_key_125_a_retired_key_is_refused_at_every_door`; and the pure rules
  in `vta_key_roles::rotate`'s tests.

**Step 10, split.** `keys/retire` and `keys/revoke` are two tasks with two
change purposes (routine, and compromise), and the step's other work hangs off
one or the other. It is four PRs: **10a** `vta/dids/keys/retire` by request
(this section); **10b** auto-retire at `overlapUntil` (`did.keys.autoRetire`),
the same entry made by the VTA on the initiator's authority (built: *Step
10b, as built*); **10c**
`vta/dids/keys/revoke` (`ChangePurpose::CompromiseRevocation` through
`claim_and_append_for`, the emergency replacement, `scope: key` for `update`,
`scope: boundary` refused `assuranceLevelMismatch` below level 3), which ends
every schedule its key is on in the activating batch so a staged successor of
a revoked key never activates (VTI-KEY-182, §6.4 `aborted`) (built: *Step
10c, as built*); **10d** forcing
the live mediator session to reconnect after an own-identity key swap (the
follow-up of #3268 below) (built: *Step 10d, as built*). A fifth, **10e**,
states a planned rotation in `keys/list`'s history (built: *Step 10e, as
built*), and a sixth, **10f**, keeps a durable record of every rotation so an
ended one is stated as one change (built: *Step 10f, as built*).

**Step 10a, as built (`keys/retire` at level 2).** `vta/dids/keys/retire/1.1`
and `1.2` are served by one handler (`trust_tasks::dids_keys_retire`) over
`operations::did_webvh::key_roles_retire`, through the shared append
(`key_role_append::claim_and_append`, `ChangePurpose::Routine`). Both are
`Keyed` in `retry_safety`. The pure rules are `vta_key_roles::retire`.

- **The entry.** `retire_key` re-renders the head without the method: it
  leaves its relationship, `keyRoles` and `verificationMethod`, and `revoked`
  is never set (CONVENTIONS §9.1, VTI-KEY-120: a retirement and a revocation
  are distinguishable). A head that does not re-render to itself is refused,
  never normalised. Like every key-role entry it also reveals the committed
  update key and commits a fresh successor, minted pending at preview. The
  preview lists `retireKey`, `rotateUpdateKey`, `commitUpdateKey`.
- **Who.** CONVENTIONS §7, as `keys/rotate`: `operational` and `messaging`
  for a context `admin` or a super-admin, `attestation` for a super-admin.
  The cell is the key's role as the document binds it; a stated `role` that
  differs is `keyNotFound`. `update` and `authenticator` are
  `notApplicableToRole`. The plan-bound step-up is taken for every role (MUST
  for `attestation`, SHOULD for the others, §6.5). **Authority comes first**
  (#3271 review): over a stated role, or, with none stated, over the least a
  retirement needs (a context `admin`), before the key is looked up; over the
  key's own role once it is found, before its rotation or its role's other
  keys are read. A caller without it learns no `keyNotFound`,
  `notYetActive` or `wouldEmptyRole`, and no schedule timing.
- **What it does to a rotation** (`retire::decide`, from the key's
  `role_schedule:` row; a `rotationId` the key is not in is `keyNotFound`):
  - the **predecessor** before the switch is
    `vta/dids/keys/retire:notYetActive` (retryable; §10.2: no overlap ends
    before the horizon has passed and the successor has switched — the switch
    is never before the horizon). After it the rotation is **completed**;
  - the **successor** **aborts** the rotation (§10.2 MAY). Before the switch
    — at least `ABORT_BEFORE_SWITCH_SECS` (60) before it, or the request is
    refused (`taskFailed`, "too soon") — the predecessor stays the key in use.
    After it the predecessor stays `retiring`, then `retired`: from the
    successor's first use the predecessor may never sign again (VTI-KEY-122),
    so it is never brought back;
  - any other key (one `keys/add` added, a successor past its overlap) is a
    plain retirement.
- **`wouldEmptyRole`.** The role must keep a key the VTA uses: every other key
  of the role not out of force (`key_custody::key_out_of_force`: record,
  pending mark, schedule) is counted. A successor retired after the switch
  therefore needs another key of the role in use.
- **Checked twice.** The target, the rotation rules and the count are read at
  preview and again at the apply before anything is signed, since the clock
  may pass the switch between them; an abort previewed before the switch and
  applied after it is `wouldEmptyRole` and publishes nothing
  (`an_abort_applied_after_the_switch_is_refused_and_publishes_nothing`).
  `expectedVersionId` is a precondition of the apply too (`versionConflict`,
  before the plan is claimed). An apply resuming its own signed entry
  (`Plan::holds_signed_entry`, the same caller, Type URI and request digest)
  is finished from the plan's own change, never re-judged (R2.1).
- **Records (the step-9 note on `removal_scope`).** `removal_scope` now
  retires a record bound to the identity that the change takes **out** —
  named by id in a `retireKey` / `revokeKey`, or holding the material of one —
  and its secret's other records, rather than skipping every bound record. A
  record the change only binds (its pending keys, a re-attempt's own records)
  is still skipped; another role key of the identity holding the secret of a
  key the change takes out (a record at its derivation path) is `foreign`,
  and refuses the change (#3271 review: never left usable, never retired
  under a document that still names it). So the retired key is marked
  `retire_pending:` before the entry is held (out of force from then, R2.1)
  and its record retired in the activating batch, compare-and-set; a foreign
  holder of its material refuses the change at preview, before anything is
  minted.
- **Schedules end with the change** (`role_keys::end_schedules`, in
  `activation_batch`, so the apply and the reconciler write the same rows).
  For each key the plan takes out with a schedule of the identity: its own row
  goes once its record is out of force (retired in the batch, or already);
  completing removes the successor's row once the switch has passed, so the
  role is no longer `rotationInProgress`. **Aborting is decided by when the
  successor went out of force, never by the activation clock** (#3271
  review): the pending retirement records its time
  (`RetirementMark::marked_at`), and the predecessor's row goes only if the
  mark is at least `MARK_SLACK_SECS` (5) before the switch — the successor
  was still `staged`, so never used — and the overlap has not ended. So an
  abort signed before the switch and published, or resumed, after it gives
  the role back its predecessor; one marked after it, or of unknown time (a
  mark an earlier build wrote), keeps the predecessor out of use, alerted —
  availability given up, never the rule. Every row is removed
  compare-and-set. An unreadable row is left, refusing its key.
- **Not destroyed: a recorded divergence** (#3271 review). The task asks a
  retired `attestation` or `messaging` key's private half to be destroyed and
  its record kept with `destroyed: true` (*Conformance* item 4; CONVENTIONS
  §5.5 item 4, §10.3; VTI-KEY-125, which at level 2 asks the copy the VTA
  holds to be destroyed). A level-2 key is derived and the seed re-derives
  it, so nothing is destroyed: its record is kept and retired — which refuses
  it at every door and its path at `keys/create` — and that is all that is
  claimed. The response never states `custody.destroyed`, no
  `did.keys.destroy` row is written, the `did.keys.retire` row says
  `destroyed=false reason=derivedFromSeed`, and the step-up tells the approver
  the key is retired, not destroyed. The specification's Appendix F already
  records the divergence (F.6, VTI-KEY-120 – VTI-KEY-127: "A derived key
  cannot be destroyed (VTI-KEY-125), because the seed re-derives it"); its
  resolution for this part is the maintainers' — for example, minting level-2
  `attestation` and `messaging` keys as generated (internal) keys whose
  secret can be deleted. Copies in backups taken before persist until those
  backups expire (key-roles.md, *Retire*).
- **Refused without a declared code** (the framework's `taskFailed`,
  `conflict`, with the reason): a level-3 identity, another change in flight
  (the task does not declare `rotationInProgress`), an abort too near the
  switch, the VTA's own identity (`KeyRoleRetireError::OwnIdentity`, audited
  `reason=ownIdentity` with `security_alert`, for `keys/rotate`'s reason), and
  under 1.1 an `mldsa87` key its response cannot name. A method with no
  key-role profile is `notKeyRoleIdentity`, the code the task declares for
  it.
- **The response.** `keys` holds the retired key (`retired`,
  `removedInVersionId`, `relationships: []`) and, for a rotation, its
  counterpart as the change left it — read back from what the activation
  stored (its schedule row, or none and in force), never inferred from the
  clock; `rotation` is the ended `KeyChangeRecord` (`completed` or
  `aborted`), omitted for a plain retirement. The collector is kicked on
  apply, so a collected session drops the key at once.
- **Audit.** `did.keys.retire` for every outcome (role, verification method,
  `previewId`, `rotationId`, the code of a refusal, `security_alert` for a
  refused `attestation` one), with the identity's context; and
  `did.keys.preview`.
- **Error-code census.** `wouldEmptyRole` and `notYetActive` are witnessed;
  the ceiling is unchanged.
- **API.** `RetirementMark` gains `marked_at` (serde `markedAt`, optional):
  a new field of a public struct in a published crate, so the change is
  marked breaking.
- **Not yet:** the history records no rotation, only the entries carrying
  it. 10e states an in-progress rotation from its schedules (custody
  projection); an ended one, its schedules removed, is still read from the
  history alone (*Step 10e, as built*). Auto-retire landed in 10b (below); a predecessor
  of a rotation with `autoRetire: false` stays published past `overlapUntil`,
  `retired` in the gate, until it is retired by request.
- **Tests** (`trust_tasks::dids_keys_rotate::tests::retire`):
  `vti_key_125_a_retired_key_leaves_the_identity_and_is_used_for_nothing`
  (and `every_door_refuses`),
  `conventions_10_2_retiring_the_predecessor_completes_a_rotation_after_the_switch`,
  `conventions_10_2_retiring_the_successor_before_the_switch_aborts_a_rotation`,
  `a_retirement_leaving_a_role_with_no_key_in_use_is_would_empty_role`,
  `an_abort_applied_after_the_switch_is_refused_and_publishes_nothing`,
  `keys_out_of_place_and_cells_not_held_are_refused` (authority before the
  lookup, another context's administrator),
  `level_one_and_the_vtas_own_identity_are_refused`,
  `an_abort_resumed_after_the_switch_gives_the_role_back_its_predecessor`
  (hosted, the publish unconfirmed, resumed past the switch),
  `an_abort_marked_after_the_switch_never_brings_the_predecessor_back`,
  `an_abort_too_near_the_switch_is_refused`,
  `an_apply_not_at_its_expected_version_is_version_conflict`,
  `an_ml_dsa_87_key_is_retired_by_1_2_and_refused_by_1_1`,
  `a_role_key_of_the_same_secret_refuses_the_retirement`; and the pure rules
  in `vta_key_roles::retire`'s tests.

**Step 10b, as built (auto-retire at `overlapUntil`).**
`operations::did_webvh::key_roles_auto_retire`. When a rotation's schedule
records `autoRetire` (absent in the request reads as true) and its
`overlapUntil` has passed (`KeySchedule::auto_retire_due`, pure, in
`vta_key_roles::rotate`), the VTA makes the predecessor's retirement itself.

- **One code path.** It is `keys/retire/1.2` of the predecessor, made through
  the same operation (`key_roles_retire::retire_scheduled`, `Mode::Scheduled`):
  the same preview and plan, the same judgement at preview and again at apply
  (`decide` completes the rotation; `wouldEmptyRole`), the same append,
  activation, record retirement and `end_schedules`. The request is fixed by
  the schedule row (`request_for`: `did`, `verificationMethod`, `role`,
  `rotationId`, a fixed `reason`), so its digest is the same every pass. What
  differs: no bound step-up is asked for, as a quorum's final apply needs none
  (CONVENTIONS §6.4); it is audited `did.keys.autoRetire` on channel
  `scheduled` rather than `did.keys.retire`; and `retire_scheduled` reads the
  schedule row again and refuses unless it is a predecessor due now, in the
  rotation named, of the identity named, initiated by the caller — so nothing
  else obtains a retirement without a step-up (#3275 review, L2).
- **What the approver is shown** (#3275 review, S1). The rotation's step-up
  words (`dids_keys_rotate::step_up_reason`) say what becomes of the replaced
  key when the overlap ends: with `autoRetire`, that this VTA retires the old
  key itself, on the approver's authority, unless their access or its policy
  no longer allows it then (#3275 re-review, N2), at the requested
  `overlapUntil` "or just after the switch if that is later" (the schedule's
  `effective_overlap_until`, since publication can move the switch; N1) or
  "24 hours after the switch"; without, that it stays published until
  retired by request. `approve-request` caps the reason at 500 characters,
  and every step-up reason of the family (`create`, `update`, `upgrade`,
  `keys/add`, `keys/rotate`, `keys/retire`) is fitted to it by measurement
  (`dids_step_up::fit_reason`, #3278 review, M1): the whole text, then
  without the base version id, then terse (the overlap's time left out,
  never its `autoRetire` clause), then each identifier's middle elided
  (`did:webvh:QmWL…:people`; the plan's digest binds the exact one). A test
  holds every reason under the cap with a DID near the 1000-byte resolver
  limit and an `overlapUntil` with fractional seconds and an offset. The words come from the request,
  which the plan's digest binds. **Not in the preview:** the pinned
  `IdentityChangePreview` and its `IdentityChange` items are
  `additionalProperties: false` with no member for it (a `retireKey` change
  would misstate what the entry does, VTI-KEY-180), and `KeyChangeRecord`'s
  `autoRetire` / `overlapUntil` describe the applied rotation, whose
  `overlapUntil` is fixed only at publication; so the human-readable reason
  is where it is stated.
- **On whose authority** (CONVENTIONS §12: the actor of a scheduled action is
  "the initiator whose authorization it acts under"; §7: the cells are never
  granted to "a service acting under its own authority"). The schedule row now
  records the initiator (`KeySchedule::initiated_by`, the rotation plan's
  caller, written at activation). Each pass reads the initiator's ACL entry
  live (`check_acl_entry`: present, not expired) and acts with that role and
  act scope — the identity in their reach (`notFound` otherwise), the role's
  cell (`attestation` a super-admin's) — and evaluates the operator's policy
  rules for the synthesised request under the initiator's identity, exactly
  as the pre-dispatch gate evaluates theirs (`trust_tasks::decide_scheduled`:
  the same input and rules, for every version of the task, with no side effect),
  before the preview and again before the apply (#3275 review, M1). Anything
  but `allow` refuses: a `requireStepUp` / `requireConsent` cannot be
  answered by a request nobody sends, and a consent grant is consumed by the
  task it was approved for. **Fail closed:** with no initiator recorded (a
  row an earlier build wrote), the initiator's entry removed, narrowed below
  the cell or expired, or a rule refusing it, nothing is retired; the
  predecessor stays published and `retired` in the gate (used for nothing).
  The way out is a request by someone holding the cell (`keys/retire`
  completes the rotation), or the cause fixed, after which the next pass
  retires it.
- **A rotation applied under a consent grant's delegated authority.** The
  grant widened the requester's claims for that one dispatch
  (`with_delegated_authority`); the plan's caller, recorded as initiator, is
  the requester, whose own entry lacks the cell. Its auto-retire is therefore
  always withheld — fail closed by construction — and, being structural, it
  is logged and audited once per process, not alerted (below). Recording the
  delegation so the retirement could act on it is not done: the grant
  authorizes exactly the bound task, and §12 names the initiator's
  authorization, which here does not reach the cell.
- **What a pass reports** (#3275 review, S3, L3): `Applied` (audited
  `success`); `Deferred` — another change in flight or outstanding, its own
  plan being applied, a publish not yet confirmed, a plan the head moved
  past, the rotation ended meanwhile — logged at debug, never audited or
  alerted, tried next pass, with a warning once a run of deferrals has lasted
  six hours (`DEFERRED_WARN_SECS`) and as often again (#3275 re-review, L-a);
  a plan for a different request, or one there but not the initiator's, is
  no race and is refused `previewStale` (L-b); a plan gone — superseded by
  the initiator's own preview and swept between the pass reading and
  claiming it — is deferred, the plan read again to tell the two apart
  (#3278 review, L1); `Withheld` — no initiator recorded, the
  initiator's authority gone or not reaching the cell, a rule asking for
  step-up or consent, the identity no longer held — warned and audited
  `denied` (`withheld=true`) once per process for each distinct state and
  warned of daily while it stands (L-a), never `security_alert`, which would fire for ever on a row nothing in the VTA can
  fix; `Refused` — anything else, a policy `deny` included — `security_alert`
  and audited `denied` when the state is first met or changes, then at most
  every 24 h while it stands. The quiet window is keyed on the whole state —
  kind, a stable class (`noInitiator`, `noAclEntry`, `outOfReach`,
  `identityGone`, `policyApproval`, `policyDenied`, `policyUnavailable`,
  `family`, `ownIdentity`, and for an operation's error its variant:
  `conflict`, `fault`, `store` — a `ReportClass`, so a transient store error
  never silences a later shared-secret refusal or due-row fault; #3278
  review, S1) and the code, never the reason's
  words, which may carry an error's text that changes every pass (L-c) — so
  an earlier, different outcome never silences a refusal's audit row. The record is in memory, so a restart reports each
  standing state once more.
- **Where the trigger lives.** In the key-role reconciler's pass
  (`key_role_reconcile::spawn`), after it settles the stalled plans: 30 s after
  start — the catch-up for every overlap that ended while the VTA was down —
  then every 60 s. Not a sweeper of its own: that would be a second loop over
  the same plans, racing the reconciler, which is what finishes an
  interrupted scheduled retirement. Not from a caller's request either
  ("when the identity is next touched"): the use gate already refuses the key
  from `overlapUntil` at every door whoever touches the identity, so only
  publication lags, by at most a pass; and a log append made inside another
  caller's request, on a third party's authority, would hold the identity
  against the change that caller asked for.
- **Never past another change.** A pass that finds any other plan of the
  identity in flight, or outstanding (a preview awaiting its step-up),
  defers, checked before the preview and again before the apply. The
  scheduled preview never supersedes a plan of the initiator's
  (`PlanStore::preview_beside`: the check and the write are one
  compare-and-set over the role index and that plan, `PreviewError::
  Outstanding` → deferred; #3275 review, S4) — only an earlier plan for this
  very request. Its own plan, left `Pending` at the current head by a pass
  that stopped, is applied; one computed against an older head, or one
  declined (the identical request sent by hand and its step-up refused), is
  replaced by a fresh preview, never resumed (#3275 review, L1). Residual:
  another caller's preview made after the second check and before the apply
  is not aborted, but the apply moves the head past it, so it is previewed
  again, as for any two changes made at once.
- **Resumable (R2.1).** The plan is the anchor. Dies before the plan is
  stored: re-planned next pass. Pending: applied next pass, judged afresh.
  Claimed or holding its signed entry: the predecessor is out of force already
  (its pending retirement), the pass defers, and the reconciler settles the
  plan once the lease has passed (publishes the same entry, commits,
  activates). After activation the rows are gone and nothing is due, so a
  second pass is a no-op.
- **Never resurrects.** Only a predecessor in the `retired` state is taken
  out; completion ends the successor's row only past the switch and only for
  this rotation (a successor that is now the predecessor of a later rotation
  keeps that row), and a retired record is never made active again.
- **The VTA's own identity** is refused exactly as 10a refuses it.
- **Also from #3272's review.** The abort margin
  (`ABORT_BEFORE_SWITCH_SECS`, now `role_keys::ABORT_BEFORE_SWITCH_SECS`,
  re-exported where it was) is checked again just before the pending
  retirement is marked (`role_keys::mark_pending_retirements`,
  `refuse_late_abort`): `marked_at` is read after the apply has waited on the
  identity's lock and signed, so a stall could otherwise mark an abort late
  and leave the role with no key in use. Before the switch the margin must
  still remain; past it, another key of the role must still be in use. A
  refusal there hands the plan back (a raise's is set aside) and puts back any
  plans set aside for it; nothing is held or published. Marks an earlier,
  dead attempt of the same plan left (a resume takes an unprepared claim
  once its lease has passed) are lifted first, as the reconciler's `settle`
  does, or the successor would stay out of force with nothing in flight to
  lift it (#3275 review, S2). If they cannot be lifted, a plan handed back
  stays claimed for the reconciler, and a raise is still set aside and the
  plans set aside for it put back, its marks keeping their keys refused
  until resolved as orphaned (#3275 re-review, N4;
  `a_raise_whose_marks_cannot_be_cleared_is_set_aside_and_fails_closed`,
  through test-only failpoints on the mark and the clear). The check is never for a revocation for
  compromise (VTI-KEY-182): none reaches it today, and step 10c must not
  inherit it (#3275 review, L4). A same-identity
  same-path record (another role key of the identity holding the secret of
  the key taken out) is now its own refusal
  (`RemovalScope::shared_secret`, `refuse_shared_secret`), naming the
  identity's own keys and logged without `security_alert` (also when met
  after publication, in `activation_batch`); the foreign refusal keeps its
  alert.
- **API.** `KeySchedule` gains `initiated_by` (serde `initiatedBy`,
  optional) and `RemovalScope` gains `shared_secret`: new fields of public
  structs in published crates, so the change is marked breaking. Both
  `KeySchedule` and `RetirementMark` are `deny_unknown_fields`: an older build
  reading a row this one wrote refuses it. It fails closed, but the blast
  radius is the whole VTA: every row written since carries `initiatedBy`, so
  on a rolled-back build **every** identity with a rotation in progress
  loses its successor as well as its predecessor (both rows unreadable, both
  keys used for nothing), and `schedules_for` failing refuses every rotation,
  VTA-wide, until the rows are rewritten or the build rolled forward. So
  rolling back past this build, or past #3272 for `RetirementMark::marked_at`,
  is unsupported; the release notes must say so. `PreviewError` gains
  `Outstanding` and `KeyRoleRetireError` gains `Wait` (both
  `#[non_exhaustive]`).
- **Tests** (`trust_tasks::dids_keys_rotate::tests::retire`):
  `vti_key_125_auto_retire_retires_the_predecessor_at_overlap_until`,
  `auto_retire_false_is_left_for_a_request`,
  `auto_retire_fails_closed_without_the_initiators_authority` (no entry, a
  context administrator for an attestation key, expired, then restored),
  `a_schedule_without_an_initiator_is_not_auto_retired`,
  `an_outstanding_change_defers_the_auto_retire`,
  `a_pending_auto_retire_plan_is_applied_by_the_next_pass`,
  `an_unconfirmed_auto_retire_is_finished_by_the_reconciler` (deferred, not
  refused),
  `an_abort_previewed_early_and_applied_inside_the_margin_is_refused`,
  `a_late_abort_is_refused_at_the_mark`,
  `an_abort_refused_at_the_mark_hands_its_plan_back_and_lifts_old_marks`
  (through the apply; `role_keys::MARK_CLOCK_SKEW`, a test-only clock offset
  for one plan, stands in for the stall),
  `a_policy_deny_refuses_the_auto_retire`,
  `a_policy_requiring_consent_withholds_the_auto_retire`,
  `a_scheduled_preview_never_supersedes_the_initiators_plan`,
  `a_declined_identical_plan_does_not_hold_the_auto_retire`,
  `auto_retire_reports_each_distinct_state`,
  `the_rotation_step_up_states_auto_retire_and_overlap_until`, and
  `a_role_key_of_the_same_secret_refuses_the_retirement` (its own message);
  the pure rule in `vta_key_roles::rotate`'s tests
  (`vti_key_125_auto_retire_is_due_for_the_predecessor_from_overlap_until`,
  `a_schedule_without_an_initiator_still_reads`).

**Step 10c, as built (`vta/dids/keys/revoke/1.1` and `1.2`).**
`operations::did_webvh::key_roles_revoke` over the shared append for
`ChangePurpose::CompromiseRevocation`, and the pure half in
`vta_key_roles::revoke`; dispatched as `trust_tasks::dids_keys_revoke`.

- **The encoding** (CONVENTIONS §9.1, VTI-KEY-121, VTI-KEY-126, VTI-KEY-127).
  The method leaves its relationship and `keyRoles` and stays in
  `verificationMethod` with `revoked: compromisedSince`. The renderer already
  carried revoked methods, so later changes keep them. A key that is already
  revoked is in no role, so revoking it again is `keyNotFound`. A
  `compromisedSince` later than the request's `issuedAt` is
  `compromiseTimeInFuture`.
- **No overlap, never blocked** (VTI-KEY-123, VTI-KEY-182).
  - The preview is held past any plan in flight
    (`preview_with_id_for(.., true)`). The apply goes through
    `claim_and_append_for` for compromise, which sets aside every plan being
    applied — claimed, or holding a signed entry. A pending preview is not
    set aside: one of the same caller is superseded at the revocation's
    preview, and one of another caller goes stale when the revocation moves
    the head (#3279 review, N1).
  - A routine preview never supersedes a pending revocation of the same
    caller (`PreviewError::RevocationPending`, answered `conflict` naming the
    revocation; a scheduled retirement waits): previewing another change
    while the revocation's step-up is awaited would otherwise cancel it
    (#3279 review, L5).
  - Whoever else holds the material cannot veto the revocation (#3279
    review, M1). Every active record of the revoked key's material that the
    identity does not hold — another context's, an import, another
    identity's — is marked out of force with the identity's own records and
    revoked in the activating batch (`RemovalScope::take_compromised`), each
    alerted and audited `did.keys.revoke` naming its key id, its context and
    the identity whose role key it is, if any, so that identity's operator
    knows to revoke it there too (#3279 re-review, R3). The audit is written
    by whoever completes the plan — the request or the reconciler — from the
    records the activating batch actually revoked
    (`activate_and_complete_reporting`, `audit_compromised_revoked`), so a
    record that appeared after the preview is audited too, and an orphaned
    mark on such a record is revoked and audited the same way (R2, R5).
    The material is one secret however it is spelled: an Ed25519 key and the
    X25519 key converted from it (`key_custody::materials_of`), so a
    converted copy is taken though the change never names it (R4). Only a
    `vta/dids/keys/revoke` plan takes foreign records: `vta/dids/upgrade`'s
    `previousKeys: revoke` names level-1 methods that may have come from
    anywhere, and keeps the routine refusal (R3).
    Refusing would let the key's holder stop its revocation by importing it
    anywhere; leaving it would leave the key usable. A routine change is
    still refused by such a record, and a record of what the revocation only
    retires (the staged successor) still refuses it. And the door is closed:
    `keys/import` refuses the material of any key-role identity's active role
    key (`key_custody::refuse_bound_material`, VTI-KEY-071: a key serves one
    role of one identity, its material reused by no other record), as itself
    or as its X25519 conversion (R4), failing closed on a custodian record it
    cannot read. The offline `did:key` import refuses it too (R8).
  - Only a revocation whose step-up was asked for (the handler records when,
    `Observation::step_up_held_at`) or given, and not declined, blocks a
    routine preview: a dry run nobody sent for approval blocks nothing
    (#3279 re-review, R6).
  - A routine `requireConsent` policy decision never makes a revocation wait
    on a quorum (§6.5, *Conformance* item 6; #3279 review, S2): the policy
    gate clamps it to the plan-bound step-up the handler always demands,
    alerted (`policy_gate::never_waits_on_a_quorum`).
  - A mark is never overwritten or lifted by a plan that does not own it
    (#3279 re-review, R7). Each plan holding a key out of force has its own
    claim on the mark (`RetirementMark::also`), written compare-and-set; a
    plan's activation, release or orphan resolution gives up only its own
    claim, and the key is back in force only when no plan holds it. The
    break-glass `vta key-roles marks lift` lists every claim, refuses while
    any claim's plan exists, and lifts the orphaned mark compare-and-set
    against the row as read (#3279 third review, S1).
  - The key's records are out of force from the approved apply's mark, before
    the entry is published. `mark_pending_retirements` now takes the change's
    purpose, and skips `refuse_late_abort` for a compromise revocation (#3275
    review N3/L4). Test:
    `a_compromise_revocation_is_never_refused_by_the_late_abort_guard`, run
    within the margin before the switch and past the switch.
- **Rotations it supersedes** are recorded `aborted` (§6.4), in the batch
  that activates the revocation (`end_schedules`, which now ends each row
  once per batch).
  - Revoking a staged successor gives the predecessor back if the successor
    was never usable.
  - Revoking a predecessor before its switch takes its staged successor out
    of the document in the same change (`retireKey`), so the successor never
    activates.
  - Revoking a successor past the switch leaves the predecessor `retiring`,
    as an abort does. **Not changed** after #3279 review, L3, which suggested
    ending the predecessor's row too: the row is what holds the predecessor
    out of signing use (`key_out_of_force` reads it), so ending it would put
    back into force a key the rotation moved off. The cost stands: the role
    stays `rotationInProgress` until `overlapUntil`, or until the operator
    retires the predecessor (`keys/retire`), and auto-retire later records the
    rotation's completion under the id the revocation reported `aborted`.
  - The apply states its plan's change (#3279 review, L2): approval latency
    can carry a staged successor past its switch, and the entry still
    retires it as the approver was shown, so the response lists that
    `retireKey` (built from the plan, `target_of_plan`), logging the move.
- **Emergency replacement** (§9.3).
  - A key is minted when the caller asks (`replacement`), or when no other
    key of the role is in use. Never counted: the staged successor leaving
    with the change, and a revoked successor's predecessor — whether it is
    given back turns on when the approved apply marks, which the preview
    cannot know; a role given back its predecessor and a replacement is
    harmless where an empty one is not (#3279 re-review, R1, which reverted
    the review's N2 there). The others count by whether they are in force.
  - The replacement is minted at a fresh path (`mint_pending`), never the
    revoked key's, with the asked or the revoked key's algorithm. It is
    published `active` at once.
- **`update`** (§9.4).
  - `scope: key` records the exposed routine keys revoked. Those are the
    head's update keys in force, which the document does not list, so the
    plan's `revokeKey` has no verification method and `plan_removals` finds
    their records by material. The authority moves to the committed routine
    successor and a fresh one is committed. The document is unchanged.
  - With no sound committed successor (no record, or one out of force) the
    request is `noSoundSuccessor`.
  - `scope: boundary` below level 3 is `assuranceLevelMismatch`, naming
    deactivation and a successor identity. A recovery member beside `scope:
    key` is refused, never dropped (`check_recovery_members`:
    `assuranceLevelMismatch` below level 3, `notApplicableToRole` at it;
    #3279 review, L6).
  - A level-3 identity is refused for every request, as rotation refuses it
    (no role-key KEK, and no recovery path yet).
- **Authorization** (*Authorization*, §6.5): `update` needs the super-admin
  role. The other roles need context `admin`, attestation included:
  revocation is deliberately easier to reach than addition. A bound step-up
  is always required (`KeyChange::Revoke`), and a quorum never is.
  - **Raised upstream, not changed (#3279 review, L4):** `replacement: {}`
    on an attestation revocation lets a context admin publish a new
    attestation key, which `keys/add` and `keys/rotate` reserve to a
    super-admin. The specification permits it (*Authorization* with
    `replacement`), and the admin gains no key, but it changes the
    attestation key set at the cost of a false compromise claim. The
    resolution belongs upstream — for example, an optional replacement in
    `attestation` being a super-admin's.
- **Own identity.** Refused with `taskFailed`, alerted and audited
  `reason=ownIdentity`, as `keys/rotate` and `keys/retire` refuse it. The
  VTA signs as itself with keys loaded at boot and does not follow a change
  to them. The refusal tells the operator to take the VTA out of service and
  provision a successor. Step 10d forces the live session to reconnect
  after an own-identity key swap, but lifting this refusal also needs the
  new method ids carried into `signing_vm_id` and the bridge's signer, which
  only a restart does today.
- **Step-up words** (*Consent/purpose*; #3279 review, S1, L8). They state
  the compromise time — the revoked method's `revoked` in the plan's
  document, or for an `update` key the request's `compromisedSince`, which
  the plan's digest binds, floored to seconds — and the re-issue obligation
  for an attestation key, fitted to 500 characters by
  `dids_step_up::fit_reason`. Words that do not fit even shortened are never
  cut, which could drop the clause consented to: the hold refuses them
  `internalError` (#3281 review, L2).
- **A crash between the mark and the held entry** (#3279 review, L1). The
  reconciler's `settle` hands back a plan that holds no entry and lifts its
  marks — except a revocation for compromise's (any change that revokes a
  key, `vta/dids/upgrade`'s `previousKeys: revoke` included; #3279 third
  review, L1): it was authorized, and from
  then the key is used for nothing (*Conformance* item 1). Its marks are
  kept and alerted; resending the request finishes it — or, once the plan
  has lapsed, previewing the revocation again.
  A raise is the exception (#3279 final review; #3283 review, L1): once its
  level-1 update key was admitted — the `raised:` marker names its preview,
  written before it signs — its one admission is spent and a resend could
  only be refused. `settle` sets every such raise aside
  (`Reconciled::SetAside`), as a raise whose signature is spent is (#3241),
  a `previousKeys: retire` raise included (whose marks, a routine change's,
  are lifted); the alert names the way on: rotate the level-1 update key
  (`vta/webvh/dids/rotate-keys`), then preview the upgrade again. The
  whole-row `lift_pending_retirement` is now test-only.
- **A compromise plan's marks outlive it** (#3283 review, S1; the gap was
  open since #3279). Nothing lifts the marks of a plan whose change revokes
  a key automatically: not `settle`, not the request path's hand-back or
  set-aside (`apply_for`, on a mark refusal or a failed `set_prepared_past`),
  not the reconciler's two supersedes (a held or a quarantined entry the
  identity moved past, re-review L1), and not the plan sweep, which reaps a
  lapsed or set-aside compromise plan and leaves its marks as orphans (a
  routine plan's are still lifted with it). Every automatic drop goes
  through one rule, `role_keys::lift_unless_compromise`
  (`a_dropped_compromise_plan_keeps_its_marks_and_a_routine_one_lifts_them`).
  The orphan resolver keeps an orphan the identity still lists
  (`MarkResolution::Kept`) and revokes the record of one it no longer lists;
  it never lifts one. Since a lapsed revocation for compromise now leaves a
  kept orphan as its expected state, the resolver raises its
  `security_alert` once per mark and process and a plain warning on later
  passes (re-review, N1). The ways out are the owner-aware
  `vta key-roles marks lift` once every plan holding the mark is gone, and
  — for a level-1 identity, the set-aside raise's recovery —
  `vta/webvh/dids/rotate-keys`: it works while the marks stand (the update
  key it signs with is a webvh handle, not a marked record), writes the
  replaced material to the revoked history record (`<id>@<version>`), and,
  once the successor is installed under the id, releases the mark there
  (`role_keys::release_replaced_key_mark`, compare-and-set; the boot
  recovery of an interrupted rotation does the same, including when it finds
  the successor already installed and its staging record still there — the
  staging record proves the replaced material reached its history copy, and
  the release after the install may not have run, re-review L2), so the mark never
  holds the successor out of force and the compromised material is never
  active again. In that already-installed case the recovery releases only
  the claims whose `markedAt` is no later than the staging record's time:
  the staging record can survive into a serving VTA (a promotion that failed
  in-process after the install, or a boot whose recovery failed), and a claim
  written since is on the successor — a revocation for compromise of it,
  which must stay. A claim of unknown time, or an unreadable row, is kept,
  alerted (final review, V1). The recovery's not-yet-installed branch takes
  the same bound: marks are by id, so a claim on the method id written since
  the staging names the successor's key even while the replaced record still
  holds the id (#3286 review, L1). Everything the recovery releases is
  bounded. Only the release `promote` makes right after the install, normally
  under the identity's update lock, takes every claim; a request dropped
  while its write task runs lets that finish without the lock, and marking
  the successor in that window would need a whole preview, approval and apply
  (N1). The bound assumes the wall clock never runs backwards between the
  staging and a later claim (an NTP step, a VM snapshot resume, a `keys`
  backup restored onto a node whose clock is behind could date a later claim
  before the staging and release it; L2). Matching claims by the material
  they hold out of force would remove that assumption; it needs the material
  recorded in each claim, and is a follow-up
  (`rotate_keys_recovers_a_set_aside_compromise_raise`,
  `a_released_upgrade_revocation_keeps_its_keys_out_of_force`,
  `a_lapsed_revocation_keeps_its_keys_out_of_force_past_the_sweep`).
  Whether a stopped raise spent its admission is read from its own
  identity's `raised:<did>\0…` markers only (the log DID and, if it differs,
  the plan's), so another identity's unreadable marker no longer sets it
  aside (re-review L3, `only_the_identitys_own_raise_markers_are_read`); the
  family is one hidden segment, so the scan filters logical keys rather than
  narrowing the store prefix.
- **Sessions.** The handler kicks the collector on every apply that may have
  marked keys out of force — applied, being applied or unconfirmed — and the
  reconciler kicks it when it completes a change (#3279 review, L7). A
  collected session's
  fingerprint is keyed on the keys in force, so it is stale at the
  revocation, and the rebuilt one never loads the revoked key
  (`vti_key_123_a_collection_session_drops_the_revoked_key`). Every door
  refuses the key (`every_door_refuses`).
- **Not reported: `followUp`** (*Conformance* item 7, VTI-KEY-133). As for
  `vta/dids/upgrade` (8c-iii), the signing record cannot count what a
  revoked attestation key signed. The preview warns
  `attestationReissuanceRequired`, and the step-up words name the
  obligation. The divergence is recorded in the specification's Appendix F
  by a separate spec PR, with 8c-iii's.
- **Audit.** Every outcome is audited `did.keys.revoke`, with the role, the
  key or scope, `compromisedSince`, the request's `reason` (at most 200
  characters), whether a key was replaced, and the aborted rotation; the
  caller-written members are bounded and stripped of control characters
  (#3279 review, N4, L9). Every applied revocation and every refusal is
  alerted `security_alert`, once (N3).

**Step 10d, as built (the live session follows an own-identity key swap).**
The rotations of this VTA's own keys — `did:webs`'s
(`rotate_did_webs_role_keys`) and the legacy `webvh/dids/rotate-keys` of its
own `did:webvh` — take the replaced keys out of every holder through
`own_identity::replace_own_secrets`. That left the mediator connection
authenticated by a replaced key until it next reconnected, and a retired key
is used for nothing, a session it opened included (VTI-KEY-125).

- **The session is ended at the swap.** `replace_own_secrets`, still under
  `OWN_SECRETS_LOCK` and after both passes over the holders, calls
  `OwnSecretHolders::end_sessions`. For the running VTA that is
  `DIDCommBridge::end_session`: it unpublishes the session's wiring, so no
  send packs onto its socket from here, and cancels the session's end signal.
- **The session ended is the one installed.** `connect_once` starts the
  signal (`DIDCommBridge::begin_session`) with the session's install, under
  the same lock, so a connect racing the rotation is either installed first
  and ended, or copies the secrets after the swap. The rotation tests that
  race a connect assert the session installed meanwhile is ended.
- **One socket per DID, no duel.** The supervisor's inbound loop
  (`run_inbound_loop_until`) returns on the signal, and the supervisor tears
  the session down as for any ended session — unpublish, then
  `graceful_shutdown` — before it connects again. No second socket is
  opened beside the old one, and there is still one reconnect loop.
- **A reconnect authenticates with the new keys only.** `connect_once`
  copies the own keys held at that moment (`own_identity::session_secrets`).
  After the `did:webvh` rotation those are the successors under the same ids.
  After a `did:webs` rotation, which loads no successor until the restart, an
  own key named is missing, and the connect refuses rather than
  authenticate with nothing or come up unable to decrypt. The supervisor
  retries at the capped backoff until the restart, with a `security_alert`
  on every attempt (#3284 review, L5); frames for the new key wait at the
  mediator, unless `drain_inbox_on_start` deletes them at that restart. Its
  rotation alert says whether a session was ended: a rotation of the
  attestation key alone ends none (N1).
- **No copy of the ended session is used again** (#3284 review, S2). The
  bridge is not the only holder: an in-flight request's TSP sender, up to 32
  inbound handlers, and a push or a wake hold the session's transport, its
  ATM or its service. Two chokepoints reach them all:
  - the session's end signal travels with its wiring
    (`DIDCommBridge::tsp_wiring`), so every `TspTransport` taken from it
    refuses every send once it is cancelled (`a_transport_taken_before_its_session_ended_sends_nothing`),
    an outbound seam drops it from selection
    (`an_ended_sessions_tsp_sender_is_not_initiable`), and the inbound loop's
    handlers check it before a DIDComm reply or a relationship accept;
  - `end_session` invalidates the mediator access token the SDK cached for
    the session's profile (`AuthenticationCache::invalidate`). Every send
    through the session's ATM that is not a websocket frame — a TSP post
    (`send_raw`), or a DIDComm send once the websocket is stopped, which falls
    back to the mediator's REST API — carries that token, which a challenge
    signed by the retired key obtained. Invalidated, any holder must
    authenticate again with the keys held now. The SDK's send path never
    re-opens a websocket (`send_message_inner` posts over REST when the
    profile's socket channel is gone), so no late handler puts a second socket
    beside the new session.
- **The publish of the VTA's own rotated `did:webvh` comes first** (#3284
  re-review, M1, R2.1). The hosting service checks every request's proof
  against the issuer's document as it serves it (`did-hosting-common`'s
  `TransportBoundVerifier`, with one forced re-resolution that fetches the same
  served log). Its log-entry proof, made with the webvh update keys,
  authorises the entry, not the Trust Task. #3268's swap at the local commit
  therefore signed the publish with the successor, which the served document
  does not list, so it was refused over every transport. #3284 then added the
  session end, which made that a permanent lockout: the recovery and a restart
  were signed the same way, and the mediator refused the successor too. The
  HTTPS pre-check of the previous round is removed: the path was never the
  problem. Now:
  - for the VTA's own hosted DID, the commit stages only. The entry is
    published signed by the key the served document lists, over whatever
    transport the seam picks, the live session included;
  - only once the host has it are the records promoted (the replaced ones
    retired to history), the successors swapped into every holder and the
    session ended (`rotate_did_webvh_keys`'s deferred `finish`, in a task of
    its own). The trust-task handler runs the whole rotation in a task of its
    own too, so a dropped request cannot stop it between the publish and the
    swap;
  - that publish is the replaced key's last use. It is retired by the entry
    naming its successor, and retired at the swap in every holder
    (VTI-KEY-125). Before the confirmation nothing uses the successor (an
    inert staging record), and the replaced key works as before;
  - an unconfirmed publish keeps the replaced keys and staging records, marks
    the rotation pending (`own_rotation_pending`, per DID), and names a
    recovery that works: any update of the DID, or a restart.
    `complete_own_rotation`, run by every update's reconcile before anything
    else and by the supervisor before each connect while pending, works like
    this:
    - unless the `published` marker names the head, it asks the host
      (`did/info`, signed with the held key) and publishes again if the host
      lacks the head;
    - when the host already serves the rotation (a lost reply, or a crash
      between its confirmation and the swap), it refuses the held key, its
      `did/info` included. The completion then reads the published document
      as a resolver does (the local seed evicted) and confirms if it lists
      every staged key. It never signs with the successor to find out;
    - then it promotes and swaps;
  - at boot, `recover_staged_rotations` holds the VTA's own unconfirmed
    rotation (`held`) instead of promoting it, so the held keys load, and the
    supervisor completes it before its first connect. Promotion-only from the
    completion leaves an in-progress rotation's staging records alone: it runs
    inside the rotation's own update;
  - `did:webs` was reviewed for the same ordering and already publishes first
    (`rotate_did_webs_role_keys`: "Publish, then commit"). Its replaced keys
    leave the holders only after the publish.
- **A publish that landed unconfirmed is completed without waiting** (#3284
  third review, M2). A lost reply, or the `published` marker failing to write,
  leaves the host serving the rotation while the VTA holds the keys it
  retired. Before this change only a reconnect, an update or a restart ran the
  completion, and a healthy session can last days. Now:
  - the rotation's own task runs `complete_own_rotation` as soon as its update
    returns (the DID lock is free then). In the deterministic case (the marker
    failed to write) it succeeds at once;
  - while a rotation is pending, a daemon task (`retry_pending_own_rotation`,
    spawned by `server::run`) retries it from 5 s, doubling to 5 min. Once it
    has been pending 60 s, a failed attempt is a `security_alert`: the first,
    then one on a change into `Refused` (naming the way out of a refusal),
    and otherwise at most hourly, on a clock of its own (`alert_every`;
    fifth review, S7; sixth review, nit: a host flapping between no answer
    and `Served` no longer alerts on every change).
    It is the only alert of a pending rotation: the rotation's own failure and
    the supervisor's attempts warn (fourth review, L14);
  - **S3.** A failed completion reports what is known of the keys held
    (`OwnCompletionFailed::held`, a `HeldKeys`). They are `Served` only when
    the host answered `did/info` (which it verifies against what it serves)
    with a version short of the head, re-asked after a failed republish. The
    supervisor connects with the keys held only then. A refusal, a failed
    resolution or any unknown outcome holds the connect and backs off,
    because a mediator still caching the old document would accept the retired
    keys;
  - **S5** (fourth review). A host that *refused* the held key's proof
    (`webvh_host::refused_the_proof`: a signed `proofInvalid` or
    `proofRequired` refusal; `permissionDenied` is standing, not the key, and
    a bare `unauthorized` is the host's answer to bearer or session auth only,
    so neither is one) shows the key is retired, so the failure is `Refused`,
    and `complete_own_rotation_checked` also ends every live session the keys
    authenticated, under `OWN_SECRETS_LOCK`, raising one alert when it ended
    one. Under that lock it first re-checks that the rotation is still
    pending: a completion that finished while it waited has installed the
    successors, and the session up now is theirs (fifth review, L17). The
    check and the recording of the refusal take the pending set's lock, the
    one its clearing holds, so a refusal answered before a concurrent
    completion is never recorded after it. A host that did not answer leaves `Unknown`, and the live session is
    kept: the keys may well be current. The stub host now signs its
    `proofInvalid` refusal, as the real host signs refusals, since the client
    does not believe an unsigned one (SEC-4254 VTI-B086);
  - **L18** (fifth review; sixth review, S8). A refused key signs nothing, at
    any door, until the rotation completes (the retired-key rule). The refusal
    is recorded per DID (`own_identity::own_keys_refused`), with the material
    refused: the public keys of the records active at the methods the pending
    rotation replaces. It is cleared with the pending rotation when the
    completion installs the successors, or when the host answers the keys held
    (below). Two doors hold it:
    - **The resolver's:** `own_identity::own_secret`, the one production read
      of a secret from a resolver. `tests/it/own_secret_census.rs` pins every
      direct read to it; the only other reads are `connect_once`'s presence
      checks, which sign nothing. Through it, these refuse:
      - reply proofs: `sign_response` answers a success with the `cannot_sign`
        error naming the retired key, unsigned;
      - originated requests: `sign_outbound_request` on the bridge and the
        spine, including push composition and new push attempts. Their
        chokepoint, `trust_tasks::sign_as_authentication`, refuses too;
      - consent and step-up requests: `load_operational_secret` refuses with a
        503;
      - the first-enable handshake, which also refuses while the rotation is
        pending (S8);
      - audit checkpoints, skipped for the interval (S8);
      - a session's keys (`session_secrets`).
    - **The store's:** `key_custody::require_key_in_force`, which both
      internal-authority loaders pass (`get_key_secret_internal`,
      `get_key_signer_internal`). It refuses a record whose public key is
      material refused (S8), covering:
      - the `credentials/issue` signer;
      - the VtaAuthorization VC signer;
      - the sealed-transfer producer key.

      The check is by material, not by id: until the completion promotes the
      successor to the method id, the record there is the held key, and the
      successor must load for the completion to install it. The census pins
      that both loaders pass the check, and that the check consults the
      material.
    - **Drains:** the REST push drain skips its passes, and so does the TSP
      drain of a session. What is queued stays queued, its attempts uncounted.
  - **L20: refused at boot until the host answers** (sixth review). The
    record lives in memory, so a restart lost it, and for the seconds before
    the first completion attempt the held key signed again. Now:
    - A boot that holds a rotation of the VTA's own DID presumes its keys
      refused (`presume_own_keys_refused`), with the held records' material.
    - A boot whose recovery failed does the same with no material known. Only
      the resolver's door then applies.
  - **L19: a refusal can end without a restart** (sixth review). A refused
    completion first resolves the published document, which needs no
    signature. It completes if that document lists every staged key.
    Otherwise, when a re-ask is due, it puts the held keys to the host once:
    one `did/info` signed with them, inside `own_identity::asking_the_host`,
    the one signature a refusal allows. A re-ask is due:
    - never yet asked, for a refusal presumed at boot (L20);
    - otherwise after `OWN_REFUSAL_REASK_AFTER` (1 h).

    The host has no unsigned `did/info` (only `server/info` is anonymous), so
    this ask is the only way to learn of a false refusal. It is one request
    the host already refuses, so it gains an attacker nothing.
    - **An answer** clears the refusal: the host verified the keys against
      what it serves. The completion then republishes as before.
    - **A refusal** confirms it.
    - **No answer** leaves a presumed refusal due at the next attempt, and
      makes a confirmed one wait the interval.

    The refused alert says this, and that a restart asks at once.
  - **L21: pushes are re-issued after a key rotation** (sixth review).
    Pushes queued before a swap carry proofs by the replaced key, which
    recipients refuse.
    - `replace_own_secrets` marks the DID's pushes due to be re-issued
      (`own_push_reissue_due`).
    - The REST drain then re-issues every push the DID signed whose attempt
      is not yet handed off, signed by the successors, before it sends
      anything (`trust_task_push::reissue_unsent`). The TSP drain holds until
      that is done.
    - A TSP or REST attempt loads the document from the record, so it sends
      the new attempt. A sealed DIDComm attempt is settled `Failed`, and the
      sweep escalates with the new document.
    - What is not covered: an attempt already handed off is out of reach, as
      a copy a mediator holds always was. A sealed DIDComm attempt that a new
      session's main drain sends before the REST drain's next pass (2 s) goes
      out with the old proof, and its recipient refuses it.
  - **L13.** On a `Served` answer when none came within twice the cap
    (10 min), the retry's wait goes back to 5 s: the supervisor connects on
    that answer, and a republish the host was still processing can retire the
    keys at any moment. Only then (fifth review, S7; sixth review, nit). These
    back off to 5 min like any other, rather than republish every 5 s:
    - an answer that stays `Served` (a host refusing the republished entry
      while it serves the old document);
    - a host flapping between no answer and `Served`. At the cap, alternating
      answers bring a `Served` every two waits, hence the window of twice the
      cap;
  - **L15.** A connect held off by a pending rotation is re-checked every
    15 s, and that wait is not counted toward the reconnect horizon, so a
    rotation pending longer than it does not stop the supervisor for good;
  - **L16.** The pending flag is a per-DID set (`own_rotation_pending`,
    `set_own_rotation_pending`, `any_own_rotation_pending` for the daemon),
    so VTAs and tests sharing a process do not see each other's;
  - **L9.** A boot whose `recover_staged_rotations` fails sets the flag and
    alerts. The completion then decides; it is a staging scan when nothing is
    staged;
  - **L10.** The deferred finish takes the DID lock and runs only while its
    own rotation's staging records remain. A completion that took the lock in
    between has already promoted and swapped, and a second swap would end the
    session the successors opened;
  - **L11.** A rotation attempted while one is held is refused (`Conflict`),
    naming the pending rotation, instead of advising a realign;
  - **L12.** The completion considers only the staging records the local head
    publishes. A leftover from a rotation that never committed (its unstaging
    is best effort) no longer blocks the resolution path;
  - **L8, noted, not changed.** While a rotation is pending, this VTA's own
    local resolver entry is the unpublished head (seeded at the commit, and at
    boot from the local log), so a local self-resolution sees successor keys
    the VTA does not use. The completion evicts the entry before resolving, so
    it is unaffected. Seeding from the published version while pending would
    need the published log, which the VTA does not keep apart from its own.
- **A session's outbox loops end with it** (#3284 third review, S4).
  `build_messaging` spawned the drain, outbox poll, confirmation sweep, reaper
  and the push drains per session. `affinidi-messaging-delivery` 0.3.5's loops
  have no exit (`loop { ticker.tick() … }`). Every ended session left them
  draining the shared outbox over its dead transport, which now fails every
  send (`TaskUnavailable` after `terminate`). In 0.3.5 a transient failure
  counts as an attempt: `attempts` is bumped and the next try backs off
  exponentially (capped). There is no attempt limit; the entry's
  `deliver_by_ms` is the bound. So stale loops delayed the live session's
  sends, possibly past their window, and raced it to settle them. The session
  now keeps their abort handles (`VtaMessaging::background`, a
  `SessionTasks`). The REST push drain is not the session's: it uses no
  mediator session, so it runs once per messaging generation (`push::spawn_rest_push_drain`,
  started by `server::run` and by `vta-test-support`'s transport harness),
  and REST pushes go out while the VTA is off its mediator (fourth review,
  S6). Only the TSP push drain, bound to the session's ATM, is in
  `SessionTasks`. The supervisor stops them before `tear_down_session`, and
  dropping the session stops them too. Nothing durable is lost: an entry stays
  queued until a transition settles it. A send in flight when aborted may be
  sent again by the next session, which the outbox's at-least-once contract
  allows. Adding the public field is breaking; the PR is already marked `!`.
- **Every teardown reaches the session's ATM** (#3284 re-review, S2b, L7).
  `clear_messaging` dropped the end signal without cancelling it, so a session
  that ended on its own just before a rotation kept a live-looking transport,
  the retired keys in its ATM's resolver, and its cached token. Now:
  - every clear cancels the signal (the supervisor reads "ended for rotation"
    before the teardown);
  - the supervisor's teardown (`DIDCommBridge::tear_down_session`) stops the
    ATM's authentication task (`AuthenticationCache::terminate`, which waits
    for it and cancels authentications in flight, so none caches a token
    afterwards and nothing holding the ATM authenticates again);
  - it also takes the own keys out of the ATM's copy;
  - `end_session` terminates an ended session's authentication the same way.
    A harness's kept wiring is invalidated, and the invalidation is waited
    for: an `authenticated()` query after it is answered in order. Only there
    can an authentication already in flight still cache, as documented;
  - the transient mediator-switch prover holds `OWN_SECRETS_LOCK` for its
    whole life, so no rotation coexists with it.
- **The reply of a rotation sent over DIDComm or TSP is lost** (#3284 review,
  L1): it is answered on the session the rotation ends. Documented: send an
  own-identity rotation over REST (`docs/02-vta/mediator-connection.md`).
- **R1.1, R6.2.** Across the gap, a send fails fast ("not initialized"), and a
  guaranteed send stays in the outbox for the next session, as for any
  reconnect. The connection state reads from the transport, so it goes false
  with the socket. Nothing is latched.
- **The cost.** The swap of the VTA's own `did:webvh` runs once the host
  confirms the entry. The session it ends reconnects with the successor,
  which the mediator refuses for as long as its DID-resolution cache holds
  the old document (up to its TTL; #3284 review, N2). The reconnect backoff
  (cap `reconnect_backoff_cap_secs`, default never giving up) covers that.
  It is availability given up in the key's favour, the same trade-off the
  swap itself makes. An unconfirmed publish costs nothing more: the VTA keeps
  the keys the published document lists until it is confirmed.
- **The holder trait** (#3284 review, L2, L3, N3). `end_sessions` is a
  required method returning a future, with no default: a holder that forgot
  it would silently keep a session a retired key authenticated (a breaking
  change to the public `OwnSecretHolders`). The `Vec` of resolvers holds no
  session and says so. `end_session` clears the wiring only for a session
  begun, so a harness that publishes wiring without one (`vta-test-support`'s
  `MockVta`) keeps it, its token invalidated all the same; `begin_session` is
  `pub(crate)`.
- **Not done.** The own-identity refusal of `keys/rotate`, `keys/retire`,
  `keys/revoke` and `dids/upgrade` stands: following new method ids needs
  `signing_vm_id` and the bridge's signer to change, which a restart does.
- **Tests.**
  - `own_identity::tests::replacing_own_keys_ends_the_session_after_they_are_gone`:
    under the lock — read from a task-local `replace_own_secrets` sets around
    the call, exact where a `try_lock` on the process-wide lock was not (L6)
    — and after both passes.
  - `the_app_state_ends_the_bridges_session`: the production holder.
  - `a_session_is_not_built_without_an_own_key`.
  - `didcomm_bridge::tests::ending_a_session_cancels_its_signal_once`.
  - The two connect-race tests, which now also assert that the session is
    ended.
  - `an_own_hosted_rotation_publishes_with_the_served_key_then_swaps`,
    against the stub host, which now verifies the request proof of a DID it
    serves against the document it serves. With the old ordering this test
    fails with `proofInvalid`.
  - `an_unconfirmed_own_rotation_keeps_its_keys_until_an_update_completes_it`:
    a refused publish keeps the keys. A failed completion reports the keys
    held as current (S3: the host answered `did/info` with the old head), and
    another rotation is refused naming the pending one (L11). A restart holds
    the rotation, and a `ttl` update completes it and then publishes signed by
    the successor.
  - `a_lost_publish_reply_is_completed_by_the_rotation_itself` (M2, L12): with
    a leftover staging record present, a lost reply is completed by the
    rotation's own task, with no reconnect, update or restart. It fails with
    the immediate completion removed.
  - `a_pending_own_rotation_is_completed_in_the_background` (M2, S3): the host
    refuses the held key and the DID does not resolve, so the completion
    reports the keys held as not known current. Once the DID resolves,
    `retry_pending_own_rotation` completes it.
  - `messaging::service::tests::a_torn_down_session_stops_its_loops` (S4).
  - `a_pending_own_rotation_is_completed_in_the_background` also holds S5: the
    refusal is `Refused` and the live session is ended. It fails with the
    classification disabled. `webvh_host::tests::only_a_refused_proof_reads_as_the_key_refused`
    holds the classification itself.
  - `messaging::push::tests::rest_pushes_drain_while_no_session_is_up` (S6).
  - `rotate::tests::the_own_rotation_retry_backs_off_while_served_and_alerts_on_refusal`
    (S7, sixth review nit): the waits and alerts of two scripted runs, one
    with a refusal and one with a host flapping between no answer and
    `Served`. It fails with the reset on every `Served` answer, or with an
    alert on every attempt.
  - `own_identity::tests::a_refused_own_key_is_handed_out_only_to_ask_the_host`
    (S8, L19, L20): `own_secret` refuses outside `asking_the_host`, a presumed
    refusal is due to be asked at once, and a confirmed one only after the
    interval.
  - `tests/it/own_secret_census.rs` (S8) pins every direct resolver read to
    `own_secret`, and pins that both store loaders pass
    `require_key_in_force`, which consults the material refused.
  - `an_unconfirmed_own_rotation_keeps_its_keys_until_an_update_completes_it`
    also holds L20. After the restart the held key is refused at both doors.
    The update's completion asks the host once, the host answers, the refusal
    is cleared, and the successor loads. It fails with the boot presumption
    removed, and with the store's check removed.
  - `trust_task_push::…::pushes_not_yet_handed_off_are_reissued_after_a_key_rotation`
    (L21).
  - `rotate::tests::a_refusal_is_recorded_only_while_the_rotation_is_pending`
    (L17).
  - `a_pending_own_rotation_is_completed_in_the_background` also holds L18:
    after the refusal the held key signs no request and no response, and
    after the completion the successor signs.
    `messaging::push::tests::rest_pushes_wait_while_the_own_keys_are_refused`
    holds the REST drain: nothing is sent and the entry stays queued with no
    attempt counted, then it goes once the refusal is cleared.
  - The resolution fallback's real path (evict, then resolve over the
    network) still has no test; the tests answer it through
    `published_hook`.
  - `didcomm_bridge::tests::a_torn_down_session_keeps_no_key_and_cannot_authenticate`.
  - No test runs a live mediator reconnect. The supervisor's teardown and
    reconnect path is the one every ended session already takes.
- **Documented** (#3284 review follow-up, `docs/02-vta/mediator-connection.md`):
  after a restart with an own rotation pending the VTA signs nothing until
  its host answers, so a Trust Task success is answered with an unsigned
  `internalError` (HTTP 500, not retryable, the work done) while the host is
  unreachable — fail closed, by choice; and a boot whose recovery
  of staged rotations errors closes only the resolver's door (the refusal
  carries no material) until the first completion attempt decides.
- **A `did:scid` VTA's own rotation behaves as a `did:webvh` VTA's.** This
  closes the gap #3292 left open, where completion stayed refused until a
  restart. The VTA is configured as its `did:scid`, and its records are
  named under its `did:webvh` log.
  - **Recognised as its own log.** `rotate_did_webvh_keys`, the update's
    completion and the boot recovery (`recover`) all ask
    `rotate::is_own_log`: the configured DID, or exactly the log
    `webvh_store::log_did_for` names. A raw comparison took the rotation for
    another DID's, and it was swapped at the commit, before any publish. An
    identity comparison (`own_identity_key`) took any log with the same SCID
    as its own (review L1). The refusal, pending and re-issue maps stay keyed
    by identity, and an undecodable staging record is still matched by
    identity, which fails closed.
  - **The messaging SDK is gated (review M1).** `AppState.atm`'s TDK reads
    the VTA's own keys inside the SDK, where `own_secret` never sees the
    read: the `vault/upsert` unseal, the `vault/release` and
    `vault/proxy-login` authcrypt pack, and the mediator authentication of the
    startup queue recovery. Its resolver is now
    `own_identity::gated_sdk_resolver` over the shared store. That is a proxy
    task on `ThreadedSecretsResolver::new(Some(tx))`: while an own key is
    refused (`own_keys_refused`), `get_secret` answers `None` and
    `find_secrets` leaves the key out. Writes and removals pass through in
    order, and a failed read answers nothing. The one ask a refusal allows
    does not lift the gate, because it signs through `own_secret`. The
    startup recovery moved into `supervise`, past the own-rotation gate, and
    runs once only when `server::startup_recovery_may_run`.
    `own_secret_census::every_resolver_handed_to_the_sdk_is_gated` fails on
    a `with_secrets_resolver` without the gate, and on any unlisted
    `secrets_resolver().insert`. Each listed insert states why it holds no
    refused key: the session ATM is built from `session_secrets` under
    `OWN_SECRETS_LOCK`, past the gate; the transient handshake reads through
    `own_secret`; the collector and watch addresses hold other DIDs' keys;
    `vta status` runs offline.
  - **Completed in-process, without a restart.** The completion is called
    with the configured DID. It finds the log (`webvh_store::log_did_for`)
    and locks it. It reads the log's records: the `published` marker, the
    staging records, the published document and the boot recovery's `only`.
    It signs as the `did:scid`.
  - **The live secret ids are the `did:scid`'s.** `own_identity::live_secret_ids`
    and `as_live_secrets` map log method ids to the ids the VTA holds
    (`self_secret_ids`, moved out of `server.rs`). Both the swap
    (`install_own_identity`) and the completion map through them, so the
    swap, the session end and every gate reach the keys the signers read.
  - **L-a.** `OWN_PUSH_REISSUE_DUE` is keyed by identity, so a re-issue
    that the log's rotation sets is read by the push gates under the
    `did:scid`.
  - **L-b.** The named-material cache is keyed by the keyspace's
    `cache_scope()` (`vti_common::store`, unique per keyspace in the
    process) and its ticket, so two stores in one process no longer share a
    scan.
  - **Tests.** The stub host verifies a `did:scid` issuer against the log
    it serves, read under the `did:scid`. The tests are:
    - `a_did_scid_vtas_own_rotation_publishes_then_swaps_its_live_keys`:
      publishes, swaps, and then the successor signs an update the host
      accepts;
    - `a_did_scid_vtas_lost_publish_reply_is_completed_in_process`: the
      refused key signs nothing, then the completion swaps and the
      successor signs;
    - `a_staged_rotation_of_a_did_scid_vta_completes_after_a_failed_boot_recovery`;
    - `own_identity::tests::{a_did_scid_vtas_log_ids_map_to_its_live_secret_ids, the_push_reissue_is_due_for_an_identity}`;
    - `vti_common` `the_cache_scope_names_one_keyspace_of_one_store`;
    - `only_the_logged_did_of_a_did_scid_vta_is_its_own` (L1);
    - `own_identity::tests::the_sdk_resolver_refuses_an_own_key_while_it_is_refused`,
      which also holds back the startup recovery, and `tests/it/own_keys_refused_sdk.rs`:
      while refused, a sealed secret is not decrypted and a release or
      proxy-login answer is not packed. Both fail without the gate (M1).
  - **The stub host's simplifications** are listed on
    `vta-test-support`'s `served_document`: it requires `alsoKnownAs`, keeps no
    resolver cache, checks no deactivation and ignores `src`.

**Step 10e, as built (`keys/list` states a planned rotation).** Before it,
`includeHistory` read every change from the verified history alone
(`vta_key_roles::listing::rotations`, one record per version and role), so a
planned rotation's phase-1 entry read as an `addition`, `completed`, and its
retirement as a separate change: the history records no rotation, only the
entries that carry one.

- **What the VTA records, and for how long.** A rotation's identity (its
  `rotationId`, the plan's `previewId`), its sides, its times, `autoRetire`
  and initiator are in its two `role_schedule:` rows
  (`vta_key_roles::rotate::KeySchedule`), written in the activation batch of
  the phase-1 entry. The plan is deleted at activation. The rows mostly go as
  the rotation ends (`role_keys::end_schedules`), but **not all**: a
  completion removes the successor's row only past the switch; an abort
  after the switch (or one whose mark is late or of unknown time) keeps the
  predecessor's row, which then holds it out of use; a row whose record would
  stay active is kept, alerted; and a predecessor with `autoRetire: false`
  keeps its row past `overlapUntil` until it is retired by request. A later
  rotation of the role overwrites its successor's row with its own. Nothing
  else ties a predecessor to its successor once the rows are gone: the
  successor's `role_binding` keeps the plan's `previewId` but not which task
  minted it, the retired record keeps no plan, `ChangePurpose` is never
  stored, and the audit rows (`did.keys.rotate` / `retire` / `autoRetire` /
  `revoke`) are pruned by retention and are a log, not a store a read answers
  from.
- **So the record is built for what the rows still describe.**
  `vta_key_roles::listing::planned_rotations` groups the rows of the
  identity's own keys (read by the ids of its custodian records, never a
  caller's; a row naming another DID is dropped) by `rotationId` and states
  `KeyChangeRecord` with every required member and only recorded optional
  ones: `kind: planned`, `role`, `startedInVersionId`, `cacheHorizonAt`,
  `activatesAt`, `overlapUntil`, `autoRetire`, `initiatedBy` (absent on rows
  from before 10b), `predecessors`, `successors`, and for an ended rotation
  `endedAt` and, where a version ended it, `endedInVersionId`. Left out
  because nothing records them: `startedAt` (no publication time is kept),
  `reason` (never stored), `approvals` (the plan held them). A time no date
  can state is an error (`ListingError::TimeOutOfRange`), never 1970.
- **The state, from `KeyChangeState`'s own definitions** (the pinned
  `vta/dids/keys/list/1.1` bundle), reading the versions after the start
  with their `versionTime`, and the clock:
  - `aborted` — "the successor was retired instead of the predecessor, or a
    revocation superseded the change": a successor out of the role, or a
    predecessor revoked, in a version **before `overlapUntil`**. Before or
    after the switch alike, which is how `keys/retire` answers the same
    abort (10a): the predecessor is never brought back once the successor
    could have been used, but it was not the one retired. A successor that
    leaves at or after `overlapUntil` was the key in use for the whole
    overlap and was replaced later — by a second rotation, which
    `rotationInProgress` admits only after `overlapUntil` — and ends nothing
    of this rotation (#3290 review, S1: read as `aborted` it told an
    administrator that a key in use for the whole overlap never was).
  - `completed` — "every predecessor retired, or the change is published
    and any overlap it began has ended": every predecessor out of the role in
    a version before `overlapUntil` (ended there, at its `versionTime`), or
    `overlapUntil` reached (ended then; the version that later removed the
    predecessors, if one has, named). **The schema's text settles L1**: past
    `overlapUntil` the overlap has ended, so the change is `completed` even
    while a predecessor (`autoRetire: false`) is still published — never
    `overlapping` for ever. No Appendix F row is needed. The key itself is
    still listed `retiring` in `roles` until its retirement entry: that is the
    key's state, which a resolver still sees published, not the change's.
  - otherwise `staged` before the switch, `overlapping` from it.
  - A version after the start that is not a key-role identity binds no key
    to any role and is skipped (#3290 review, L2), never read as every key
    having left. With no start in the log, only the latest version is read,
    and no ending version is named (it may not be the first to show it).
- **In place of the phase-1 entry.** `PlannedRotation::supersedes` matches
  the history's `addition` at the rotation's start version whose keys are all
  its successors; the custody projection states the rotation there instead.
  A rotation whose start the log does not hold is stated before the
  published changes. The retirement entry that ends one stays its own record
  (it is a published change).
- **Custody projection only** (CONVENTIONS §11): `staged` and `overlapping`
  state which published key the VTA is not signing with, and the times are
  deadlines. The public projection keeps the history's records, the phase-1
  entry an `addition`. The gate is `keys/list`'s own: a context `admin` with
  act scope over the identity's context (`has_context_access`) or a
  super-admin. An administrator of another context reaches no such identity
  (`notFound`); a caller acting in the context without the admin role gets
  the public projection.
- **Not done in 10e — the data was missing, not the code.** A completed or
  aborted rotation with no row left was read from the history alone (its
  phase-1 addition and its retirement). The maintainers decided the VTA keeps
  a durable per-rotation record (the did:webvh history keeps what was
  published, the VTA keeps which change was which): built in *Step 10f*.
- **Not changed (#3290 review, N2).** `bindings_for` skips an unreadable
  `role_binding:` row, so that key's schedule is not read and its rotation
  falls back to the history's records. A read, with the use gate elsewhere;
  only an unreadable schedule row is an error here.
- **API.** `ChangeState` gains `Staged`, `Overlapping` and `Aborted`, and
  `ListingError` gains `TimeOutOfRange` and `VersionTimesMisaligned` (both
  `#[non_exhaustive]`); `PlannedRotation` (`#[non_exhaustive]`) and
  `planned_rotations` are new: additive.
- **Tests.** `vta_key_roles::listing`'s
  `vti_key_122_a_planned_rotation_is_read_from_its_schedules_conventions_10_2`,
  `past_overlap_until_a_rotation_is_completed_by_the_schemas_definition`,
  `a_planned_rotation_ends_where_the_history_shows_it_conventions_6_4`
  (retired inside the overlap, retired at `overlapUntil`, aborted before and
  after the switch, a revoked predecessor),
  `a_successor_replaced_by_a_later_rotation_does_not_abort_the_first` (S1),
  `a_version_that_is_not_a_key_role_identity_ends_nothing` (L2),
  `a_rotation_whose_start_is_not_in_the_history_is_read_from_the_latest`,
  `an_out_of_range_time_or_misaligned_times_are_refused` (N3);
  `trust_tasks::dids_keys_rotate::tests::vti_key_122_keys_list_history_states_a_planned_rotation_in_custody_only`
  (custody record equal to `keys/rotate`'s, staged then overlapping, no
  phase-1 addition beside it; the public projection without the plan, a
  deadline, `staged` / `overlapping` or an initiator; another context's
  administrator `notFound`, an `initiator` of the context public; a row
  naming another DID dropped; the successor's private half, derived, in no
  encoding in either projection).

**Step 10f, as built (a durable record per rotation).** The open item of
#3290's review: once a rotation had ended, its schedule rows were mostly gone,
the plan was deleted at activation, and nothing tied the retired key to its
successor, so `keys/list` showed the two as separate records (the phase-1
addition and the retirement), and with the start missing from the log
`endedAt` was only the latest version's time, an upper bound (L5).

- **The record.** `vta_key_roles::rotation_record::KeyRotationRecord`, one
  per rotation, keyed `rotation_record:<did>|<rotationId>` in the `keys`
  keyspace (`role_keys::ROTATION_RECORD_PREFIX`; `|` never occurs in a DID):
  role, predecessors and successors (verification methods), the starting
  version and its `versionTime` (`startedAt`), cache horizon, switch,
  `overlapUntil`, `autoRetire`, initiator, and, once ended, `ended`: the ending
  entry's `versionTime` and `versionId`, the plan that ended it and the
  cause (`EndCause`: predecessors retired, auto-retired, predecessor revoked,
  successor retired, successor revoked). Public data and times only.
- **Written and closed in the activation batch** (`role_keys::activation_batch`),
  the one chokepoint every key-role change passes once its entry is durable
  where it is published (R2.1): `keys/rotate` by request, the reconciler's
  resume, `keys/retire`, auto-retire and `keys/revoke` all activate through
  `activate_and_complete_reporting`. The start is written beside the schedule
  rows it is built from (`KeyRotationRecord::from_rows`), `require_absent`;
  the end (`end_rotation_records`, beside `end_schedules`) rewrites the record
  `require_unchanged` against what was read, so a concurrent change fails the
  batch, which the activation rebuilds. Nothing is recorded ended before the
  entry ending it is durable. A record already closed (an earlier attempt of
  the same activation applied its batch) is left. Times come from the
  prepared entry's `versionTime` and are never guessed (#3323 review, L1):
  where it cannot be read, the start is recorded without a time and the end
  closes nothing, leaving the record open for the history and the clock to
  read. The activation time is always later and would read a revocation
  inside the overlap as one after it.
- **The cause, by `KeyChangeState`'s definitions** (`KeyRotationRecord::ending`,
  the same rules 10e reads the history with): a predecessor revoked before
  `overlapUntil` aborts (and is the cause even though `keys/revoke` retires the
  staged successor in the same change); a successor out before `overlapUntil`
  aborts; one out at or after it ends nothing of this rotation (S1); otherwise
  the rotation ends once every predecessor is out (named by the change, or its
  key record absent or no longer `active`; a key record that cannot be read
  is read as still in force, alerted, never as out, so the record stays open
  and the activation never stalls on it: #3323 review, L2, VTI-KEY-074). A
  predecessor revoked at or after `overlapUntil` by a change that ends nothing
  (another predecessor still in force) is noted on the record
  (`revokedPredecessors`), and the change that later ends the rotation records
  the revocation as its cause (L3). The VTA's own retirement is recognised by
  its plan's request digest, which `key_roles_auto_retire::request_for_parts`
  fixes from the schedule row alone; that operation is did:webvh's, so a build
  without `webvh` has no auto-retire to recognise.
- **Own identity.** `keys/rotate`, `keys/retire` and `keys/revoke` refuse the
  VTA's own identity, so no planned rotation of it exists to record; the
  own-identity rotations (`did:webs`, the legacy `webvh/dids/rotate-keys`) are
  not planned rotations and have no schedule, so they are read from the
  history as before.
- **keys/list** (custody projection only, as 10e):
  `listing::planned_rotations_recorded` reads a rotation from its record where
  there is one (its rows ignored), else from its rows as 10e did. A closed
  record states `state`, `endedAt` (`RotationEnd::ended_at`: an abort at its
  entry, a completion at its entry or `overlapUntil`, whichever is first) and
  `endedInVersionId` exactly, and `startedAt` from the record. The
  retirement the closed record names as its end is not stated beside it
  (`PlannedRotation::absorbs`): an ended rotation is one record. A revocation
  for compromise stays its own record (VTI-KEY-120), and an end read from the
  history (no record) absorbs nothing, since its ending version may not be the
  first to show it. The public projection is unchanged.
- **What the schema allowed.** The pinned `vta/dids/keys/list/1.2`
  `KeyChangeRecord` already defines `startedAt`, `endedAt`,
  `endedInVersionId`, the `predecessors` / `successors` pairing and the state,
  so only those are filled. It has no member for why a rotation ended beyond
  `completed` / `aborted`, so `EndCause` and the ending plan stay internal;
  stating them needs a specification change in dtgwg-trust-tasks-tf first.
  `reason` (the operator's stated reason) is not filled: the plan does not
  keep it, and adding it is a change to the stored plan, not to this record.
- **Existing VTAs.** A rotation activated before this build has no record and
  is read exactly as 10e reads it: from its rows, and with none left from the
  history alone. Nothing is backfilled: nothing the VTA kept says which
  retirement ended which rotation, and nothing is inferred.
- **Backup.** History, so it is in backups: a row of `keys`, which
  `vta_keyspaces::BACKED_UP` exports whole, and not an
  `ENVIRONMENT_BOUND_ROWS` prefix. No new keyspace, so no registry or
  backup-partition change; the key family is declared in
  `vta_keyspaces::layouts::KEYS_LAYOUT` (`rotation_record`: the DID hidden up
  to `|`, the rotation id hidden), which the store's key census requires.
- **API** (`vta-key-roles`, additive): `rotation_record` (`KeyRotationRecord`,
  `RotationEnd`, `EndCause`, all `#[non_exhaustive]`),
  `listing::planned_rotations_recorded`, `PlannedRotation::absorbs` and its
  `started_at` (`PlannedRotation` is `#[non_exhaustive]`);
  `planned_rotations` keeps its signature.
- **Tests.** `vta_key_roles::rotation_record`'s
  `a_record_pairs_the_rows_of_one_activation`,
  `each_end_is_classified_by_key_change_state`,
  `a_rotation_with_two_predecessors_ends_once_both_are_out`,
  `a_revocation_past_the_overlap_is_the_cause_of_the_later_end`;
  `vta_key_roles::listing`'s
  `an_ended_rotation_is_read_from_its_record_as_one_change` (pairing, exact
  times, the retirement absorbed and the update role's movement not, a record
  winning over rows, the rows' fallback, a compromise kept beside it) and
  `a_record_states_exact_times_when_the_start_is_not_in_the_history` (L5);
  `trust_tasks::dids_keys_rotate::tests::retire::step_10f_retiring_the_predecessor_closes_the_rotations_record`
  (written at the start, closed by the retirement, one custody record, the
  public projection unchanged, the fallback with the record removed),
  `step_10f_an_abort_closes_the_rotations_record`,
  `step_10f_auto_retire_closes_the_rotations_record`,
  `step_10f_the_rotation_record_is_in_the_backup` (a real export, decrypted),
  `revoke::step_10f_a_revocation_closes_the_rotations_record`;
  `operations::dids::role_keys::tests::step_10f_no_readable_version_time_closes_nothing`,
  `step_10f_an_unreadable_predecessor_record_is_read_as_in_force` and
  `step_10f_a_revocation_past_the_overlap_is_the_later_ends_cause`; and
  `vti_key_122_keys_list_history_states_a_planned_rotation_in_custody_only`
  (`startedAt` from the record; the L4 fallback with the record removed).

Order rationale: 1–3 are foundations with no wire surface beyond the refusal;
level determination (2) comes first among them because every verifier can use
it at once and it changes nothing for level 1. 4 and 5 are the two disciplines
every mutating task needs (a preview to bind to; at level 3, a recovery
commitment to carry), so they land before the first task that mutates (6).
Level 2 is reachable at step 7 — create and raise — without any level-3
machinery, which is the cheapest useful milestone: from there a VTC can stop
holding the key that signs its credentials. 9–11 follow the lifecycle. 12 is
after the tasks so its floor is tested against real plans; until it lands, the
quorum path for replacing a lost recovery key is refused rather than allowed with
one approval (the recovery-key-authorized path does not need it). 13 changes a
deployed flow (passkey enrolment onto any DID) and needs the persona predicate
settled. 15 waits on specifications that do not yet exist.

## 4. Decided — how an operator supplies the recovery key

(Level 3 only. A level-2 identity has no recovery key. This is custodian kind
(a), a separately held key; kinds (b) and (c) are step 15.)

The specification fixes *what* (an Ed25519 key in another protection boundary,
proof of possession over the `previewId`) but not *how an operator gets one*.
Decided by the maintainer on 2026-10-30, as proposed (see also [key-roles.md](key-roles.md) §5.2 for why the VTA's own BIP-32 seed cannot hold it):

- A custodian command, `pnm recovery-key {generate,show,sign-commitment,sign-recovery}`,
  that keeps the key **outside the VTA's host and config**: a passphrase-encrypted
  file (Argon2id + AES-256-GCM, the backup's KDF) written where the operator
  says, printed as a `did:key` and a digest to record; no default location
  under the VTA's data directory, and a refusal if pointed at one.
- `pnm dids create` runs the dry run, prints the `previewId` and the exact
  string to sign, and accepts the PoP back (`--recovery-key did:key:… --recovery-pop …`),
  so the custodian can be an air-gapped machine, a second operator, or (later)
  a hardware token via the same two flags. When the key file is local and the
  operator passes `--recovery-key-file`, the CLI signs in-process as a
  convenience.
- Hardware tokens (PIV / FIDO2 hmac-secret) are out of scope for the first
  cut; the two-flag form leaves room for them.

## 5. Security review checklist (every step)

- **Key custody.** No caller-chosen derivation path or key id reaches key
  material; role keys are reached only through the role-key store door; every
  refusal is audited (`key.custody_violation` / `did.*` with outcome `denied`)
  and logged `security_alert = true`. `key_custody_census` changes only with a
  stated reason.
- **R2.1 Remote-First.** A plan is marked applied only after the method's
  artefact is durable (published, or written for a serverless DID); a crash
  between resumes from the plan; pending keys are never re-minted for the same
  plan.
- **`deny_unknown_fields`** on every security-relevant body we own (plans,
  role-key rows, CLI inputs); generated wire types already carry
  `additionalProperties: false`.
- **Absence is most restrictive.** No layout role ⇒ refused, not defaulted;
  no recovery commitment at level 3 ⇒ refused; no declared level ⇒ level 1;
  a level that falls ⇒ level 1; unknown method ⇒ no profile ⇒ refused;
  unknown `ProtectionClass` ⇒ `software` + warning.
- **ACL scope** read through `act_scope()`, never `allowed_contexts.is_empty()`.
- **No private key material** in any response or `ext`, in plans, or in audit
  `detail`.
