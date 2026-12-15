# CLAUDE.md — vta-key-roles

The method-neutral, pure part of the key-roles work
(`docs/05-design-notes/key-roles-implementation.md`, decision 1).

- **The specification is normative.** The rules here come from the VTI specification's
  *Key roles* chapter (VTI-KEY-070 onward) and from dtgwg-trust-tasks-tf
  `specs/vta/dids/_shared/0.1` (`CONVENTIONS.md`, `method-profiles/`).
  Where this crate and they disagree, the crate is wrong.
- **No I/O and no service state.** Orchestration (handlers, log appends,
  publication) stays in `vta-service/src/operations/dids/`. This crate decides
  and renders; it never stores or sends.
- **Method profiles:**
  - A method is added by adding its profile here, after the specification publishes it.
  - An ineligible method still gets a profile, so its refusal names the criteria it misses (CONVENTIONS §18).
  - `require_eligible` is the only gate. Never add a fallback for a method with no profile (VTI-KEY-171).
- **`method-profiles/*.schema.json` are verbatim copies** of the specification's
  files. Their digests are pinned by tests. Replace them with a new copy, never
  edit them.
- Refusals are `KeyRoleRefusal`, carrying the family codes of CONVENTIONS §17,
  and a test holds each code to the pinned task that declares it.
- **The role model** (`registry`) is CONVENTIONS §2.1 and §2.2, and nothing
  else. A role this build does not know has no registration and is relied on
  for nothing (VTI-KEY-074); never add a default.
- **The renderer writes the key-bearing members from the roles held**, never
  from a template (CONVENTIONS §15), and replaces them wholesale. Fragments
  are a function of the key alone (VTI-KEY-150): a classical key's multibase,
  an ML-DSA key's SHA2-256 multihash (its multibase is too long for a DID URL).
  Its output must keep round-tripping through `vta_sdk::key_assurance` to the
  level it declares; `roles_tests.rs` holds that.
- **Preview plans** (`plan`): the model, never the store (`vta-service`'s
  `operations::dids::plans`, keyspace `dids_plans`). A plan is spent only by
  the request it was previewed for (`request_digest`), by its caller, at its
  base version, once. A step-up is bound to a plan by `step_up_binding` and
  marks the plan; never read a session's `acr` in its place (CONVENTIONS §6.2).
  The digest's excluded members are CONVENTIONS §6.1 item 2's, plus the
  recovery commitment's proof of possession, which signs the `previewId`.
- **Role keys** (`role_keys`): `plan_mint` decides what a change may mint at a
  level, and refuses the whole change rather than substitute an algorithm,
  origin or level (VTI-KEY-184). Level 2 derives every role; level 3 is
  refused (`unsupportedKeyType`) until its generated keys and role-key KEK
  land — never minted derived in their place. A `PendingKey` holds a public
  key and a handle (its path), never private material. Derivation, storage and
  destruction are `vta-service`'s (`operations::dids::role_keys`, through
  `operations::key_custody`); this crate chooses no path.
- **A bound key is held to its role** (`key_use`): `check_use` is the rule,
  `vta-service`'s `key_custody::require_key_use` the door. Any new door that
  signs with, or loads, a stored key by id calls it — the signing oracle's
  chokepoint, the holder-key doors, the vault entry signer, the collection
  loader and `did:webs` already do; the `did:webvh` key-role log append
  (`vta-service`'s `operations::did_webvh::key_role_append`) calls it with
  `KeyUse::HistoryEntry`, through the chokepoint's `sign_history_entry`. A door that would make a key serve
  a new identity calls `require_unbound`. An unreadable binding and an
  unregistered role refuse every use (VTI-KEY-074).
- **Listing** (`listing`): the public projection `vta/dids/keys/list` answers
  with, from a verified history. It states nothing a resolver could not
  (CONVENTIONS §11): no `pending`, `staged` or `retiring` key, no custody, no
  label — the custody projection is added by `vta-service`. Roles come from
  `keyRoles` only; a commitment's encoding is the method adapter's, never
  computed here. `rotations` reads the change records from the same history
  (CONVENTIONS §11); a change not yet published (`pendingApproval`) is a plan,
  which only `vta-service`'s custody projection states. `planned_rotations`
  states a planned rotation from its `KeySchedule` rows and the history
  (`staged` / `overlapping`, or `completed` / `aborted` as `KeyChangeState`
  defines them, read from the history's `versionTime`s and the clock: a
  successor leaving at or after `overlapUntil` aborts nothing) — custody
  projection only, since its state and times say
  which published key is not in use. It states only what the rows and the
  history record; never infer a member neither holds.
  `planned_rotations_recorded` reads a rotation from its durable record
  (`rotation_record::KeyRotationRecord`, step 10f) first — exact `startedAt`,
  `endedAt`, `endedInVersionId` — and from its rows only where there is none;
  `PlannedRotation::absorbs` drops the retirement a closed record names as
  its end, never a compromise. `EndCause` has no wire member: keep it
  internal until the specification adds one.
- **Addition** (`add`): `add_key` is `vta/dids/keys/add`'s document — the
  head re-rendered with one more key in a role it takes. It refuses rather
  than repairs: level 2 only, a head that does not round-trip through the
  renderer, `update` / `authenticator` (`notApplicableToRole`), an algorithm
  the role does not take (`unsupportedKeyType`, never substituted).
- **Rotation** (`rotate`): `vta/dids/keys/rotate`'s pure rules. Phase 1
  publishes successors beside their predecessors (`stage_successors`, over
  `add_key`); the switch is a `KeySchedule`, never a log entry, fixed at
  `activatesAt` but never inside the cache horizon (publication plus the longer
  of `ttl` and 24 h, VTI-KEY-134). `check_schedule` is the second half of the
  use gate: a `staged` key is used for nothing, nor a `retiring` one
  (VTI-KEY-122) — a `messaging` key included, because the session that would
  decrypt with it also encrypts with it. A successor keeps
  its predecessor's algorithm unless one is named (VTI-KEY-184). Phase 4 by
  request is `retire`; at `overlapUntil` the VTA retires a predecessor itself
  when `KeySchedule::auto_retire_due` says so, on the initiator the schedule
  records (`initiated_by`) — `vta-service`'s `key_roles_auto_retire`.
- **Retirement** (`retire`): `vta/dids/keys/retire`'s pure rules. `retire_key`
  takes a method out of its relationship, `keyRoles` and `verificationMethod`
  and never sets `revoked` (CONVENTIONS §9.1: `revoked` is compromise only).
  `decide` reads the key's `KeySchedule`: a predecessor before the switch is
  `notYetActive`, after it the rotation completes; a successor aborts it. A
  successor retired after the switch never brings its predecessor back
  (VTI-KEY-122), so the role must still have another key in use
  (`would_empty`, `wouldEmptyRole`).
- **Update** (`update`): `check_non_key_change` is `vta/dids/update`'s rule
  that a proposed document leaves every key member — `verificationMethod`,
  each relationship, `keyRoles`, `keyAssurance` and their `@context` terms —
  as it is (`vta/dids/update:keyMembersManaged`, naming every one changed).
  Keys change only through the key-role tasks; never relax it for a member a
  caller "only reordered".
- **The identity check never repairs or guesses** (CONVENTIONS §3.1): a
  document that claims roles and breaks §2 is refused naming every violation.
