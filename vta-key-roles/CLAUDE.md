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
- **The identity check never repairs or guesses** (CONVENTIONS §3.1): a
  document that claims roles and breaks §2 is refused naming every violation.
