# Draft: the Appendix H change, DTG purpose IRIs canonical

**Draft, not filed in V0.** Task X1(c) of [hcp-tasks.md](../hcp-tasks.md),
from [hcp.md](../hcp.md) §12. The final text follows A9; it is filed to
dtgwg-vti-spec as a change proposal of its own, separate from the
[Appendix F entries](appendix-f-divergences.md) and the
[`VTI-HCP-*` change proposal](vti-hcp-change-proposal.md), before any VTI PR
leaves draft. Linked from the [demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-11-28, against dtgwg-vti-spec `main` at `78e7eb2`.

## Why

VTI-ACL-109 compares purposes exactly: a node "grants only a request that
names exactly that purpose". Appendix H registers bare names
(`taskExecution`, `personalisation`, …). The DTG registry now publishes
purposes as IRIs (trustoverip/dtgwg-vsc-registry #40, `draft`):
`https://registry.trustoverip.org/dtg/purpose/task-execution/1` and
`https://registry.trustoverip.org/dtg/purpose/personalisation/1`. An HCP grant
names the IRI. Without this change, a grant naming the IRI and an access
control entry or credential naming the bare name are two strings for one
purpose, and the exact comparison refuses one of them.

The change makes each purpose's DTG IRI its canonical identifier, keeps the
bare name as a deprecated alias, and requires a node to map the alias to the
IRI before the exact comparison. It weakens nothing: the comparison stays
exact, and an unrecognised purpose still equals nothing else.

## What the pull request changes

| File | Change |
|---|---|
| `spec/appendix.md` | Appendix H's text and table, below |
| `spec/03a-access-control.md` | VTI-ACL-109 amended, below |

Only the two purposes with a DTG IRI get one. `analytics` and `modelTraining`
keep their bare names as canonical until the DTG registry publishes them; a
later change gives each its IRI the same way. VTI-ACL-105's rule for
`modelTraining` is unchanged.

---

## Text to file

### VTI-ACL-109, amended

**VTI-ACL-109** — A purpose is either an identifier registered in Appendix H or
an absolute IRI, such as a purpose of the Data Privacy Vocabulary. **Before
comparing purposes, a node MUST replace a registered alias with the canonical
identifier Appendix H maps it to.** A node MUST NOT treat a purpose it does not
recognise as equal to any other purpose: it grants only a request that names
exactly that purpose.

### Appendix H: Purpose registry

This appendix is normative. It is the registry of purposes that VTI-ACL-109
names. A purpose is registered by a change to this appendix that adds its row;
a purpose defined elsewhere is named by an absolute IRI and needs no row. A
registered identifier MUST NOT be reused for another purpose, and a purpose
withdrawn from use is marked withdrawn and keeps its row.

A purpose's **canonical identifier** is the IRI of its entry in the DTG purpose
registry where one is published, and otherwise its registered name. A
registered name that is no longer canonical is kept as a **deprecated alias**:
a node accepts it wherever a purpose is named and maps it to the canonical
identifier before any comparison (VTI-ACL-109). A node SHOULD write the
canonical identifier in the entries, grants and credentials it issues, and
MUST NOT write a deprecated alias in a new one.

| Canonical identifier | Deprecated alias | The subject uses the content to | Notes |
|---|---|---|---|
| `https://registry.trustoverip.org/dtg/purpose/personalisation/1` | `personalisation` | adapt what it does for the principal to the principal: tone, preferences, context carried between sessions | DTG registry entry `draft` |
| `https://registry.trustoverip.org/dtg/purpose/task-execution/1` | `taskExecution` | carry out a task the principal asked of it | DTG registry entry `draft` |
| `analytics` | | derive aggregate measures or statistics, about the principal or across principals | |
| `modelTraining` | | train, fine-tune or evaluate a machine-learning model | never granted by `any` (VTI-ACL-105) |

*Note.* A DTG registry entry carries its version in its IRI (`/1`). A later
version is a different purpose for the comparison of VTI-ACL-109 until a change
to this appendix maps one to the other; a node does not infer it.
