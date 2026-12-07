# The Appendix H change: DTG purpose IRIs canonical (filed)

**Filed** on 2026-12-06 as [trustoverip/dtgwg-vti-spec#185](https://github.com/trustoverip/dtgwg-vti-spec/pull/185), on
spec `main` at `d45928c`, **marked as depending on the DTG registry review**:
both purpose entries are still `draft` in trustoverip/dtgwg-vsc-registry
(added there in #40). Task X1(c) of [hcp-tasks.md](../hcp-tasks.md), from
[hcp.md](../hcp.md) §12. This copy matches the pull request as opened; the pull
request is the text of record. Companions: the
[Appendix F entries](appendix-f-divergences.md) (#184) and the
[`VTI-HCP-*` change proposal](vti-hcp-change-proposal.md) (#183). Linked from
the [demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-12-06.

## Why

VTI-ACL-109 compares purposes exactly: a node "grants only a request that
names exactly that purpose". Appendix H registers bare names
(`taskExecution`, `personalisation`, …). The DTG registry publishes purposes as
IRIs, `https://registry.trustoverip.org/dtg/purpose/task-execution/1` and
`https://registry.trustoverip.org/dtg/purpose/personalisation/1`, and an HCP
grant names the IRI. Without this change, a grant naming the IRI and an access
control entry or credential naming the bare name are two strings for one
purpose, and the exact comparison refuses one of them.

## What the pull request changes

| File | Change |
|---|---|
| `spec/appendix.md` | Appendix H's text and table, below; Appendix B's example entry names the IRI |
| `spec/03a-access-control.md` | VTI-ACL-109 amended, below |
| `spec/96-references.md` | `[DTG-PURPOSES]`, informative |

## Changes from the 2026-11-28 draft

- Rebased on spec `main` `d45928c`; the text is otherwise as drafted.
- Appendix B's example entry now writes the canonical IRI, as the new SHOULD
  asks, and `[DTG-PURPOSES]` is added to the references.
- The note on `analytics` and `modelTraining` moved into the appendix's own
  note.

---

## Text to file

### VTI-ACL-109, amended

**VTI-ACL-109** — A purpose is either an identifier registered in Appendix H or
an absolute IRI, such as a purpose of the Data Privacy Vocabulary. Before
comparing purposes, a node MUST replace a deprecated alias registered in
Appendix H with the canonical identifier Appendix H maps it to. A node MUST NOT
treat a purpose it does not recognise as equal to any other purpose: it grants
only a request that names exactly that purpose.

### Appendix H: Purpose registry

This appendix is normative. It is the registry of purposes that VTI-ACL-109
names. A purpose is registered by a change to this appendix that adds its row; a
purpose defined elsewhere is named by an absolute IRI and needs no row. A
registered identifier MUST NOT be reused for another purpose, and a purpose
withdrawn from use is marked withdrawn and keeps its row.

A purpose's **canonical identifier** is the IRI of its entry in the DTG purpose
registry [DTG-PURPOSES] where this appendix names one, and otherwise its
registered name. A registered name that is no longer canonical is kept as a
**deprecated alias**: a node accepts it wherever a purpose is named, and maps it
to the canonical identifier before any comparison (VTI-ACL-109). A node SHOULD
write the canonical identifier in the entries, grants and credentials it issues,
and MUST NOT write a deprecated alias in a new one.

| Canonical identifier | Deprecated alias | The subject uses the content to | Notes |
|---|---|---|---|
| `https://registry.trustoverip.org/dtg/purpose/personalisation/1` | `personalisation` | adapt what it does for the principal to the principal: tone, preferences, context carried between sessions | |
| `https://registry.trustoverip.org/dtg/purpose/task-execution/1` | `taskExecution` | carry out a task the principal asked of it | |
| `analytics` | | derive aggregate measures or statistics, about the principal or across principals | |
| `modelTraining` | | train, fine-tune or evaluate a machine-learning model | never granted by `any` (VTI-ACL-105) |

*Note.* A DTG registry entry carries its version in its IRI (`/1`). A later
version is a different purpose for the comparison of VTI-ACL-109 until a change
to this appendix maps one to the other; a node does not infer it. `analytics`
and `modelTraining` keep their registered names as canonical until the DTG
registry publishes entries for them; a later change gives each its IRI the same
way.
