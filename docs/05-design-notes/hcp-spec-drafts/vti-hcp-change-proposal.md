# Draft: the `VTI-HCP-*` change proposal

**Draft, not filed in V0.** Task X1(b) of [hcp-tasks.md](../hcp-tasks.md),
from [hcp.md](../hcp.md) §12. The final text follows A9; it is filed to
dtgwg-vti-spec as a change proposal of its own, separate from the
[Appendix F entries](appendix-f-divergences.md) and the
[Appendix H change](appendix-h-purpose-iris.md), before any VTI PR leaves
draft. Linked from the [demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-11-28, against dtgwg-vti-spec `main` at `78e7eb2`.

## What the pull request changes

| File | Change |
|---|---|
| `spec/10d-vta-hcp.md` (new) | The chapter below |
| `spec/95-conformance.md` | A row in "Requirement identifier areas": `HCP` — "The Human Context Protocol at an agent — grants, admission, consent, disclosure, revocation and notices"; a new profile, `HCP`, holding the chapter (below) |
| `spec/03a-access-control.md` | VTI-ACL-001 amended (below) |
| `spec/05-transports.md` | VTI-TRN-029 amended (below) |
| `specs.json`, `spec/intro.md`, `STRUCTURE.md` | The chapter added to `markdown_paths`, the "Structure of this document" table and the chapter map, in the same pull request (STRUCTURE.md, "One chapter per file") |

A new profile, `HCP`, holds the chapter: MAY for every target, as `Links` is,
because a VTA need not be an HCP provider. A VTA that is one implements it.

Identifiers are numbered in tens per section, as the calendar chapter is, so a
later requirement lands in its section without renumbering. The proposal
claims no HCP conformance for the VTA; it states what a VTA that serves HCP
over the `hcp/*` Trust Tasks must do in VTI's own terms, and defers to HCP
2.0-draft-3 and the `hcp/*` specifications for the wire.

---

## Text to file: `spec/10d-vta-hcp.md`

## The Human Context Protocol at an agent

This section is normative.

### In plain terms

A person's agent holds what the person has told it about themselves: that they
are vegetarian, that they prefer metric units, where they live. Another
organisation's AI client would do better work with some of that, and the
person may want it to have it, for a purpose, for a while.

The Human Context Protocol (HCP) says how such a client asks, how the person
decides, what the client may then read, how long it may keep what it read, and
how it is told when the person changes their mind. This chapter says what a VTA
that answers those requests must do so that the answer means what the person
decided: the person, and only the person, decides; the client can do exactly
what was granted and nothing else; and taking it back works at once, whatever
else is happening.

### What this chapter defines

This chapter specifies a VTA acting as an **HCP provider** for its principal,
over the `hcp/*` Trust Tasks: the grant and the authority it carries, the
admission of a client that holds no access control entry, the person's consent,
what is disclosed and for how long, the audit, and revocation with its notices.

A VTA is not required to be an HCP provider. A VTA that is MUST satisfy the
requirements of this chapter; a VTA that is not is not bound by them. Where
this chapter and HCP 2.0-draft-3 both bind a point, a VTA MUST satisfy both;
where they cannot both be satisfied, the conflict is recorded in Appendix F.

### Grants and authority

**VTI-HCP-001** — A VTA MUST treat an HCP grant its principal approved as
authority only for the `hcp/*` tasks a client sends, only for the categories,
actions and purposes the grant names, and only until the grant expires or is
revoked. A grant MUST NOT confer authority over any other operation.

**VTI-HCP-002** — A VTA MUST record each grant, its revocation and its expiry
as it records an access control entry's creation, removal and expiry
(VTI-AUD-001), and MUST list the grants a principal has made to the principal
and to a party with authority to manage them.

**VTI-HCP-003** — A VTA MUST bind each access token it issues to the
identifier of the client it was issued to, and MUST refuse a request that
presents a token unless the request carries a proof made for `authentication`
by that identifier and arrived from it over an authenticated transport.

**VTI-HCP-004** — A VTA MUST NOT store an access token, only a one-way hash of
it, and MUST NOT include a token in a backup, a log, a retained copy of a
response or a record of accepted documents.

**VTI-HCP-005** — A VTA MUST authenticate a Management Client acting for its
principal either by an HCP token issued for management or by a proof made for
`authentication` by an identifier the principal enrolled for that purpose, and
MUST refuse any other caller. A request authenticated by proof alone MUST NOT
carry authority beyond what the enrolled identifier's access control entry
grants.

*Rationale for VTI-HCP-001 and the amendment to VTI-ACL-001.* An HCP client is
another organisation's software acting under a person's decision, not a
principal of the VTA's trust contexts. Giving it an access control entry would
give it standing in a context, which every other rule of the common model then
reads as authority. A grant that is authority for the HCP tasks only, recorded
and revoked as an entry is, keeps the person's decision auditable without
widening it.

### Admitting a client with no entry

**VTI-HCP-010** — A VTA MAY admit a request from a sender with no access
control entry only for an `hcp/*` task a client sends, and only after the entry
check has refused it. The admission MUST confer no authority; what the request
may do MUST be decided by the grant its token names (VTI-HCP-001), or, for a
grant request, by the principal's consent (VTI-HCP-020).

**VTI-HCP-011** — The tasks such an admission covers MUST be fixed in the
implementation, not configurable, and every refusal of an admitted request
MUST be audited (VTI-AUD-003).

**VTI-HCP-012** — A refusal of a token presented by a client other than the one
it was issued to MUST reveal nothing about the token or its grant beyond the
refusal code, and MUST be recorded as a security alert.

### Consent

**VTI-HCP-020** — A VTA MUST obtain its principal's consent to a grant through
the consent request and decision of the Approvals chapter, bound to the digest
of the grant request (VTI-APV-004), and MUST NOT implement it by elevating any
session (VTI-APV-005).

**VTI-HCP-021** — The consent request MUST state, as effects written by the VTA
and covered by its signature (VTI-APV-011), each item HCP 6.1.6 requires the
person to be shown: the client and its Client Operator, each category with its
description and actions, each purpose by its description, the longest time a
disclosed copy may be used, whether the grant is temporary or persistent and
when it expires, and whether the client claims to follow directives. The
Client Operator MUST come from the client's registration or the VTA's
configuration, never from the request.

**VTI-HCP-022** — The consent request MUST name the held grant request's
thread as its parent thread, so that the approver's surface can refuse a
consent request for a thread it did not start.

**VTI-HCP-023** — While consent is pending, a VTA MUST answer a grant request
with a next step that says when to resubmit, not with an error. A hold MUST end
once: approved, declined or expired. A VTA MUST answer a resubmission on a
declined or expired hold as it answers a request for an unknown person, and
MUST NOT reopen the thread.

**VTI-HCP-024** — A VTA that registers a client at its principal's first
approval MUST register it with the name the principal confirmed and the
operator from its configuration, and MUST record the identifier the client
receives notices at.

### Disclosure

**VTI-HCP-030** — Every disclosure MUST carry a time after which the client
may not use it, no later than the grant's expiry, and MUST carry a reference
to the entry that is scoped to the grant, so that two grants cannot correlate
the entries they were shown.

**VTI-HCP-031** — A VTA MUST state, in each query response, the relevance
method that ordered the result, and MUST use one method for every query under
a grant.

**VTI-HCP-032** — A VTA that does not implement the Memory Manager Profile
MUST refuse an entry whose declaration type is `model-inferred`.

**VTI-HCP-033** — A purpose in a grant MUST be compared with a purpose in a
request as VTI-ACL-109 compares purposes, after the alias mapping of
Appendix H.

### Audit

**VTI-HCP-040** — Each HCP 8.1 event MUST be recorded in the node's
tamper-evident audit trail (VTI-AUD-004). An index kept for reading the events
MUST be derived from that trail and MUST NOT be the only record of any event.

**VTI-HCP-041** — Except as VTI-HCP-051 provides, a VTA MUST refuse an HCP
operation whose audit record cannot be written, before it changes any state.

### Revocation and notices

**VTI-HCP-050** — A revocation MUST take effect at once: from the moment it is
accepted, no request presenting a token under the revoked grant succeeds.
Revoking a grant that is already revoked or expired MUST succeed and MUST
record nothing further.

**VTI-HCP-051** — A VTA MUST NOT refuse, delay or condition a revocation: not
for an exhausted operation budget (see the amendment to VTI-TRN-029), and not
for an audit record that could not be written, which it records as an alert
instead.

**VTI-HCP-052** — A VTA MUST notify each client that holds entries disclosed
under a revoked grant, at the identifier recorded at registration, and MUST
retry until the client acknowledges the notice, a non-retryable error is
returned, or the delivery window closes. A transport's evidence of delivery
MUST NOT be read as the client's acknowledgement.

**VTI-HCP-053** — A VTA MUST show its principal, for each client that received
context, whether the most recent notice was acknowledged, abandoned or not
sent, and until when a disclosed copy remains usable.

### Transports

**VTI-HCP-060** — A VTA MUST give the same decision to an `hcp/*` request on
every transport it serves the task on (VTI-TRN-002). A VTA that cannot apply
the request proof and token binding of VTI-HCP-003 on a transport MUST NOT
serve the task on that transport.

---

## Amendments to existing requirements

**VTI-ACL-001**, amended — A node MUST derive every authorization decision
from an access control entry, **or, for the `hcp/*` tasks only, from an HCP
grant under the chapter on the Human Context Protocol at an agent
(VTI-HCP-001)**. Configuration, deployment state, network position and
possession of a transport credential MUST NOT confer authority.

**VTI-TRN-029**, amended — A node MUST bound the resources any one subject can
consume, and MUST bound those available to unauthenticated peers separately.
**A node MAY exempt from these bounds an operation that only withdraws
authority the subject granted, where the exemption is fixed in the
implementation and the operation writes nothing when repeated.**

*Rationale for the amendment to VTI-TRN-029.* HCP forbids rate-limiting
revocation (HCP 6.2.1). A bound that can stop a person withdrawing access
protects the node at the cost of the person it serves; one that exempts only
withdrawal, idempotent and fixed in code, cannot be used to exhaust the node.

## Divergences this proposal resolves

Once accepted, the Appendix F entries for VTI-ACL-001 and VTI-TRN-029 are
re-filed against VTI-HCP-001 and the amended VTI-TRN-029 and closed if the
behaviour conforms (F.8). The VTI-TRN-002/VTI-OPS-092 entry is closed by
VTI-HCP-060 only once the tasks are served over HTTPS.
