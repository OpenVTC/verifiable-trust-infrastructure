# The `VTI-HCP-*` change proposal (filed)

**Filed** on 2026-12-06 as [trustoverip/dtgwg-vti-spec#183](https://github.com/trustoverip/dtgwg-vti-spec/pull/183), on
spec `main` at `d45928c`. Task X1(b) of [hcp-tasks.md](../hcp-tasks.md), from
[hcp.md](../hcp.md) §12. This copy matches the pull request as of commit `d81fe35` (2026-12-07); the pull
request is the text of record, and review changes land there, not here.
Companions: the [Appendix F entries](appendix-f-divergences.md) (#184) and the
[Appendix H change](appendix-h-purpose-iris.md) (#185). Linked from the
[demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-12-07.

## What the pull request changes

| File | Change |
|---|---|
| `spec/10d-vta-hcp.md` (new) | The chapter below |
| `spec/03a-access-control.md` | VTI-ACL-001 amended (below) |
| `spec/05-transports.md` | VTI-TRN-029 amended, with a rationale (below) |
| `spec/95-conformance.md` | The `HCP` row in "Requirement identifier areas"; an `HCP` profile ("The Human Context Protocol at an agent") and an `HCP` column in the targets table, MAY for every target, with a note: it binds only a VTA that acts as an HCP provider (VTI-HCP-001 – 100), the VTI-ACL-001 and VTI-TRN-029 amendments stay in `Core` and `Delivery`, and implementing it is not a claim of HCP conformance |
| `spec/intro.md` | The chapter in Part C of "Structure of this document", and a "Reading this document for a purpose" row for an HCP provider (pointing to Appendix F, not F.5h, so #183 does not depend on #184) |
| `spec/96-references.md` | `[HCP]` (2.0-draft-3 at `b790561`) and `[HCP-TASKS]` |
| `specs.json`, `STRUCTURE.md` | The chapter in `markdown_paths` and the chapter map (the two places the calendar and hosted-events chapters were added to) |

## Changes from the 2026-11-28 draft

- Rebased on spec `main` `d45928c` (41 commits after `78e7eb2`).
- Requirements renumbered in tens by section, in reading order (none was
  published, so no identifier is withdrawn). Old to new: 001–004 kept;
  005 → 020; 010 – 012 → 030 – 032; 020 – 024 → 040 – 044; 030 – 033 →
  050 – 052 and 060 (the `model-inferred` rule moved to the entries section);
  040, 041 → 080, 081; 050, 051 → 090, 091; 052 → 093; 053 → 094; 060 → 100.
- New: 005 (24-hour temporary grant), 006 (no grant restored live);
  persistent grants 010 – 012 (C9); the Management Client 021 – 027 (a key
  list with a primary, removal delay, held under configuration, key history
  and compromise marks; trust-tasks-tf #1501, #1505, #1506, #1511; VTI #3119);
  033 (no proof, refused before any state); 053 (no replay past `useUntil`);
  entries and the one store 061 – 067 (writes under a `write` grant, the
  per-client cap #3132, the one store, provenance, withdrawal by the
  Management Client or creator #3125, context deletion gated #3127, hard
  delete across a restore); credential-backed entries 070 – 073 (VC
  Evidence); 092 (relinquish); 094 per-notice status; 095 (abandoned-notice
  alert).
- VTI-HCP-052 (was 033) compares purposes as VTI-ACL-109 does, without
  naming Appendix H's alias mapping, so it does not depend on #185.
- VTI-HCP-100 (was 060) no longer reads as permission to refuse a transport:
  it requires the VTI-HCP-003 binding on every transport, and a refusal on one
  stays a divergence from VTI-TRN-003 (#184).
- An `HCP` conformance profile (MAY for every target) and the chapter in
  `spec/intro.md`, added 2026-12-07 (`d81fe35`). The 2026-12-06 filing had
  neither, following the calendar and hosted-events chapters.

---

## Text to file: `spec/10d-vta-hcp.md`

## The Human Context Protocol at an Agent

This section is normative.

### In plain terms

A person's agent holds what the person has told it about themselves: that they
are vegetarian, that they prefer metric units, where they live. Another
organisation's AI client would do better work with some of that, and the
person may want it to have it, for a purpose, for a while.

The Human Context Protocol (HCP) says how such a client asks, how the person
decides, what the client may then read or write, how long it may keep what it
read, and how it is told when the person changes their mind. This chapter says
what a VTA that answers those requests must do so that the answer means what
the person decided: the person, and only the person, decides; the client can do
exactly what was granted and nothing else; what the person told the agent is
held once, whichever way it arrived; and taking access back works at once,
whatever else is happening.

### What this chapter defines

This chapter specifies a VTA acting as an **HCP provider** for its principal,
over the `hcp/*` Trust Tasks [HCP-TASKS]: the grant and the authority it
carries, persistent grants, the principal's Management Client, the admission of
a client that holds no access control entry, the principal's consent, what is
disclosed and for how long, the entries a client may write and the store that
holds them, entries backed by a credential, the audit, and revocation with its
notices.

A VTA is not required to be an HCP provider. A VTA that is MUST satisfy the
requirements of this chapter; a VTA that is not is not bound by them. Where
this chapter and HCP 2.0-draft-3 [HCP] both bind a point, a VTA MUST satisfy
both; where they cannot both be satisfied, the conflict is recorded in
Appendix F. Section numbers written "HCP n.n" below are those of [HCP].

This chapter claims no HCP conformance for a VTA. HCP 2.0-draft-3 defines no
identifier for a Trust Task carriage, so a VTA that serves HCP only over the
`hcp/*` Trust Tasks lists no HCP identifier in an HCP `conformsTo` claim, and
advertises the tasks through Trust Task discovery instead.

Three parties appear throughout. The **Context Client** is the client a grant
is issued to, another organisation's software; it holds no access control
entry. The **Management Client** is the principal's own client for governing
their context: approving, listing and revoking grants, and writing, governing,
exporting and importing entries. An **entry** is one item of the principal's
context, in the form HCP 4.2 gives it.

### Grants and authority

**VTI-HCP-001** — A VTA MUST treat an HCP grant its principal approved as
authority only for the `hcp/*` tasks a Context Client sends, only for the
categories, actions and purposes the grant names, and only until the grant
expires or is revoked. A grant MUST NOT confer authority over any other
operation.

**VTI-HCP-002** — A VTA MUST record the issue, revocation and expiry of each
grant as it records the creation, removal and expiry of an access control entry
(VTI-AUD-001), and MUST list the grants its principal has made to the
principal's Management Client.

**VTI-HCP-003** — A VTA MUST bind each access token it issues to the identifier
of the Context Client it was issued to, and MUST refuse a request that presents
a token unless the request carries a proof made for `authentication` by that
identifier and arrived from it over a transport that authenticates the sender.

**VTI-HCP-004** — A VTA MUST NOT store an access token, only a one-way hash of
it, and MUST NOT include a token or its hash in a backup, a log, a retained copy
of a response or a record of accepted documents.

**VTI-HCP-005** — A grant that is not persistent MUST expire no later than
24 hours after it is issued (HCP 6.1.3), and a token MUST NOT outlive the grant
it was issued under.

**VTI-HCP-006** — A VTA MUST NOT bring a grant back into force from a backup. A
grant a restore brings back that was live when the backup was taken MUST be
ended and recorded as revoked by the node, with no notice to its client; the
client asks again.

*Rationale for VTI-HCP-001 and the amendment to VTI-ACL-001.* A Context Client
is another organisation's software acting under a person's decision, not a
principal of the VTA's trust contexts. Giving it an access control entry would
give it standing in a context, which every other rule of the common model then
reads as authority. A grant that is authority for the HCP tasks only, recorded
and revoked as an entry is, keeps the person's decision auditable without
widening it.

*Rationale for VTI-HCP-006.* A restore puts back a store as it was. A grant
revoked after the backup was taken would come back live, and its token hash is
not restored (VTI-HCP-004), so no client could use it anyway; ending it says so
in the record instead of leaving a grant that looks live and is not.

### Persistent grants

**VTI-HCP-010** — A VTA MUST NOT issue a persistent grant unless its principal
elected persistence by an act of its own, made through the Management Client
after approving the grant request, and MUST NOT present persistence as chosen
before that act. The consent request MUST state that persistence will be asked
separately, and the instant after which the election is no longer accepted.

**VTI-HCP-011** — Where no election is made by that instant, a VTA that issues
the grant MUST issue it as temporary, and MUST refuse a later election without
changing the grant. A VTA MUST accept at most one election for one request.

**VTI-HCP-012** — A token issued under a persistent grant MUST expire no later
than 24 hours after it is issued (HCP 13.4). A VTA MUST renew such a token only
on a request proven by the Context Client the grant was issued to, and MUST
refuse to renew a revoked grant, an expired temporary grant, and a persistent
grant whose last token was issued longer ago than a horizon the VTA states,
which MUST NOT exceed one year.

*Rationale for VTI-HCP-010.* A persistent grant outlasts the moment the person
approved it in. Asking for it as a separate act, never pre-selected, keeps the
approval of the access and the decision that it should last apart, so a person
who approved in a hurry has not also agreed to never being asked again.

### The Management Client

**VTI-HCP-020** — A VTA MUST authenticate a Management Client acting for its
principal either by an HCP token issued for management, or by a proof made for
`authentication` by an identifier on the principal's Management Client list
(VTI-HCP-021), and MUST refuse any other caller with one refusal whatever the
reason. A request authenticated by proof alone MUST NOT carry authority beyond
what that identifier's access control entry grants.

**VTI-HCP-021** — A VTA MUST take its principal's Management Client from, in
order: its configuration, where that names an identifier; else the list of
identifiers the principal set, bounded by a number the VTA states, one of them
designated the primary; else the one candidate, where there is exactly one. A
candidate is the subject of an unexpired super-administrator entry
(VTI-ACL-022), and a listed identifier that is no longer a candidate is not in
effect. Every identifier in effect MUST be accepted as the Management Client,
and a held grant request MUST be put to the primary. A VTA MUST NOT choose among
several candidates: with no Management Client in effect, it MUST refuse grant
requests, stating that no Management Client is set.

**VTI-HCP-022** — A change to the list in effect MUST be accepted only from an
identifier in it; while there is none, a candidate MAY set the first list. An
identifier that removes itself leaves the list at once. A removal of another
listed identifier MUST take effect only after a delay the VTA states, of at
least one hour, during which any listed identifier MAY cancel it and the
identifier being removed keeps its authority. A VTA MUST refuse a change that
would leave the list empty once every pending removal took effect.

**VTI-HCP-023** — Where the VTA's configuration, rather than the principal's
list, names the Management Client, a VTA MUST refuse every change to the list
and MUST NOT apply a pending removal while that configuration is in force. When
the configuration no longer names it, the VTA MUST start each held removal's
delay again from that time.

**VTI-HCP-024** — A VTA MUST keep, for every identifier ever on the list, each
period it was listed, who added and who removed it, and any mark that its key
was compromised from a stated time, and MUST NOT delete that history. A mark
MUST only ever move earlier.

**VTI-HCP-025** — An entry whose current version was written by a listed
identifier at or after the time its key is marked compromised from MUST be
withheld from every Context Client until the principal confirms it from an
identifier that was listed and not marked compromised when it confirmed. A VTA
MUST NOT delete such an entry because of the mark.

**VTI-HCP-026** — A VTA MUST record each change to the list, each pending
removal applied, cancelled, lapsed or held, and each compromise mark, before
the change takes effect, and MUST NOT make a change it could not record
(VTI-AUD-003).

**VTI-HCP-027** — A VTA MUST NOT hold one of its Management Client's own
requests for consent: each is the principal's own act.

*Rationale for VTI-HCP-022.* The person holds several devices, and one of them
may be lost or taken. A removal that took effect at once would let a thief's
first act be to remove every other device. The delay leaves the person's
remaining devices time to cancel it, and a device removing itself needs none.

*Rationale for VTI-HCP-023.* An operator who names the Management Client in
configuration has taken the list out of the principal's hands. A removal
requested before that, applied while it is in force, would change a list nobody
can see the effect of; holding it, and restarting its delay when the
configuration is lifted, keeps the person's devices able to cancel it.

### Admitting a client with no entry

**VTI-HCP-030** — A VTA MAY admit a request from a sender with no access control
entry only for an `hcp/*` task a Context Client sends, or for Trust Task
discovery, and only after the entry check has refused it. The admission MUST
confer no authority: what the request may do MUST be decided by the grant its
token names (VTI-HCP-001), by the principal's consent for a grant request
(VTI-HCP-040), or by the request's proof for a renewal (VTI-HCP-012).

**VTI-HCP-031** — The tasks such an admission covers MUST be fixed in the
implementation, not configurable, and every refusal of an admitted request MUST
be audited (VTI-AUD-003). Discovery answered to such a sender MUST NOT name a
task outside the `hcp/*` family other than discovery itself and tasks open to
any sender.

**VTI-HCP-032** — A VTA MUST check that a token was issued to the identifier
presenting it before checking whether the token is live, and a refusal of a
token presented by another identifier MUST be the same whatever the token's
state, MUST reveal nothing about the token or its grant beyond the refusal code,
and MUST be recorded as a security alert.

**VTI-HCP-033** — A request whose proof is missing or does not verify MUST be
refused before any HCP state is read.

### Consent

**VTI-HCP-040** — A VTA MUST obtain its principal's consent to a grant through
the consent request and decision of the Approvals chapter, bound to the digest
of the grant request (VTI-APV-004), put to the principal's Management Client,
and MUST NOT implement it by elevating any session (VTI-APV-005).

**VTI-HCP-041** — The consent request MUST state, as effects written by the VTA
and covered by its signature (VTI-APV-011), each item HCP 6.1.6 requires the
person to be shown: the client and its Client Operator, each category with its
description and actions, each purpose by its description, the longest time a
disclosed copy may be used, whether the grant is temporary or persistence will
be asked (VTI-HCP-010) and when it expires, and whether the client claims to
follow directives. The Client Operator MUST come from the client's registration
or the VTA's configuration, never from the request; a party the request names
MUST be shown as the client's unverified statement.

**VTI-HCP-042** — The consent request MUST name the held grant request's thread
as its parent thread, so that the approver's surface can refuse a consent
request for a thread it did not start.

**VTI-HCP-043** — While consent is pending, a VTA MUST answer a grant request
with a next step that says when to resubmit, not with an error. A hold MUST end
once: approved, declined or expired. A VTA MUST answer a resubmission on a
declined or expired hold as it answers a request for an unknown person, and
MUST NOT reopen the thread.

**VTI-HCP-044** — A VTA that registers a client at its principal's first
approval MUST register it with the name the principal confirmed and the
operator from its configuration, and MUST record the identifier the client
receives notices at.

### Disclosure

**VTI-HCP-050** — Every disclosure MUST carry a time after which the client may
not use it, no later than the grant's expiry or the entry's own validity, and
MUST name the entry by a reference scoped to the grant, so that two grants
cannot correlate the entries they were shown.

**VTI-HCP-051** — A VTA MUST state, in each query response, the relevance
method that ordered the result, and MUST use one method for every query under a
grant.

**VTI-HCP-052** — A purpose in a grant MUST be compared with a purpose in a
request as VTI-ACL-109 compares purposes. A restriction of an entry's purposes
the principal made MUST bind every read of the entry, over HCP and through
agent memory alike.

**VTI-HCP-053** — A VTA MUST NOT replay a recorded response that discloses an
entry once that disclosure's use-until time has passed; it MUST answer such a
re-delivered request with the completion of the act alone.

### Entries and the store that holds them

**VTI-HCP-060** — A VTA that does not implement the Memory Manager Profile
(HCP 15) MUST refuse an entry whose declaration type is `model-inferred`.

**VTI-HCP-061** — A VTA MAY accept an entry a Context Client writes only under a
grant that gives `write` on every category written and approves the purpose the
write states, and MUST record the entry's creator as that client.

**VTI-HCP-062** — A VTA MUST bound the number of live entries, neither withdrawn
nor erased, that one Context Client has created in one trust context, and MUST
refuse a create past the bound with a refusal that says when to retry, storing
nothing and auditing the refusal. The bound MUST hold under concurrent
requests. Entries the Management Client writes or imports MUST NOT be counted.

**VTI-HCP-063** — Where a VTA serves the principal's context both as HCP entries
and as agent memory (`memory-read`, `memory-write`, Appendix C), it MUST hold
one copy of the content, so that what is written by either path is read by the
other wherever its provenance allows. It MUST record the writer of each version
from the authenticated caller, never from the content.

**VTI-HCP-064** — A version written through agent memory by any party other
than the principal's Management Client MUST NOT be disclosed over HCP as
`person-declared`; a VTA that does not implement the Memory Manager Profile MUST
withhold such a version from every Context Client and from export.

**VTI-HCP-065** — A VTA MUST let only its principal's Management Client, or an
entry's creator, withdraw an entry, by whichever path withdraws it. The creator
is the party that wrote the entry's first version as a Context Client or as an
agent memory writer; a party that wrote only a later version MUST NOT withdraw
it. An identifier no longer on the Management Client list MUST NOT withdraw an
entry because it wrote it. A delete through agent memory of an item that is an
entry MUST withdraw the entry, keeping its versions until a hard delete
(HCP 5.2.5).

**VTI-HCP-066** — A VTA MUST refuse to delete a trust context, or any subtree,
that holds an entry unless the request comes from an identifier in effect as
the Management Client (VTI-HCP-021), whatever the requester's administrative
scope, and MUST refuse when it cannot establish whether the subtree holds one.
The refusal MUST NOT state which entries are held.

**VTI-HCP-067** — A hard delete MUST erase the entry and every version of it,
MUST end any transfer in progress whose content names it, and MUST NOT be
undone by restoring a backup taken before it: the entry MUST be erased again
before the restored store is read.

*Rationale for VTI-HCP-062.* A grant bounds what a client may write, not how
much. With no bound, a client given `write` for one purpose could fill the
person's store. Counting what each client created, and leaving out the
person's own writes, puts the cost on the client that causes it.

*Rationale for VTI-HCP-065.* The creator, not the writer of the current
version, holds the right to withdraw. Otherwise any party able to write an
entry could overwrite one and then withdraw it as the writer of the new
version.

*Rationale for VTI-HCP-066.* Deleting a context removes everything in it with no
erasure record, so a later restore would bring the entries back. Leaving that
act to the person's own Management Client, and to no other administrator,
stops the person's context being removed, or brought back, by someone else.

### Entries backed by a credential

**VTI-HCP-070** — A VTA that accepts an entry whose content is a verifiable
credential (HCP 14) MUST verify the credential before storing the entry, MUST
accept it only from a Context Client whose authenticated identifier is the
credential's issuer, and MUST store nothing when it does not verify.

**VTI-HCP-071** — A VTA MUST set the result of each verification itself, and
MUST NOT take one from a request.

**VTI-HCP-072** — A VTA MUST withhold such an entry from Context Clients while
the credential's status has not been established within an interval the VTA
states, and once it is revoked, suspended or past its validity. Only the
credential's issuer may revise the entry.

**VTI-HCP-073** — A VTA MUST verify again every credential an imported entry
carries, and MUST reject an imported entry whose content credential does not
verify.

### Audit

**VTI-HCP-080** — Each HCP 8.1 event MUST be recorded in the node's
tamper-evident audit trail (VTI-AUD-004). An index kept for reading the events
MUST be derived from that trail and MUST NOT be the only record of any event.

**VTI-HCP-081** — Except as VTI-HCP-091 provides, a VTA MUST refuse an HCP
operation whose audit record cannot be written, before it changes any state.

### Revocation and notices

**VTI-HCP-090** — A revocation MUST take effect at once: from the moment it is
accepted, no request presenting a token under the revoked grant succeeds.
Revoking a grant that is already revoked or expired MUST succeed and MUST record
nothing further.

**VTI-HCP-091** — A VTA MUST NOT refuse, delay or condition a revocation: not
for an exhausted operation budget (see the amendment to VTI-TRN-029), not for a
policy rule, and not for an audit record that could not be written, which it
records as an alert instead.

**VTI-HCP-092** — A VTA MUST let a Context Client give up its own grant by a
request proven by that client. The grant MUST end as a revocation does, with no
notice to the client, and the request MUST NOT be refused because of other
senders' load.

**VTI-HCP-093** — A VTA MUST notify each client that holds entries disclosed
under a revoked grant, at the identifier recorded at registration, and MUST
retry until the client acknowledges the notice, a non-retryable error is
returned, or the delivery window closes. Each attempt MUST be a freshly signed
document carrying the same notice identifier. A transport's evidence of
delivery MUST NOT be read as the client's acknowledgement.

**VTI-HCP-094** — A VTA MUST show its principal, for each revoked grant, the
state of its notice (pending, acknowledged, abandoned, or not owed because no
client holds disclosed entries), with the number of attempts and the time of
the last, and, for each client that received context, until when a disclosed
copy remains usable.

**VTI-HCP-095** — A notice that ends abandoned MUST raise an alert to the
node's operator, naming the grant and the client and until when the client's
last copy is usable, and carrying no token and no entry's content (HCP 6.2.4).

### Transports

**VTI-HCP-100** — A VTA MUST give the same decision to an `hcp/*` request on
every transport it exposes (VTI-TRN-002, VTI-TRN-003), and MUST apply the
request proof and token binding of VTI-HCP-003 on each. A VTA MUST NOT serve an
`hcp/*` task on any transport with weaker checks than VTI-HCP-003 requires.

*Rationale for VTI-HCP-100.* A token bound to its client is worth only what the
weakest transport that accepts it checks. Where a transport does not establish
the sender, the binding must be carried by a proof the request itself holds; a
node that has not built that refuses the task there, which is the safe
failure, and records the refusal as a divergence from VTI-TRN-003 rather than
reading this requirement as permission for it.

### Operations

*This section is informative.* The catalogue tasks that carry this chapter are
the `hcp/*` family [HCP-TASKS]:

| Task | Sent by | Requirements |
|---|---|---|
| `hcp/grants/request` | a Context Client | VTI-HCP-030, 040 – 044 |
| `hcp/grants/elect` | the Management Client | VTI-HCP-010, 011 |
| `hcp/grants/renew` | a Context Client | VTI-HCP-012 |
| `hcp/grants/revoke` | the Management Client | VTI-HCP-090, 091 |
| `hcp/grants/list` | the Management Client; a Context Client, for its own grant | VTI-HCP-002 |
| `hcp/grants/read-own`, `hcp/grants/relinquish`, `hcp/shares/report` | a Context Client | VTI-HCP-001, 092 |
| `hcp/grants/revoked` | the VTA, to a Context Client | VTI-HCP-093 |
| `hcp/grants/fetch-request`, `hcp/grants/issued` | the Management Client; the VTA, to the requesting site | VTI-HCP-040, 043 |
| `hcp/management-client/get`, `set` | an administrator; a listed identifier | VTI-HCP-021 – 026 |
| `hcp/entries/query`, `get` | a Context Client; the Management Client | VTI-HCP-050 – 053, 072 |
| `hcp/entries/create`, `revise`, `withdraw` | a Context Client; the Management Client | VTI-HCP-060 – 065, 070, 071 |
| `hcp/entries/hard-delete`, `confirm`, `set-categories`, `restrict-purposes` | the Management Client | VTI-HCP-025, 052, 067 |
| `hcp/context-sources/set`, `get` | the Management Client | VTI-HCP-063 |
| `hcp/directives/set`, `list`, `remove`; `hcp/rules/*` | the Management Client | VTI-HCP-080 |
| `hcp/audit/read`, `hcp/disclosures/summary` | the Management Client | VTI-HCP-080, 094 |
| `hcp/export`, `hcp/import` and their chunked forms | the Management Client | VTI-HCP-064, 067, 073 |

---

## Amendments to existing requirements

**VTI-ACL-001** — A node MUST derive every authorization decision from an
access control entry, or, for the `hcp/*` tasks a Context Client sends and only
for them, from an HCP grant under the Human Context Protocol at an Agent
chapter (VTI-HCP-001). Configuration, deployment state, network position and
possession of a transport credential MUST NOT confer authority.

**VTI-TRN-029** — A node MUST bound the resources any one subject can consume,
and MUST bound those available to unauthenticated peers separately. A node MAY
exempt from the bound on a subject an operation that only withdraws authority
the subject granted, where the exemption is fixed in the implementation, not
configurable, and the operation writes nothing when repeated.

*Rationale for the exemption in VTI-TRN-029.* HCP forbids limiting, delaying or
conditioning revocation (HCP 6.2.1, 6.2.3). A bound that can stop a person
withdrawing access protects the node at the cost of the person it serves. An
exemption for withdrawal alone, fixed in code and idempotent, cannot be used to
exhaust the node, and a sender without standing is still held to the bound on
unauthenticated peers.
