# Admitting an applicant on witnessed relationship credentials: design

**Status:** proposal (draft). Nothing is built; this note and its plan are
step 0. Two decisions are open (§5.1, §5.2).
**Companion to:** [witnessed-admission-plan.md](witnessed-admission-plan.md)
(the steps, what runs in parallel, the checks at each step and the risks).
The wallet side is keyring-wallet PR #852
(`docs/plans/witnessed-admission-plan.md`).
**Owner:** Brendan Miller
**Last updated:** 2026-12-28

## 1. Goal

A community should be able to publish a [join criterion](../03-vtc/join-criteria.md)
that admits an applicant **automatically** when they present one or more
**witnessed relationship credentials**: a relationship credential (VRC) plus the
Verifiable Witness Credential (VWC) a witness issued for it under
`https://registry.trustoverip.org/dtg/vsc/witnessed/1`, from a witness on the
community's [trusted list](../03-vtc/trusted-witnesses.md), together with the
**outcome evidence** of the witnessing session that produced the VWC.

Every piece that check needs exists, but the pieces do not meet on the join
paths. This note names the four gaps (§4), designs the shortest path to a single
witnessed VRC admitting an applicant (§5, phase 1), and sketches counting
several witnessed VRCs (§6, phase 2).

### Example

An event community wants to admit people who met other attendees in person at
one of its events. It runs, or trusts, a witness at the event. Two attendees
exchange relationship credentials; the witness sees one of them present theirs
in a live session and issues a VWC. Later, that attendee applies to the
community, presents the VRC, the VWC and the session's outcome evidence, and is
admitted without an administrator deciding. Someone who never attended, or who
made a VRC with a second identity of their own, has no VWC from a witness the
community trusts, and is referred to review or refused as the community's other
criteria say.

## 2. What works today

| Piece | Where | State |
|---|---|---|
| The community's list of trusted witnesses, with consent to change it | [trusted-witnesses.md](../03-vtc/trusted-witnesses.md); `witnesses.trusted` | Built. Empty by default |
| The witness host service | [`vti-witness`](../06-witness/README.md); design [witness-host-service.md](witness-host-service.md) | Built: `witness/session/0.2`, `witness/session/submit/0.2` |
| The VTA as the witnessed party, returning the outcome evidence | [witness-party.md](../02-vta/witness-party.md); `vta/witness/{open,present,accept}/0.2` | Built. `accept` returns `evidence: { session, outcome }` |
| The VWC verdict: trusted witness, outcome evidence pairing, digest binding | `credentials::witness::assess` ([personhood-and-graph.md](../03-vtc/personhood-and-graph.md#witness-credentials)) | Built. Fed evidence only by `vtc/members/personhood/assert/0.2` |
| The witnessed VRC exchange in a wallet | Keyring (keyring-wallet) | Built on the wallet side; presenting it at a join is not (§4.3) |
| The VWC verdict on the "ceremony facts" of a join presentation | `vtc-service/src/join/ops/present.rs` | Built, but can only reach `noOutcomeEvidence` (§4.1) |
| A wallet answering a join criterion over OpenID4VP | `vtc/join-requests/wallet-session/start/0.1`; `vtc-service/src/oid4vp/wallet.rs` | Built. Accepts a Data Integrity presentation since PR #2873; runs no witness check (§4.1) |

The last row is the VTC-initiated present path: `present_and_decide_join`
(`present.rs:78`) runs `presentation_from_verified_set` (`:355`), which computes a
`witness_binding` verdict for each `witnessed/1` credential (`:424`) and places it on
the ceremony presentation facts (`credential_from_verified`, `:462`). The trusted
list is applied there, as [trusted-witnesses.md](../03-vtc/trusted-witnesses.md)
says. No policy can reach `bound` on that path yet.

## 3. The check, as it runs on the personhood path

The join paths should run the same check the personhood path already runs. For
each presented `witnessed/1` statement, the VTC decides in this order, and stops
at the first failure:

```
 VWC presented
     │
     ▼
 issuer on witnesses.trusted? ──no──▶ untrustedWitness
     │ yes
     ▼
 outcome evidence travelled
 with it, for its session?    ──no──▶ noOutcomeEvidence    (VTI-CMP-022, -023)
     │ yes
     ▼
 evidence pairs with the VWC? ──no──▶ outcomeInvalid
     │ yes
     ▼
 digest recomputes to a VRC
 the VTC can see, issued by
 the VWC's subject?           ──no──▶ unresolved / subjectMismatch / absent / malformed
     │ yes
     ▼
   bound  ──▶ the VWC may meet a criterion's credential query
```

On the join paths the second box always fails, because no evidence is passed in
(§4.1); and the fourth box can only succeed for a VRC already stored in the
community's graph, which an applicant cannot have put there (§4.2).

## 4. Why a witnessed VRC cannot admit today

References are to `vtc-service/` at `main` 8da87dcc0 unless noted.

### 4.1 The join paths carry no outcome evidence

The two join paths that check a witness credential build the witness context
with an empty evidence list:

- **Submit and supplement:** `src/join/criteria.rs:744`, in
  `verify_embedded_credentials` (`:719`), with the comment at `:735` saying the
  join submission "has no carriage for a witnessing session's outcome evidence
  yet". A VWC whose verdict is not `bound` is then skipped (`:773-781`) and
  never reaches `credentials_meet` (`:474`).
- **VTC-initiated present:** `src/join/ops/present.rs:384` (comment at `:376`).

Both paths also resolve at most 16 witness statements in one presentation
(`MAX_WITNESS_STATEMENTS_PER_PRESENTATION`, `src/credentials/witness.rs`):
submit and supplement count nothing past the cap, and the present path refuses
the presentation.

The third join path, the OpenID4VP wallet session
(`vtc/join-requests/wallet-session/start/0.1`), runs no witness check at all.
`verify_answer` (`src/oid4vp/wallet.rs:569`) verifies each presentation, its
status, its issuer against the criterion's `credentialIssuers` (`:638`) and the
DCQL query (`:688`), and records the result on the session. The join then
counts it through `presented_from_wallet` (`src/join/criteria.rs:948`, called
from `src/join/orchestrate.rs:447` on submit and through
`StoredWalletEvidence::presented` at `:1422` on supplement), which carries no
witness verdict. Until PR #2873 this did not matter for a VWC: every Data
Integrity (`ldp_vc`) answer was refused there as `presentationInvalid`, and a
VWC is an `eddsa-jcs-2022` Data Integrity credential. Since #2873 such an
answer verifies, so a VWC presented through a wallet session meets a query on
its type and claims alone, whoever issued it, whenever the criterion admits
its issuer.

The only reader of outcome evidence is `outcome_evidence_from_payload`
(`src/credentials/witness.rs:489`), called only from
`src/trust_tasks/personhood_tasks.rs:145`. So a VWC from a trusted witness is
`noOutcomeEvidence` on every join, and one from any other witness is
`untrustedWitness`. The default `policies/default/join.rego` does not read
`witness_binding` at all.

### 4.2 Binding needs the VRC in the community's graph

`resolve_binding` (`src/credentials/witness.rs:269`) recomputes the asserted
digest only against relationships already stored (`relationships::storage::list_all`,
`:279`). Publishing a relationship is member-only under the default policy
(`policies/default/relationships.rego:65-84`), and no join code writes the
graph. An applicant's VRC is therefore never there, and their VWC is at best
`unresolved`.

Adding the VRC to the presentation does not help today. Nothing reads it as an
edge: `resolve_binding` looks only at the stored graph. And it is not a claim
about the applicant, since a VRC's subject is the counterparty (submit and
supplement drop it for that reason, `src/join/criteria.rs:867`).

### 4.3 The wallet cannot answer a credential criterion

When it applies to join, Keyring sends only an invitation as a credential
(vetting statements on a supplement aside) and marks any criterion that asks for
a credential as not yet usable. It does answer a `credential-exchange/query`,
with `present/0.1`, but not with a VRC, a VWC and its evidence together.
Keyring's side, including how its relationship DIDs line up with the applicant
DID (§5.3), is planned in keyring-wallet PR #852 and is not repeated here. On the VTC side, a wallet
session now accepts a Data Integrity answer (PR #2873), so a wallet can answer a
credential criterion with a VWC that way; §4.1 and §5.1 cover what the VTC
must then check.

### 4.4 A criterion cannot count distinct witnessed VRCs

Criteria are DCQL queries evaluated with `affinidi-openid4vp` (0.2.0 in
`Cargo.lock`). DCQL gives a credential query a boolean `multiple` and no minimum
count, and has no rule that two matches come from distinct witnesses or
counterparties. *N* separate credential queries joined by `credential_sets`
come close but do not enforce distinctness. VTI has no configuration for it.
This only matters for phase 2 (§6).

### What is already covered by a test

`vtc-service/tests/it/join_requests.rs:1657`
(`a_witness_from_this_exchange_satisfies_a_same_exchange_policy`) admits through
`present_and_decide_join`, but under a custom join policy (`:1597`) that allows
on `task_context.state == "sameExchange"` alone and ignores `witness_binding`,
with no trusted witness, VRC or evidence. No test, unit or integration, admits
on a `bound` VWC at join.

## 5. Phase 1: one witnessed VRC admits

```mermaid
sequenceDiagram
    autonumber
    participant A as Applicant (wallet + VTA)
    participant B as Counterparty
    participant W as Witness (vti-witness)
    participant C as Community (VTC)

    A->>B: relationship exchange (VRC issued by A's DID)
    A->>W: witness/session/0.2 (opened by A's DID)
    W-->>A: session #response (challenge)
    A->>W: witness/session/submit/0.2 (VRC bound to the challenge)
    W-->>A: submit #response (VWC, vwcDigestMultibase)
    Note over A: keep { session, outcome } with the VWC<br/>(what vta/witness/accept/0.2 returns)
    A->>C: vtc/join-requests/submit/0.4 (new)<br/>vp = [VRC, VWC], outcomeEvidence
    Note over C: trusted witness → evidence pairs →<br/>digest binds to the presented VRC → bound
    C-->>A: admitted under the automatic criterion
```

Read it as: everything up to step 6 exists today; step 7 is what this phase
adds, on the VTC side, and the wallet side (§4.3).

### 5.1 Carry the outcome evidence into both join paths

The evidence is the same `{ "session", "outcome" }` array the personhood path
reads, 1 to 16 entries, in the shape `vta/witness/accept/0.2` returns, parsed by
`outcome_evidence_from_payload` and passed as `WitnessContext.evidence`.

- **Submit and supplement**: an optional `outcomeEvidence` member in a
  `vtc/join-requests/submit/0.4` and `supplement/0.2`, using the shared
  `witness/_shared/0.1` outcome-evidence schema, as
  `vtc/members/personhood/assert/0.2` does. The document proof (or the
  authenticated sender) covers the payload, so the evidence travels with the
  presentation, as VTI-CMP-023 requires. See the open decision below.
- **The VTC-initiated present** (`credential-exchange/present/0.1`, and 0.2,
  served beside it since PR #2816): each payload has only `vp_token` and `ext`
  and refuses other members. Carrying evidence beside `vp_token` needs an
  optional `outcomeEvidence` member in a `credential-exchange/present/0.3`, an
  additive change in the Trust Task registry. The vendor-extension stop-gap
  the personhood path once used is retired and is not reused.
- **The wallet session** (`vtc/join-requests/wallet-session/start/0.1`): an
  OpenID4VP response has no place for the evidence, so phase 1 does not carry
  it there. Instead the wallet session holds a VWC to the same verdict as the
  other paths: `verify_answer` runs `assess_or_unresolved` on each `witnessed/1`
  credential with an empty evidence list and records the verdict, and
  `presented_from_wallet` drops a VWC whose verdict is not `bound` or
  `presented`. A VWC answered through a wallet session is therefore
  `noOutcomeEvidence` and meets nothing, until a later version gives the
  session a carrier. This is a fail-safe fix that stands on its own and can
  land before the rest of phase 1.
- **Not stored.** The VTC never stores outcome evidence
  ([trusted-witnesses.md](../03-vtc/trusted-witnesses.md#outcome-evidence)). A
  typed member is read for the decision and left out of the join request row. A
  supplement replaces the presentation, so it carries its evidence again.
- **Size.** An applicant holds no ACL entry, so the whole submit document is
  held to the 64 KiB default (`DEFAULT_MAX_DOCUMENT_BYTES`,
  `vti-trust-task-server/src/size.rs`), whatever a larger `maxDocumentBytes` the
  specification declares. Each evidence entry holds the session document and the
  witness's response, and the response embeds the VWC a second time. One or two
  entries should fit; this is measured against real documents before phase 2
  relies on more.

**Open decision (D2): how submit and supplement carry the evidence.**
**Recommendation: (a), the typed member.** The present path needs a registry
change anyway, and this avoids carrying the same evidence two ways and then
migrating.

| Option | Pros | Cons |
|---|---|---|
| **(a) `outcomeEvidence` in submit 0.4 and supplement 0.2** | Schema-checked and interoperable; same shape as `personhood/assert/0.2`; never enters the stored `extensions`; no `extensions` size cap (16 KiB) | Nothing on submit can ship until the two versions are published and pinned; wallets must send the new versions |
| **(b) `extensions.outcomeEvidence` on submit 0.3 and supplement 0.1** | No new version or schema change; `hiddenVetting` already travels this way | Still a registry change: submit 0.3 says `extensions` is stored verbatim, and supplement 0.1 says it is stored and not interpreted except for `hiddenVetting`, so both texts need the same carve-out; an untyped convention between the VTC and a wallet; the VTC must strip it before storing; capped at 16 KiB (`JOIN_REQUEST_EXTENSIONS_MAX_BYTES`, `src/join/storage.rs:22`) |

**Assumption:** (a). Fallback: (b), with the two specification texts amended
first, if publishing new versions would hold phase 1 up.

### 5.2 Let the binding accept a VRC presented with the join (open decision)

The VWC's digest must recompute to a VRC the VTC can see (§4.2). Three ways to
give it one:

| Option | Pros | Cons |
|---|---|---|
| **(a) The VRC in the same presentation.** The applicant puts the VRC in the VP beside the VWC. The join evaluator treats a credential that a presented VWC's digest names as that VWC's **edge**: it verifies the VRC's proof set (`credentials::proof_set::verify_issued`, VTI-KEY-222), validity window and status, requires its issuer to be the VWC's subject and the applicant, and never counts it as a candidate credential for a query, on either path. `resolve_binding` takes the presented edges as well as the stored graph | Travels with, and under the holder proof of, the presentation (VTI-CMP-023); works on both join paths with no new wire member for the VRC; nothing is written to the graph, which stays member-only; a rejected application's copy is purged with its join request | The applicant-subject rule (`criteria.rs:867`) gains a narrow exception; `resolve_binding` must now verify a VRC itself (stored VRCs were verified at publish); the community sees the counterparty's DID, and keeps it in the join request's stored presentation |
| **(b) The VRC in a separate carrier**, e.g. beside the evidence in `extensions` | Leaves the candidate-credential rule untouched | Another convention on the submit path, and another registry member on the present path; the VRC is outside the VP's proof on the present path; the same disclosure as (a) |
| **(c) Publish the edge before joining.** A policy exception lets an applicant write the VRC to the graph, then binding works unchanged | No change to the binding code | Makes the graph a non-member write surface (new policy facts, rate limits, the not-a-member checks reworked); edges stranded by a refused application; a per-community policy change to every community that wants this |

**Recommendation: (a).** It meets VTI-CMP-023 most directly, keeps the graph
member-only, and is a small change in `credentials/witness.rs` and its two join
callers. The exception to the applicant-subject rule is narrow: only a
credential a presented, trusted, evidenced VWC names, and only as that VWC's
edge, never as something that meets a query.

A VWC bound to a presented edge gets its own verdict, `presented`, rather than
`bound`. `bound` means "an edge this community holds", and the default
personhood policy accepts only it; that meaning should not change. The join
evaluator counts `bound` and `presented` as meeting a query.

### 5.3 One DID across the witnessing and the join

The pairing and binding checks fix which DID the applicant must use. The VWC's
subject is the VRC's issuer (the `witnessed/1` subject–object rule); the witness
session must be opened by, and the outcome addressed to, the VWC's subject; and
at a join the VWC and its edge must be the applicant's. So
**the applicant joins under the DID that issued the witnessed VRC and opened the
witness session.** Phase 1 checks this explicitly on every join path that counts
a VWC (the VWC's subject, the edge's issuer and the applicant are one DID),
and does not rely on a path's general credential checks for it.

A wallet that issues each VRC under a fresh pairwise DID and joins under a
separate persona does not meet this. Linking a relationship DID to an applicant
DID at the VTC is out of scope for phase 1. How Keyring meets the rule, and the
privacy-preserving alternative it proposes (hidden vetting with the witness as
helper), are in keyring-wallet PR #852.

### 5.4 The criterion

Phase 1 needs no new criterion type. A community lists the witness in
`witnesses.trusted` and registers an automatic criterion (each change held for a
second administrator's consent, VTI-APV-023) whose DCQL query asks
for a `witnessed/1` statement, with `credentialIssuers: any` (the VTC's trusted
list, not `credentialIssuers`, decides which witnesses count):

```json
{
  "id": "witnessed",
  "admission": "automatic",
  "credentialIssuers": "any",
  "query": { "credentials": [{
    "id": "witness",
    "format": "ldp_vc",
    "meta": { "type_values": [["VerifiableCredential", "StatementCredential"]] },
    "claims": [
      { "path": ["credentialSubject", "predicate"],
        "values": ["https://registry.trustoverip.org/dtg/vsc/witnessed/1"] }
    ]
  }]}
}
```

A claim on `["issuer"]` can narrow it to one listed witness. Neither form has
been run against the evaluator yet; the plan's first VTC step adds a test that
does. Because a VWC reaches the query only when its verdict is `bound` or
`presented`, a query this loose cannot be met by an untrusted or unevidenced VWC.
That holds on the wallet-session path only once it checks witness credentials
too (§5.1); until then, a VWC answered through a wallet session meets this
query from any issuer.

### 5.5 What the policy sees

Nothing new. The default `join.rego` follows the governing criterion, and the
service holds every verdict to it ([join-criteria.md](../03-vtc/join-criteria.md#the-join-policy)).
A community that wants more (only VWCs from this month's event, say) tightens
`join.rego` over the presented credentials; it can never admit on a VWC the VTC
refused.

## 6. Phase 2: k of n distinct witnessed VRCs

DCQL cannot say "*k* matches from distinct witnesses, about distinct
counterparties" (§4.4), so counting is VTC code, not configuration. Phase 2 adds
a `witnessedRelationships` requirement on a criterion, a sibling of `vetting`,
evaluated beside `credentials_meet` (*k* at most 16, the witness-statement cap
of §4.1):

```
witnessedRelationships
├── witnesses           subset of witnesses.trusted (checked at register)
├── min                 k, distinct edges required
├── distinctCounterparty  count each counterparty DID once
└── distinctWitness       count each witness once
```

It is covered by the criterion's `requirementsDigest` and published in the join
manifest, so it is a change to `vtc/schemas/accepts/register` and
`vtc/join-requests/manifest` in the Trust Task registry. Phase 2 must also
measure *k* evidence entries against the 64 KiB an applicant's document is held
to (§5.1), which a specification's `maxDocumentBytes` does not raise for them.

Proximity (BLE) and hardware-backed device flags are not in either phase: the
VWC carries neither in a form the VTC reads, and nothing on the VTC verifies a
device attestation.

## 7. Requirements

| ID | What it asks | How this design meets it |
|---|---|---|
| VTI-CMP-022 | A credential citing an exchange is not evidence the exchange completed without outcome evidence | Unchanged: no evidence, no `bound`/`presented` |
| VTI-CMP-023 | The outcome evidence travels with the presentation; without it, the credential does not evidence completion | Evidence in the signed submission or in `present/0.3` (§5.1); never fetched or stored |
| VTI-CMP-063 | No disclosure beyond what the decision needs | The VRC is the edge the digest binding needs; nothing else about the applicant's relationships is asked for |
| VTI-CMP-064 | Outcome evidence counts among the deployment's durable correlators | It shows the community the session's identifiers and both its parties. It is read and not stored (§5.1), and the operator docs say what it discloses (plan step 4) |
| VTI-CMP-030 | Verification establishes provenance and integrity, not authority | A VWC that verifies counts only from a witness the community listed, with consent ([trusted-witnesses.md](../03-vtc/trusted-witnesses.md#who-may-change-it-and-how-it-is-recorded)) |

No VTI specification change is expected for phase 1. The registry changes are
`vtc/join-requests/submit/0.4`, `supplement/0.2` and
`credential-exchange/present/0.3`.
If review finds a requirement this conflicts with, it goes in Appendix F before
any code.

## 8. Threats that still apply

The community accepts the following when it lists a witness and publishes the
criterion. The wallet-side threats of the hidden-vetting alternative are in
keyring-wallet PR #852.

| Threat | Stance |
|---|---|
| A malicious or compromised witness issues VWCs for exchanges that never happened | Accepted by the trust decision. The community cannot audit sessions; it limits exposure by whom it lists, and removes a witness with consent |
| Relayed or remote proximity at the exchange | Accepted. The witness's own proximity checks are trusted; no distance bounding |
| One person with several devices builds witnessed edges between their own identities | Bounded by the witness's per-device and per-pair limits, not by the VTC. Phase 2's distinct counting raises the cost; it does not remove it |
| An applicant presents someone else's witnessed VRC | Closed by the §5.3 check: the VRC issuer, the VWC subject, the session opener and the applicant must be one DID, proven by the holder proof |
| The community learns the counterparty | Inherent to presenting the VRC (§5.2). Acceptable where the relationship is not sensitive, as at a public event; otherwise use the hidden-vetting path in keyring-wallet PR #852 |
| Replay of an old VWC and its evidence | Not prevented by the evidence. A community that wants recency tightens `join.rego` on the VWC's validity or issuance date |

## 9. What this note does not decide

- The wallet's presentation flow and DID choices (keyring-wallet PR #852).
- Whether hidden vetting with the witness as helper replaces this path for
  communities that cannot disclose counterparties. The two can coexist: they
  meet different criteria.
- Per-witness constraints (one witness for personhood, another for joining).
  Today a community expresses that in its policies, as
  [trusted-witnesses.md](../03-vtc/trusted-witnesses.md) describes.

## See also

- [Trusted witnesses](../03-vtc/trusted-witnesses.md), [Join criteria](../03-vtc/join-criteria.md),
  [Personhood + relationships](../03-vtc/personhood-and-graph.md#witness-credentials)
- [The witness as a host service](witness-host-service.md),
  [`vti-witness`](../06-witness/README.md),
  [The VTA as a witnessed party](../02-vta/witness-party.md)
- Trust Tasks framework, *Evidence That a Cited Exchange Completed*
