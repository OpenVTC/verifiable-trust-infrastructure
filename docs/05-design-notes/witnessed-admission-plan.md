# Admitting an applicant on witnessed relationship credentials: implementation plan

**Status:** plan, step 0 of 6. Nothing is built; this note and
[witnessed-admission.md](witnessed-admission.md) are step 0. Decision D1 is open.
**Companion to:** [witnessed-admission.md](witnessed-admission.md) (the design:
the gaps, the model, the decisions). The wallet side is keyring-wallet PR #852
(`docs/plans/witnessed-admission-plan.md`).
**Owner:** Brendan Miller
**Last updated:** 2026-11-29

This plan turns the design into ordered steps, says what can run in parallel,
fixes the check at each step boundary and lists the risks. Section numbers
(§) refer to the design note. Each code PR names the step it completes and
updates the `Status:` line above.

## 1. Decisions

| # | Decision | State |
|---|---|---|
| D1 | Where the binding finds the VRC: (a) in the same presentation, (b) a separate carrier, (c) publish before joining (§5.2) | **Open.** Recommendation (a). Step 2 waits on it |
| D2 | Evidence on submit and supplement travels in `extensions.outcomeEvidence` for phase 1, and moves to an optional member in submit 0.4 / supplement 0.2 later (§5.1) | Proposed |
| D3 | A VWC bound to a presented edge gets a verdict of its own (`presented`), so `bound` keeps meaning "an edge this community holds" (§5.2) | Proposed, follows D1 (a) |
| D4 | Phase 1 requires one DID across the VRC issuer, the witness session and the join (§5.3); no relationship-DID link at the VTC | Proposed |
| D5 | The wallet session checks a VWC as the other join paths do and, carrying no evidence in phase 1, never counts one (§4.1, §5.1) | Proposed. A fail-safe fix that can land first |

## 2. Steps

| Step | What | Repository | Depends on |
|---|---|---|---|
| 0 | This design and plan, as a docs-only PR | VTI | — |
| 1 | Outcome evidence on submit and supplement: read `extensions.outcomeEvidence` with `outcome_evidence_from_payload` into `WitnessContext.evidence` (`join/criteria.rs`); strip it before the request is stored; refuse a malformed array as `malformedRequest`; measure real entries against the 16 KiB cap | VTI | 0 |
| 1b | The wallet session holds a VWC to the witness verdict, per D5: `assess_or_unresolved` in `oid4vp/wallet.rs` `verify_answer`, the verdict recorded with the session's evidence, and `presented_from_wallet` dropping a VWC that is not `bound` or `presented` | VTI | 0 |
| 2 | Binding to a presented edge, per D1: verify the edge VRC (proof, validity, issuer = VWC subject = applicant), extend `resolve_binding`, add the `presented` verdict, keep the edge out of query matching | VTI | 1, D1 |
| 3 | `credential-exchange/present/0.3` (0.2 is already served, PR #2816) with an optional `outcomeEvidence` beside `vp_token`; regenerate the four libraries there; then the VTC serves 0.3 and feeds `join/ops/present.rs` | trust-tasks registry, then VTI | 1 |
| 4 | Docs: replace "What is not built yet" in [trusted-witnesses.md](../03-vtc/trusted-witnesses.md), add the witnessed criterion example to [join-criteria.md](../03-vtc/join-criteria.md), and update this note's status | VTI | 2 (and 3 for the present path) |
| 5 | The wallet presents the VRC, the VWC and the evidence | keyring-wallet (#852) | 1, 2 |
| 6 | Later: optional `outcomeEvidence` in `vtc/join-requests/submit/0.4` and `supplement/0.2`; the VTC reads both during a deprecation window | trust-tasks registry, then VTI | 1 |

Phase 2 (k of n, §6) is planned separately once phase 1 is in use: the
`witnessedRelationships` requirement, its registry changes to
`vtc/schemas/accepts/register` and `vtc/join-requests/manifest`, and the
evidence size question it raises.

## 3. What runs in parallel

```
 step 0 ─▶ step 1 ─┬─▶ step 2 (after D1) ─┬─▶ step 4
                   │                      │
                   ├─▶ step 3 (registry ─▶ VTI) ─┘
                   │
                   └─▶ step 6 (any time after 1)

 keyring-wallet #852 ────────────────▶ step 5 (needs 1 and 2 to test against)
```

Step 1b depends only on step 0 and can land at any time, first if possible.

Read it as: step 1 unblocks everything; step 2 waits only on decision D1; the
registry change for the present path (step 3) and the wallet work (step 5) can
run beside step 2.

## 4. Checks at each step boundary

| After step | The check |
|---|---|
| 1 | An integration test submits a VWC from a trusted witness with paired evidence for a VRC already in the graph, and the criterion is met; the same without evidence is `noOutcomeEvidence`; with evidence for another session, `outcomeInvalid`; the stored request carries no evidence |
| 1b | An integration test answers a wallet session with a Data Integrity VWC under a `credentialIssuers: any` witnessed criterion and the join is not admitted on it; the same session's other credentials still count |
| 2 | An integration test admits a non-member on a VRC and VWC presented together (the first test that admits on a witnessed VRC at join); refusals for an edge issued by someone else, an edge with a bad proof, and an edge offered as a candidate credential on its own; the personhood path's verdicts unchanged |
| 3 | The same admission through `present_and_decide_join` with `present/0.3`; a `present/0.1` or `0.2` still decides as today |
| 4 | `scripts/check-docs.py` passes; no doc still says the join paths carry no evidence |
| 5 | An end-to-end run from a wallet against a VTC with a listed witness |

Every refusal is tested with its audit row, as well as the admission.

## 5. Risks

| Risk | Mitigation |
|---|---|
| Real evidence entries do not fit in 16 KiB | Measure in step 1; step 6 removes the cap from the question |
| D1 settles on (b) or (c) | Step 2 changes shape; steps 1 and 3 do not |
| The wallet cannot meet the one-DID rule (D4) without giving up pairwise DIDs | The privacy question is the wallet's (#852); the VTC side stays as designed, and hidden vetting remains the alternative |
| The DCQL criterion in §5.4 does not match as drafted | Step 1's test runs it against the evaluator first |
| A community publishes a witnessed criterion before step 1b lands | Its wallet sessions admit on a VWC from any issuer (§4.1); land 1b first, and the step 4 docs say not to use such a criterion until then |
| The witness's VWC or outcome is signed with a suite or DID the VTC does not verify | Step 5's end-to-end check; fixes belong to the witness implementation |

## 6. History

- **2026-11-03.** The first investigation: a witnessed VRC cannot admit an
  applicant, and the four gaps were found (no outcome evidence at join, binding
  only to stored VRCs, no wallet presentation of a credential criterion, no
  DCQL cardinality). Evidence on `extensions` for phase 1, and binding to the
  VRC presented with the join, were proposed then.
- **2026-11-04.** keyring-wallet PR #852 and its threat model took the wallet
  side towards hidden vetting with the witness as helper, so that counterparties
  are not disclosed to the community. This plain path was kept as the shorter
  one for communities that can accept the disclosure.
- **2026-11-28.** Re-checked against VTI `main` 9938ff0e: still blocked on all
  four gaps, with no change to the join witness path since the investigation.
  Line references refreshed (the present path moved to `join/ops/present.rs`).
  Written up here, in the repository, as the design and this plan.
- **2026-11-29.** Re-checked against VTI `main` 2d355aaf5, after PR #2873
  ("a Data Integrity presentation verifies on a join wallet session"). None of
  `join/criteria.rs`, `join/ops/present.rs`, `credentials/witness.rs`,
  `relationships.rego` or the `credential-exchange/present` schemas changed
  since 9938ff0e, and every line reference stands. What changed: a wallet
  session now accepts a Data Integrity answer, so a VWC can reach a join through
  the OpenID4VP wallet session, a third join path the design had not covered,
  which runs no witness check. Added to §4.1 and §5.1, with decision D5 and
  step 1b. Also corrected: `credential-exchange/present/0.2` already exists
  (PR #2816), so the present-path member goes in 0.3.
