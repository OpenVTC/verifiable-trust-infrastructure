# The Human Context Protocol in the VTA: the V0 demo contract

**Status:** frozen at X0 on 2026-11-28. The VTI and suite rows are recorded;
the client team records Keyring's, the agent client's and openvti-starter's
heads at their own freeze. The gate log (X4) is added at A9.
**Companion to:** [hcp.md](hcp.md) (the design),
[hcp-plan.md](hcp-plan.md) (the plan, §3.1 X0–X2) and
[hcp-tasks.md](hcp-tasks.md) (the V0 checklist). The demo week is
[tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md).
**Owner:** Brendan Miller, Alberto Leon
**Last updated:** 2026-11-28

This note is what every V0 track builds against: the heads the demo is taken
from, the bundles pinned by digest, the fixtures the fakes start from, the
purpose IRIs, and the client contract agreed between A3/A4/A6 and the agent
client and Keyring. A change to anything here is a change to the contract and
is agreed by both sides before it lands. It also links the three VTI
specification drafts (X1) and lists the editor questions the demo's evidence
answers (X2).

---

## 1. Heads (X0)

### 1.1 VTI

| What | Head | Verified |
|---|---|---|
| X0b, the skeleton crates and the `hcp` feature | #2852, merged at `8a913f422` | merged on `main` |
| A1, the `hcp/*` 0.1 pin in `vti-specs-hcp` | #2859, merged at `99135490b` | merged on `main` |
| A2, `vta-hcp` core, the per-request check and `StubHcp` | #2862, merged at `f21f26ca7` | merged on `main` |
| A8, the spine wiring behind `hcp` | #2864, merged at `1c05769f1` | merged on `main`; every required check green on the PR |
| The Trust Tasks stack | `trust-tasks-rs` 0.43.0 and `trust-tasks-build` 0.3.0 across the workspace (#2849, merged at `eb0e77b3a`), with `affinidi-messaging-sdk` 0.52.0 and the mediator 0.57.0 | `Cargo.toml` and `Cargo.lock` at `1c05769f1` |
| The demo's VTI baseline | `main` at `1c05769f1` (vta-service 0.89.0), which contains the `3ee07a12` pin [tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md) names as the floor | `git merge-base --is-ancestor` |

**The cited files since the design read them.** [hcp.md](hcp.md) was written
against `main` at #2823 (`0cc18df23`, 2026-11-26). Of the files it cites,
`trust_tasks/task_consent.rs`, `trust_tasks/consent_request.rs`,
`trust_tasks/policy_gate.rs`, `operations/vault/oob_sign_in.rs` and
`vti-common/src/trust_task_push.rs` have not changed since. Two have, and were
re-read: `messaging/auth.rs` gained the DID host's counterparty admission
(#2848) and A8's `hcp::is_context_client_task` hook (#2864);
`trust_tasks/mod.rs` gained dispatch rows for the calendar (#2853), the hosting
account (#2848, #2854) and the `hcp/*` tasks (#2864). Each is additive; none
changes what the design relies on.

**One library change not yet released.** The replay-exclusion change, a
handler keeping its response out of the replay record, is dtgwg-trust-tasks-tf
#1423, merged at `53ae241cd`. It is in the open release PR (#1425, `trust-tasks`
0.44.0 → 0.44.1, `@openvtc/trust-tasks` 0.31.13) and not yet published. VTI is
on 0.43 and does not take it in V0; the token-bearing response is kept out of
the duplicate-execution record by A8's own wiring.

### 1.2 The suite and its bundles

The suite is published and released but `draft`, so it may change in place;
V0 pins the bundles by digest and re-pins only by agreement
([hcp-plan.md](hcp-plan.md) §7).

- **Registry:** `https://trusttasks.org` (the lock's `registry` line).
- **dtgwg-trust-tasks-tf `main`:** the bundles below are byte-identical to
  those built from `main` at `53ae241cd` (2026-11-28) and at `5b5a39793`
  (#1401, the last change under `specs/hcp/` on `main`); nothing between the
  two changes them. The suite is taken from that range.
- **Checks:** `trust-tasks -C vti-specs-hcp check` passes (7 pinned task
  versions match the lock); a `trust-tasks update` of a copy against the
  published registry leaves every pin unchanged; the bundles built from
  `main` with `trust-tasks-codegen --bundles` hash to the same digests.

| Task | Version | Digest (`vti-specs-hcp/trust-tasks.lock`) |
|---|---|---|
| `hcp/grants/request` | 0.1 | `sha256:40fd6181cfdfb4bf36fc6d506b7c785a60902f5c8a3ff0dc684be585f6f27f7d` |
| `hcp/grants/revoke` | 0.1 | `sha256:81a2367dce9c221e648dd670035a771d450d990a6fedfb84eb79dccaa8cd7d84` |
| `hcp/grants/revoked` | 0.1 | `sha256:cea976657d8d0c651477e6b773d0b8cd7344f332ac761f1d96a19293eebc9fea` |
| `hcp/entries/query` | 0.1 | `sha256:0ab943e462141d4eea33bc0e71f887e3c389920b045af2b51b356f7648d69e00` |
| `hcp/entries/create` | 0.1 | `sha256:4b8446154872a42071981986aadabc57dc8135e26755fda77f6ca519fafce987` |
| `hcp/audit/read` | 0.1 | `sha256:6fddb4cbe14275fe38a44230b2dec294581d1553cb1e8e1594e6488928cb6b51` |
| `hcp/disclosures/summary` | 0.1 | `sha256:9f1f763bcd8eba7e7089a68115b45e60b078018da7056dc4d0f1f01ad41303f8` |

The suite's own demos pin the four tasks they use
(`hcp/grants/{request,revoke,revoked}`, `hcp/entries/query`) at the same
digests. Framework specs (`trust-task-next-step`, `trust-task-discovery`) are
not pinned in `vti-specs-hcp`.

### 1.3 Fixtures

- **`StubHcp`** (`vta-hcp/src/stub.rs`, `pub mod fixtures`) answers every served
  task from fixtures; each fixture validates against its task's pinned
  response schema (`stub_fixtures_validate_against_their_pinned_schemas` in
  `vta-hcp/src/tests.rs`, green on `main`). The agent client's and Keyring's
  fakes start from these and are regenerated from A9's transcript once it
  exists; no fake is written by hand after that.
- **The suite's golden transcript:**
  [`examples/hcp-demo-ts/transcript.golden.txt`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/examples/hcp-demo-ts/transcript.golden.txt)
  with its scenario,
  [`examples/hcp-demo-ts/SCENARIO.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/examples/hcp-demo-ts/SCENARIO.md).
  The Rust, Go and Dart ports (`examples/hcp-demo{,-go,-dart}`) print the
  same transcript byte for byte. It shows the decline and the expired hold the
  stage script leaves to A9.

### 1.4 Purpose IRIs

Published as `draft` in the DTG registry (trustoverip/dtgwg-vsc-registry #40,
merged at `e32366b`); each resolves with `application/ld+json`. The VTA reads
both from configuration, so a rename in review is a configuration change only.

| Purpose | IRI | Description shown at approval |
|---|---|---|
| task execution | `https://registry.trustoverip.org/dtg/purpose/task-execution/1` | "To carry out a task you asked for, and nothing beyond that task." |
| personalisation | `https://registry.trustoverip.org/dtg/purpose/personalisation/1` | "To tailor how it works for you, such as your preferences and tone, and to remember context between sessions." |

### 1.5 Heads owned by the client team

Owned by the client team; recorded at their freeze. VTI does not fill these in.

| Repository | Branch | Head | Recorded by, on |
|---|---|---|---|
| keyring-wallet (C track) | | | |
| `berkmancenter/vti-agent-connect` (B track) | | | |
| openvti-starter, demo variant (D track) | | | |
| The VTA image tag (D1) | | | |

## 2. The client contract

Agreed between the VTA (A3, A4, A6) and the agent client and Keyring. Each
item names where the VTA side is held; an item not yet built names its task.

1. **The consent request's effects.** The pending `task-consent/request`
   carries the HCP 6.1.6 items as effects of the six kinds published in
   [hcp.md](hcp.md) §5.1: `hcpClient`, `hcpCategory`, `hcpPurpose`
   (one with `choose: true` where the request names no purpose),
   `hcpUseUntil`, `hcpGrantTerm` and `hcpDirectives`, each with its `detail`
   shape and a `summary` a surface must show. Its envelope's
   `parentThreadId` equals the held `hcp/grants/request`'s `threadId`, and
   Keyring accepts the consent request only when it equals the `threadId` it
   scanned. *A3.*
2. **`useUntil`** on every V0 disclosure is the lesser of the time it is
   issued plus one hour and the grant's `expiresAt`
   (`vta_hcp::stub::fixtures::use_until`; the cap is
   `policy::NO_ENDPOINT_USE_UNTIL`). *A4 keeps it.*
3. **`proofPurpose` `authentication`** on every `hcp/*` request: the agent's
   requests and Keyring's governance requests and `hcp/entries/create`. The
   spine passes a proven `issuer` only for a proof made for `authentication`
   (`vta_hcp::ctx::RequestOrigin`). The one exception is Keyring's
   `task-consent/decision`, which the VTA accepts only for `assertionMethod`,
   so the admin DID carries both.
4. **A resubmission gets a new token.** On an approved thread, within the
   hour, a resubmission gets the same `grantId` and a newly minted token, with
   no second `grant.issued`; earlier tokens under that grant stay valid until
   the grant ends. The VTA keeps only token hashes, so it never repeats a
   token. `tokenExpiresAt` equals the grant's `expiresAt`. *StubHcp does this
   today; A3 keeps it.*
5. **Lexical ordering, not filtering.** `hcp/entries/query` orders the
   entries the grant covers by a lexical match on the query text, recency
   breaking ties, and reports `minimization.method` `lexical`. An entry that
   does not match is ordered last, not dropped; the cap (the lesser of
   `maxEntries`, default 5, and 20) is the only thing that cuts the list.
   *A4.*
6. **A `model-inferred` create is refused `malformedRequest`.** The VTA
   accepts `person-declared` entries only until the Memory Manager Profile
   (H3). *A4.*
7. **HCP audit rows are in the chain.** Every HCP event is an `hcp.*`
   `VtaOperation` dotted action in the hash-chained `audit` sink; the index
   `hcp/audit/read` and `hcp/disclosures/summary` read is the
   `hcp_audit_index` keyspace, a projection rebuilt from the chain, never a
   record of its own (`vta-keyspaces`, `HCP_AUDIT_INDEX`).
8. **One `events` module.** `vta_hcp::events` is the single source of the
   vocabulary (`HcpEventKind::ALL`) and the only writer of `hcp.*` rows
   (`record`, and `record_best_effort` for revocation); no other module names
   an `hcp.*` action as a literal. *A6 builds the reads over it.*

## 3. The VTI specification drafts (X1)

Three separate texts, as [hcp.md](hcp.md) §12 requires. Each is a draft, not
filed in V0; the final text follows A9, and each is filed to dtgwg-vti-spec as
its own PR before any VTI PR leaves draft ([hcp-plan.md](hcp-plan.md) §3.1).

- [Appendix F divergence entries](hcp-spec-drafts/appendix-f-divergences.md):
  what the VTA does instead of VTI-ACL-001, VTI-TRN-029 and
  VTI-TRN-002/VTI-OPS-092, in the register's form.
- [The `VTI-HCP-*` change proposal](hcp-spec-drafts/vti-hcp-change-proposal.md):
  a chapter for a VTA acting as an HCP provider, the new `HCP` area, and the
  amendments to VTI-ACL-001 and VTI-TRN-029 it needs.
- [The Appendix H change](hcp-spec-drafts/appendix-h-purpose-iris.md): each
  purpose's DTG registry IRI canonical, the bare name a deprecated alias mapped
  to the IRI before the exact comparison of VTI-ACL-109.

## 4. The editor questions and the demo's evidence (X2)

N1–N10 are in the suite's
[`specs/hcp/_shared/0.1/QUESTIONS.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/specs/hcp/_shared/0.1/QUESTIONS.md)
as questions 44–52 and 16 (checked on `main` at `53ae241cd`), each with the
HCP sections it reads and the assumption the suite takes. Beside them are
37, 46 and 56, which the suite lists as most important. **They are sent with
the working demo, not before**; an answer changes the suite, and
[hcp.md](hcp.md) follows it.

The evidence for each comes from A9's transcript,
[`vta-service/tests/it/hcp_demo.transcript.golden.txt`](../../vta-service/tests/it/hcp_demo.transcript.golden.txt),
recorded by `vta-service/tests/it/hcp_demo.rs` from the agent client's and
Keyring's fakes in the suite's transcript form, unless the row says otherwise.
Its sections are cited below as "§n". Run it with `cargo test -p vta-service
--features hcp,vta-test-support/transport-harness --test it -- hcp_demo::`.

| Question | This work | HCP | Suite's assumption | Evidence from the V0 demo |
|---|---|---|---|---|
| 37 | | 1.6, 5.4, 9.1, 10.1, 6.1.9 | Another carriage may carry governance for a Management Client | Keyring's `hcp/grants/revoke` (§10) and `hcp/audit/read` (§9) over DIDComm, signed by the admin DID with no token. The Context Client refused both reads is A6's and not yet in the transcript |
| 46 | N3 | 3.12, 3.11 inv. 14 | None yet | None from A9: the demo agent answers deterministically and sends nothing to a model provider, so it avoids the question |
| 56 | | 3.2.3 | `accessToken` optional on governance and create; the issuer authenticated by its proof | Governance with no token from the enrolled admin DID (§9, §10); `hcp/*` over REST refused `permissionDenied` even from it (§8). Another issuer refused is held by the spine's unit tests (`hcp_4_4_*`), not the transcript |
| 44 | N1 | 10.5 | None yet | None: V0 has no stdio bridge, and `vta_call` refuses `hcp/*` |
| 45 | N2 | 3.2.8, 12.1, 10.5 | The plugin's publisher | The `hcpClient` effect's `operator`, taken from VTA configuration, never from the request |
| 47 | N4 | 10.1, 12.2 | None needed: not offered | None: no MCP Binding in V0 |
| 48 | N5 | 20.2, 12.2 | None yet | None: no test hook in V0 |
| 49 | N6 | 5.5, 9.3, 6.2.2 | `permissionDenied`, the one fixed message | Another VID's token refused `permissionDenied` with the fixed message, the audit row carrying `security_alert` (§6) |
| 50 | N7 | 3.12, 6.1.5, 5.2.8 | Another person is such a party; sharing only under `onwardSharing` | None: rooms and onward sharing are V1 |
| 51 | N8 | 6.4, A.3 | An absolute URI under the definer's domain, `deny` or `permit`, applied in code | None: directives are V1 |
| 52 | N9 | 3.2.8, 6.1.5, 6.1.6, 12.2 | The suite keeps its refusal; the demo's departure is declared | A held request from an unregistered `did:webvh` `issuer` (§1), registered at approval with the name the person confirmed and the `issuer` VID as its notice VID (§2–§4) |
| 16 | N10 | 9.9 | A fresh document per attempt, a stable `noticeId`, nothing after 24 hours | The notice's first attempt pushed to the registered VID with `threadId` = `noticeId` (§11), and the acknowledgement stopping the retries and recording `revocation.notified` (§12). Repeated attempts are held by the push engine's tests, not the transcript |

The same transcript also evidences questions 2 (the revoked grant's token
answered `hcp:invalidToken`, §13), 39 (a decline and an expired hold, each
followed by a resubmission answered `permissionDenied`, §14 and §15) and 58
(`minimization.method` `lexical` on the query, §5, from `StubHcp` until A4).
Question 59 (the summary's `notification` reading `none` until the
acknowledgement arrives) waits on A6's `hcp/disclosures/summary`.

## 5. Gate log (X4)

Added at A9: the cheap required checks at every merge, the full pre-push list,
known false failures recorded as such, and the independent review's findings.
