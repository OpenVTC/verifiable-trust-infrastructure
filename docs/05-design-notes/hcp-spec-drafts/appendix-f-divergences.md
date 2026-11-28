# Draft: Appendix F entries for the HCP provider

**Draft, not filed in V0.** Task X1(a) of [hcp-tasks.md](../hcp-tasks.md),
from [hcp.md](../hcp.md) §12. The final text follows A9; it is filed to
dtgwg-vti-spec as its own pull request, separate from the
[`VTI-HCP-*` change proposal](vti-hcp-change-proposal.md) and the
[Appendix H change](appendix-h-purpose-iris.md), before any VTI PR leaves
draft. Linked from the [demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-11-28, against dtgwg-vti-spec `main` at `78e7eb2`.

## How to file it

- The text below is a new subsection of Appendix F in `spec/appendix.md`,
  after F.5d and before F.7, written in the register's own form (F.8): the
  requirement, what the specification requires, the behaviour, and the
  resolution, with no implementation named.
- Each entry is marked *(reported)* until the behaviour has been inspected in
  a running implementation; the A9 run that inspects it makes it *(observed)*.
- Two of the three divergences (VTI-ACL-001 and VTI-TRN-029) are also
  evidence that a requirement should change for a node acting as an HCP
  provider. That is argued in the change
  proposal, not here (F.8): these entries record the behaviour either way, and
  are re-filed against the requirement that governs once the proposal is
  decided.
- Management by a DID-proven request rather than an HCP token (HCP 1.6, 5.4)
  departs from HCP, not from a requirement that exists today. It becomes an
  entry here only against the proposal's requirement that a Management Client
  is authenticated as HCP requires (`VTI-HCP-005` in the draft), if that is
  accepted with the token reading; until then it is the suite's working
  assumption, questions 37 and 56.
- The other HCP readings (the wrong-client refusal, the fresh notice
  document, registration at first approval) are not departures from a VTI
  requirement and are not entries here. They are recorded in the `hcp/*`
  specifications and put to the HCP editors as questions 49, 16 and 52; the
  change proposal states the VTI side of each.

---

## Text to file

#### F.5e The Human Context Protocol at an agent

An agent that serves a person's context to a third party's client as an HCP
provider, over the `hcp/*` Trust Tasks, departs from the common model in three
places. Each departure follows from an HCP rule the agent must also meet;
the change proposal for HCP providers (`VTI-HCP-*`) argues the changes the
first two need, and those entries are re-filed against it once it is decided.
The third closes when the agent serves the tasks on every transport.

| Requirement | This specification requires | Reported behaviour | Resolution |
|---|---|---|---|
| VTI-ACL-001 *(reported)* | Every authorization decision derives from an access control entry | At one agent, a client the person granted access to their context under HCP holds no access control entry. Its request is admitted only for the HCP tasks a client sends, and only after the entry check has refused it, with no authority from the admission itself; what it may then read or write is decided by the HCP grant the person approved, checked on each request against a token bound to the client's identifier and a proof by it. The grant is not an entry and is not listed with entries | Decide the change proposal, which makes an HCP grant a second source of authority for the HCP tasks only, recorded and revoked as an entry is; re-file against its requirement. Until then, the admission names the tasks it covers in code, and every refusal it reaches is audited |
| VTI-TRN-029 *(reported)* | A node bounds the resources any one subject can consume | At one agent, the operation that revokes an HCP grant is exempt from the per-subject and per-appliance operation budgets and from the per-address limits, by a list in code that a census test holds, never a setting. HCP forbids limiting, delaying or conditioning revocation (HCP 6.2.1, 6.2.3), so a principal who has spent their budget can still revoke. Every other operation is charged as before | Decide the change proposal's amendment, which lets a node exempt an operation that only withdraws authority it granted; re-file against it. The exemption stays a list in code, and revoking an already-revoked grant writes nothing, so the exempt operation cannot be used to consume storage |
| VTI-TRN-002, VTI-OPS-092 *(reported)* | The same request under the same authority gets the same decision on every transport | At one agent, every HCP task is refused over HTTPS and served over TSP and DIDComm, so the decision depends on the transport. The HTTPS form needs a request proof and the token handling of HCP's HTTP Binding, which are not yet built, and the agent refuses rather than serve the tasks with weaker checks | Serve the HCP tasks over HTTPS through the same handler, with the same request proof and token binding, and a test that each transport gives the same decision; then close the entry |
