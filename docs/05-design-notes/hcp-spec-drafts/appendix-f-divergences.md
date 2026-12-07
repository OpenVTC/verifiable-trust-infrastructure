# Appendix F entries for the HCP provider (filed)

**Filed** on 2026-12-06 as [trustoverip/dtgwg-vti-spec#184](https://github.com/trustoverip/dtgwg-vti-spec/pull/184), on
spec `main` at `d45928c`. Task X1(a) of [hcp-tasks.md](../hcp-tasks.md), from
[hcp.md](../hcp.md) §12. This copy matches the pull request as of commit `1bd5ad1` (2026-12-07); the pull
request is the text of record. Companions: the
[`VTI-HCP-*` change proposal](vti-hcp-change-proposal.md) (#183) and the
[Appendix H change](appendix-h-purpose-iris.md) (#185). Linked from the
[demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-12-07.

## Notes

- The text is a new subsection of Appendix F in `spec/appendix.md`, **F.5h**,
  after F.5g and before F.8: F.5e (Community booking pages), F.5f (Events
  hosted by a person) and F.5g (Community resources) are taken. It is in the
  register's own form (F.8). It names no implementation in the entries; the
  paragraph above the table links the commit inspected, as earlier F.7
  entries cite VTI pull requests.
- Each entry is *(observed 2026-12-07)*: confirmed by inspection of this
  repository's source at commit `a23dd43`, stated above the table. Two are
  also marked *corrected* (F.8), see below.
- VTI-ACL-001 and VTI-TRN-029 are re-filed against #183 once it is decided
  (F.8).
- The transport row keeps the divergence and names VTI-TRN-003 beside
  VTI-TRN-002 and VTI-OPS-092. Its resolution follows the decision of
  2026-12-06 to keep `hcp/*` over REST as a later item (V2 or after): the
  tasks are served over HTTPS by taking the proof by the issuer an HTTPS
  request already carries as the sender binding, and admitting a client with
  no access control entry there. The HCP HTTP Binding (A10) is no longer the route, since it
  was dropped on 2026-12-01.
- Not an entry: management by a DID-proven request rather than an HCP token
  (HCP 1.6, 5.4). That departs from HCP, not from a current VTI requirement;
  it becomes an entry only against VTI-HCP-020 of #183, if that is accepted
  with the token reading. Until then it is the suite's working assumption,
  questions 37 and 56.
- Also not entries: the `hcp/grants/relinquish` budget (a per-grant bucket,
  still bounded, so not a departure from VTI-TRN-029; now stated inside the
  VTI-TRN-029 entry), and the HCP 5.4.2
  backup-copy point ([hcp.md](../hcp.md) §12), which departs from HCP, not
  from a VTI requirement.

## Changes on 2026-12-07 (observed)

- All three entries inspected at `a23dd43` and marked observed.
- VTI-ACL-001 (corrected): the admission also covers a client's
  acknowledgement of a pushed grant (`hcp/grants/issued#response`) and a key's
  acknowledgement of a Management Client removal notice.
- VTI-TRN-029: states that `hcp/grants/relinquish` is on the same list, skips
  the policy engine and is charged to a per-grant budget, so it is not a
  departure.
- Transport row (corrected): an HTTPS request to an HCP task already must carry
  a proof by its issuer, verified as the session's subject; the refusal is on
  the transport alone. A client with no access control entry cannot open an
  HTTPS session. The resolution now takes that proof as the sender binding.

## Changes from the 2026-11-28 draft

- Slot F.5e → F.5h.
- VTI-ACL-001 row: the admitted tasks now include renewal, reading and
  listing the client's own grant, giving it up, get, revise, withdraw and
  create, onward-sharing reports, and discovery; the per-client entry cap is
  stated.
- VTI-TRN-029 row: revocation is not charged to a subject with standing and
  not evaluated by policy; a sender without standing is still charged to the
  unauthenticated budget (the draft's "per-address limits" did not apply,
  since REST refuses `hcp/*` before any limiter).
- Transport row: VTI-TRN-003 added; the resolution is the deferred
  issuer-proof route, not HCP's HTTP Binding.

---

## Text to file

#### F.5h The Human Context Protocol at an agent

An agent that serves a person's context to another organisation's client as an
HCP provider, over the `hcp/*` Trust Tasks, departs from the common model in
three places. Each departure follows from an HCP rule the agent must also meet,
or from a check it will not weaken. A change proposal for HCP providers
([#183](https://github.com/trustoverip/dtgwg-vti-spec/pull/183)) argues the
changes the first two need; those entries are re-filed against it once it is
decided (F.8).

The three entries are observed: each was confirmed on 2026-12-07 by inspection
of the agent's source at commit
[`a23dd43`](https://github.com/OpenVTC/verifiable-trust-infrastructure/commit/a23dd436d4e338259c74f1d77a7ad6c72e42b95d)
of OpenVTC/verifiable-trust-infrastructure, which is the point in time each
entry describes.

| Requirement | This specification requires | Reported behaviour | Resolution |
|---|---|---|---|
| VTI-ACL-001 *(observed 2026-12-07, corrected)* | Every authorization decision derives from an access control entry | At one agent, a client the person granted access to their context holds no access control entry. Its request is admitted only for the HCP tasks a client sends (asking for, renewing, reading, listing and giving up its own grant; reading, writing and withdrawing entries; reporting onward sharing; acknowledging a revocation notice or a pushed grant) and for task discovery, and a key's acknowledgement of a notice that it is being removed as the person's management client is admitted the same way; each only after the entry check has refused it, with no authority from the admission itself. What it may then read or write is decided by the HCP grant the person approved, checked on each request against a token bound to the client's identifier and a proof by it; how many entries it may create is bounded per client and context. The grant is not an entry and is not listed with entries | Decide the change proposal, which makes an HCP grant a second source of authority for the HCP tasks only, recorded and revoked as an entry is; re-file against its requirement. Until then, the admission names the tasks it covers in code, and every refusal it reaches is audited |
| VTI-TRN-029 *(observed 2026-12-07)* | A node bounds the resources any one subject can consume | At one agent, the operation that revokes an HCP grant is not charged to the operation budget of a subject with standing and is not evaluated by the policy engine, by a list in code that a census test holds, never a setting. HCP forbids limiting, delaying or conditioning revocation (HCP 6.2.1, 6.2.3), so a principal who has spent their budget can still revoke. A sender without standing is still charged to the budget for unauthenticated peers, and every other operation is charged as before. The same list holds the client's giving up of its own grant, which is never evaluated by the policy engine either; from a client whose token verifies for the grant it names it is charged to a budget of its own for that grant rather than the one shared by unauthenticated peers, which is still a bound, so it is not a departure from this requirement | Decide the change proposal's amendment, which lets a node exempt an operation that only withdraws authority the subject granted; re-file against it. The exemption stays a list in code, and revoking an already-revoked grant writes nothing, so the exempt operation cannot be used to consume storage |
| VTI-TRN-002, VTI-TRN-003, VTI-OPS-092 *(observed 2026-12-07, corrected)* | The same request under the same authority gets the same decision on every transport, and an operation is not refused on one transport and served on another for any reason but the caller's authority | At one agent, every HCP task is refused over HTTPS and served over TSP and DIDComm, so the decision depends on the transport: the refusal is made on the transport alone, even to a session-authenticated caller whose request carries a valid proof by its issuer. An HTTPS request to an HCP task must carry that proof, verified as its issuer, and the issuer must be the session's subject, but the agent's HCP checks take a request as bound to its sender only on TSP and DIDComm, and refuse rather than serve the tasks with a binding they have not been built to rely on. A client holding no access control entry cannot open an HTTPS session there, so the HCP client could not reach the tasks over HTTPS in any case. No client of the agent needs the tasks over HTTPS | Deferred to a later release: serve the HCP tasks over HTTPS through the same handler, taking the proof by the issuer, checked against the session's subject, as the sender binding the token check needs, and admitting a client with no access control entry there as on the other transports, with a test that each transport gives the same decision; then close the entry |
