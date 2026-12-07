# Appendix F entries for the HCP provider (filed)

**Filed** on 2026-12-06 as [trustoverip/dtgwg-vti-spec#184](https://github.com/trustoverip/dtgwg-vti-spec/pull/184), on
spec `main` at `d45928c`. Task X1(a) of [hcp-tasks.md](../hcp-tasks.md), from
[hcp.md](../hcp.md) §12. This copy matches the pull request as opened; the pull
request is the text of record. Companions: the
[`VTI-HCP-*` change proposal](vti-hcp-change-proposal.md) (#183) and the
[Appendix H change](appendix-h-purpose-iris.md) (#185). Linked from the
[demo contract](../hcp-demo-contract.md).

**Last updated:** 2026-12-06.

## Notes

- The text is a new subsection of Appendix F in `spec/appendix.md`, **F.5h**,
  after F.5g and before F.8: F.5e (Community booking pages), F.5f (Events
  hosted by a person) and F.5g (Community resources) are taken. It is in the
  register's own form (F.8), with no implementation named.
- Each entry is marked *(reported)*. It becomes *(observed)* once an
  inspection of a running implementation's source, at a stated point in time,
  confirms it.
- VTI-ACL-001 and VTI-TRN-029 are re-filed against #183 once it is decided
  (F.8).
- The transport row keeps the divergence and names VTI-TRN-003 beside
  VTI-TRN-002 and VTI-OPS-092. Its resolution follows the decision of
  2026-12-06 to keep `hcp/*` over REST as a later item (V2 or after): the
  tasks are served over HTTPS once an HTTPS request carries a required proof
  by its issuer. The HCP HTTP Binding (A10) is no longer the route, since it
  was dropped on 2026-12-01.
- Not an entry: management by a DID-proven request rather than an HCP token
  (HCP 1.6, 5.4). That departs from HCP, not from a current VTI requirement;
  it becomes an entry only against VTI-HCP-020 of #183, if that is accepted
  with the token reading. Until then it is the suite's working assumption,
  questions 37 and 56.
- Also not entries: the `hcp/grants/relinquish` budget (a per-grant bucket,
  still bounded, so not a departure from VTI-TRN-029), and the HCP 5.4.2
  backup-copy point ([hcp.md](../hcp.md) §12), which departs from HCP, not
  from a VTI requirement.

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

| Requirement | This specification requires | Reported behaviour | Resolution |
|---|---|---|---|
| VTI-ACL-001 *(reported)* | Every authorization decision derives from an access control entry | At one agent, a client the person granted access to their context holds no access control entry. Its request is admitted only for the HCP tasks a client sends (asking for, renewing, reading, listing and giving up its own grant; reading, writing and withdrawing entries; reporting onward sharing; acknowledging a revocation notice) and for task discovery, and only after the entry check has refused it, with no authority from the admission itself. What it may then read or write is decided by the HCP grant the person approved, checked on each request against a token bound to the client's identifier and a proof by it; how many entries it may create is bounded per client and context. The grant is not an entry and is not listed with entries | Decide the change proposal, which makes an HCP grant a second source of authority for the HCP tasks only, recorded and revoked as an entry is; re-file against its requirement. Until then, the admission names the tasks it covers in code, and every refusal it reaches is audited |
| VTI-TRN-029 *(reported)* | A node bounds the resources any one subject can consume | At one agent, the operation that revokes an HCP grant is not charged to the operation budget of a subject with standing and is not evaluated by the policy engine, by a list in code that a census test holds, never a setting. HCP forbids limiting, delaying or conditioning revocation (HCP 6.2.1, 6.2.3), so a principal who has spent their budget can still revoke. A sender without standing is still charged to the budget for unauthenticated peers, and every other operation is charged as before | Decide the change proposal's amendment, which lets a node exempt an operation that only withdraws authority the subject granted; re-file against it. The exemption stays a list in code, and revoking an already-revoked grant writes nothing, so the exempt operation cannot be used to consume storage |
| VTI-TRN-002, VTI-TRN-003, VTI-OPS-092 *(reported)* | The same request under the same authority gets the same decision on every transport, and an operation is not refused on one transport and served on another for any reason but the caller's authority | At one agent, every HCP task is refused over HTTPS and served over TSP and DIDComm, so the decision depends on the transport. HTTPS requests there carry no required proof by their issuer, so the token's binding to its client cannot be checked, and the agent refuses rather than serve the tasks with weaker checks. No client of the agent needs the tasks over HTTPS | Deferred to a later release: serve the HCP tasks over HTTPS once an HTTPS request carries a required proof by its issuer, bound to the sender as on the other transports, through the same handler, with a test that each transport gives the same decision; then close the entry |
