# CLAUDE.md — vta-mcp

Crate guidance. The workspace `CLAUDE.md` applies too.

## What this crate is

(The crate's full entry from the workspace `CLAUDE.md` crate map.)

Model Context Protocol server bridging a VTA's agent capabilities (signing oracle, vault, device, discovery) to MCP tools over stdio (or, with `--listen`, loopback HTTP shared by every host on the machine — `vti_mcp_common::listen`), so any MCP host (Claude Desktop, agent frameworks) can use a VTA with no custom code. Runs every call through the **local per-operation guard** and the call recorder from `vti-mcp-common` (shared with `vtc-mcp`), because an MCP host approves a *tool*, not a call — once `vta_call` is approved every Trust Task URI rides that approval. Its own half of the guard census (`src/census.rs`) holds every URI `vta_call` can dispatch to a classified verb. Docs: `docs/02-vta/vta-mcp.md`. `publish = false`

## Where the guard lives

The risk classifier, allow/deny globs, confirm levels and the redacting
recorder moved to `vti-mcp-common` (`vti-mcp-common/CLAUDE.md` has the rules).
A placement decision — this slug is sensitive, that verb only reads — goes in
that crate's one table, never in a copy here. This crate keeps what is the
VTA's alone: the tools, their annotations (asserted against the shared
classifier by `tool_annotations_agree_with_the_risk_classifier`), the connect
ladder, and the VTA dispatch-table census.

## Failures the model reads

Every failure of an operation — a `VtaError`, a guard refusal, an unserved URI —
is a `vti_mcp_common::tool_error::ToolError` returned as a tool result with
`isError: true` (#2594), its kind from the `VtaError` variant (`to_tool`).
`vta_call` checks its URI against the VTA's discovery answer (asked once,
remembered, never past a local policy that denies discovery) and answers
`notServed` instead of waiting out the reply timeout; when discovery cannot be
asked, the VTA answers. Never map a `VtaError` to `ErrorData`.

## Events and scheduling via MCP

The calendar (`vta/calendar/*`), hosted events (`vta/events/*`) and the PCS
engine's event registration (`vta/pcs/member/*`) are reached through
`vta_call`; `every_scheduling_task_the_vta_pins_is_reachable_through_vta_call`
(`src/census.rs`) fails on a version pinned and not in
`vta_sdk::trust_tasks::ALL_URIS`, except `vta/events/invitee/*`, which a host's
VTA receives through collection and must never be dispatchable; the invitee's
own side is `vta/events/invited/*`, which is. A call's risk is read from its
payload where the operation's depends on it (`vti_mcp_common::guard::classify_call`:
`vta/events/invited/respond` with `answer: withdraw` is gated as destructive). The catalog
entry carries the specification's own description and `latest` — never a
hand-written description. What `vta_call` produces for a community
(`vta/pcs/member/*`, `keys/sign-document`) is sent by `vtc-mcp`'s
`vtc_send_signed`, unchanged. Docs: `docs/02-vta/vta-mcp.md` §1.1.

## The HCP tools

`hcp_request_access`, `hcp_access_status`, `hcp_query`, `hcp_list_grants`,
and the context-plane tools `hcp_get_entry`, `hcp_revise_entry`,
`hcp_withdraw_entry`, `hcp_report_share`, `hcp_read_grant` and
`hcp_relinquish` are the HCP Context Client: they build, sign and send their own
`hcp/*` documents so the access token never leaves this process (HCP 10.5,
`docs/05-design-notes/hcp.md` §9.4). The client itself — token custody,
transport, holds, renewal, notices — is the published `vta-hcp-client` crate
(its `CLAUDE.md` has the rules), shared with hosts outside the workspace; a
fix to any of that goes there, never into a copy here. `src/hcp.rs` is its
tool side only: each typed answer as the tool's JSON with its `next` step,
each `HcpError` as a `ToolError` whose kind is kept stable once shipped
(`library_failures_keep_their_tool_kinds`). Rules: never return, log or record the
token (`Token` has no printing `Debug`; every reply goes through `scrub`; the
recorder sees the handle and the question only); gate them with
`begin_dedicated` (`Guard::decide_dedicated`), never by opening `hcp/*` to
`vta_call`, which keeps refusing it; the client runs under its own identity
(`--hcp-client-*`), never the bridge's, because the agent client holds no ACL
entry (hcp.md §4.3); its transport is TSP > DIDComm from the VTA's DID document
by service `type` (`hcp::choose_leg`), `NoMatchingProtocol` rather than REST,
on one mediator session whose socket TSP rides — never a second `TspSession`
for the same DID — and notices are read off both legs; a held request is resubmitted on its own `threadId` with
its own payload, never before `retryAfter` — the next step read by
`vta_sdk::next_step::NextStep`, never a second parser; the bridge resubmits on
the model's demand, not through the SDK's waiting loop; a `hcp/grants/revoked` notice is
verified as the VTA's, purges the grant, and is acknowledged on every attempt.
Requests are `hcp/grants/request/0.2`: a persistent grant's token is renewed
(`hcp/grants/renew/0.1`, signed by the client key, no token presented) by
`hcp_query` once it has under a minute left, and a refused renewal ends the
handle — never retried, since every renewal refusal is final. The
context-plane tools take the task's payload without a token, refuse one that
names `accessToken`, and go through `HcpClient::under_grant`: the token added
there (renewed first as for a query), the payload checked against the pinned
schema before anything is sent, the answer scrubbed. Relinquishing ends the
handle. `hcp/entries/create` has no tool: the VTA admits the agent client (no
ACL entry) only for the tasks `is_context_client_task` lists, and create is not
one of them.
End to end over both transports against a real VTA and mediator:
`cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e` (`src/hcp_e2e.rs`).
Docs: `docs/02-vta/vta-mcp.md` §1.2.

## The payments tools

`payments_instruments`, `payments_budget`, `payments_pay`, `payments_status`
and `payments_cancel` wrap five `payments/*` tasks (`VtaMcp::payments_task`),
each gated under its own Type URI and refused `notServed` on a VTA without the
`payments` feature. They run as the bridge's identity, which needs the
additive `payment-*` capabilities. Rules: no tool takes an amount, a seller or
a card detail (the VTA reads the seller's request from `target`); none returns
a credential; `payments_pay` requires the caller's `reference` and never
invents one, since a new reference is a new payment; an answer with a
payment carries `guidance` (`payment_next`; the task's own `next` is left as sent), where an unknown state must read as
"ask again under the same reference", never as ended. The owner's tasks
(enrol, policy, mandates, suspend, delete) have no tool; they are reachable
through `vta_call`, under the guard's own row for each.
