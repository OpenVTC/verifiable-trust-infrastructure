# CLAUDE.md — vta-hcp-client

Crate guidance. The workspace `CLAUDE.md` applies too.

## What this crate is

The Human Context Protocol **Context Client** — the other end of `vta-hcp`. It
asks the person's VTA for a grant, holds the access token, and reads and writes
the person's context under it through grant handles. Published: `vta-mcp`'s
`hcp_*` tools are its tool side, and hosts outside the workspace (the
`vta-agent-memory` Claude Code plugin) depend on it instead of keeping a copy.
Design: `docs/05-design-notes/hcp.md` (§4.2, §4.3, §5.2, §8, §9.4).

## Rules

- **The token never leaves.** `Token` has no printing `Debug` and is zeroed on
  drop; every answer goes through `scrub` with the token it presented; no
  `HcpEvent`, `HcpError`, `GrantStatus` or `GrantInfo` has a field a token could
  ride in — keep it that way when adding one. The only documents carrying it
  are the requests under a grant this crate signs; a request naming its own
  `accessToken` is refused before anything is sent.
- **Transport is the SDK's.** One `vta_sdk::didcomm_session::DIDCommSession`,
  the leg chosen from the VTA's DID document by service `type` (`choose_leg`,
  over `vta_sdk::protocol::matching::select_protocol`): TSP > DIDComm,
  `NoMatchingProtocol` rather than REST, where `hcp/*` is refused. TSP rides
  the session's one socket — never a second `TspSession` for the client's DID —
  and notices are read off both legs. Reconnection is the session's. A host
  never supplies a wire to a real client; `HcpClient::with_wire` exists only
  under `test-support`.
- **One retry owner, and it is not here.** A transport failure is
  `HcpError::NoAnswer`, returned, never resent: a hand-rolled resend cannot hold
  an idempotency key and turns one operation into two. Resubmitting a held
  request is not a retry — it answers a reply that arrived — and happens on the
  request's own `threadId` with its own payload, never before `retryAfter`, read
  by `vta_sdk::next_step::NextStep` (never a second parser). Do not add a loop
  around `send`.
- **Its own identity.** The client holds no ACL entry (hcp.md §4.3); it never
  runs as a host's VTA identity. Kept in a session store it lives under
  `session_key(vta_did)` = `hcp:<vta_did>`; a stored session for another VTA,
  or one that is not an Ed25519 `did:key`, is refused, never replaced.
- **Notices.** `hcp/grants/revoked` is verified as the VTA's own, applied once
  per `noticeId` (`NoticeLog`), acknowledged on every attempt, and reported to
  the observer *after* the acknowledgement, so a host that stops on it never
  cuts the acknowledgement off.
- **Renewal.** A persistent grant's token is renewed (`hcp/grants/renew`,
  signed, no token) when under a minute is left; a refused renewal ends the
  handle and is never retried.
- **Wording belongs to the host.** Errors and statuses are typed; a host words
  them for its own audience (`vta-mcp/src/hcp.rs` maps them to tool errors with
  a `next` step). Do not put tool names or model instructions here.
- `hcp/entries/create` is not offered: the VTA admits the agent client only for
  the tasks `is_context_client_task` lists, and create is not one of them.

## Tests

Unit tests run the client over a scripted wire (`src/client/tests.rs`). End to
end over both transports against a real VTA and mediator:
`cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e`.
