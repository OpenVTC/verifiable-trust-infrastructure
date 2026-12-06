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
- **One-scan.** A site runs as a fresh `did:peer:2` (`ClientSecrets::mint_site`,
  over `vta_sdk::did_peer::mint_tsp_peer`) with one TSP service at the VTA's
  mediator, in memory only. `offer_by_code` connects first, then shows a code;
  nothing goes to the VTA until it fetches. A fetch is read only from this
  client's VTA, with a verifying `authentication` proof, inside the window
  (`one_scan::read_leg_b`); anything unprovable gets no answer. The request is
  handed over once — the offer is marked before the answer is sent — and a
  second fetch is not answered. A push's carried response must be the VTA's
  signed answer on a handed-over thread, not older than the hand-over
  (`one_scan::carried_response_holds`). **The grant is recorded before the
  acknowledgement goes** (`settle`, then `acknowledge_push`), so a lost
  acknowledgement never loses a grant; a re-push is acknowledged again and
  keeps the grant held. The wait is bounded (`MAX_PUSH_WAIT`) and sends
  nothing.
- **One-scan is not proven live.** The code cannot settle three things, and no
  test here does: the mediator accepting a TSP sign-in from a `did:peer`; the
  TSP layer accepting the VTA's relationship invite to a `did:peer`; and the
  VTA's TSP and proof resolvers handling `did:peer:2`. Say so wherever it is
  offered, until an end-to-end run against a real VTA and mediator covers it.
- `hcp/entries/create` is not offered: the VTA admits the agent client only for
  the tasks `is_context_client_task` lists, and create is not one of them.

## Tests

Unit tests run the client over a scripted wire (`src/client/tests.rs`). The
one-scan code and readers are tested in `src/one_scan/tests.rs`, against the
vendored vector `tests/fixtures/hcp-fetch.json` too — do not edit that file;
`tests/fixtures/README.md` says where it comes from. End to end over both
transports against a real VTA and mediator:
`cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e` (it does not cover
one-scan).
