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
  signed, no token) when under a minute is left. Only a final refusal
  (`Refusal::is_final`) ends the handle; the check of a restored grant follows
  the same rule. Any other is
  `HcpError::PutOff`: the handle and its record stay, nothing is served, and
  the VTA is not asked before `retryAfter` (an hour at most) or a wait that
  doubles from 1 second to 5 minutes. The client never asks again by itself.
  The developer kit's `packages/hcp` has the same rule: change both.
  A held request asked again has the opposite default
  (`Refusal::keeps_a_held_request`): it stays held, with the same waits, only
  when the VTA could not answer (`unavailable`, `internalError`,
  `indeterminate`) or marks the refusal `retryable: true`. Anything else ends
  it, so a request that can never succeed does not look open for good.
- **Wording belongs to the host.** Errors and statuses are typed; a host words
  them for its own audience (`vta-mcp/src/hcp.rs` maps them to tool errors with
  a `next` step). Do not put tool names or model instructions here.
- **One-scan.** A site runs as a fresh `did:peer:2` (`ClientSecrets::mint_site`,
  over `vta_sdk::did_peer::mint_tsp_peer`) with one TSP service at the VTA's
  mediator, in memory only. `offer_by_code` connects first, then shows a code;
  nothing goes to the VTA until it fetches. A fetch is read only from this
  client's VTA, with a verifying `authentication` proof, inside the window
  (`one_scan::read_leg_b`); anything unprovable gets no answer — a push too
  (`one_scan::read_push`): the site signs nothing for an unproven sender. The
  request goes on the offer's one thread; while the code is valid a re-fetch
  is answered again on it (an answer may have been lost), and after that a
  fetch is not answered. The offer is marked handed over before the answer
  is sent and stays so if the send fails. A push's carried response must be
  the VTA's signed answer on a handed-over thread, not older than the first
  hand-over (`one_scan::carried_response_holds`); it is taken out of the
  push, never copied, and a token not taken is zeroed. **The grant is
  recorded before the acknowledgement goes** (`settle`, then
  `acknowledge_push`), so a lost acknowledgement never loses a grant; a
  re-push is acknowledged again and keeps the grant held. Offers end on time
  (`prune_offers`): unfetched at the code's expiry (`CodeExpired`), handed
  over with no push within `HANDED_OVER_LIFETIME` (`NoPush`). The wait is
  bounded (`MAX_PUSH_WAIT`) and sends nothing.
- **Open one-scan (R4, `open_scan`).** The code is made before the VTA is
  known, on the site's own mediator; the offer binds to the first fetch that
  passes `read_leg_b` with the VTA taken from the document's `issuer` (proof
  verifies as it), the code's `requestId` alone, VTI-LNK-060 on the DID text
  before any resolution and on the document, mediators and endpoints
  (`check_vta_hosts`) before the site sends. A failing fetch does not count as
  the first. After binding the offer *is* an `HcpClient` for that VTA
  (`HcpClient::with_open_wire`): other senders' fetches and pushes are ignored.
  `OpenOffer::confirmed` gives the client only after `confirm`. Do not hand the
  client out earlier.
  The host passes `OpenHost` (observer, notice log, grant-store builder called
  once the VTA is known); without a store a restart loses the grant.
- **Connect scan.** A site that knows no VTA (`connect_scan`): the code is
  `ConnectScan::vta_ask_link` (a `did:peer` of the site, a lower-case v4 UUID as
  request id and thread, the grant client's `did:key`); the VTA's answer is the
  signed task `hcp/grants/vta-answer/0.1` read by `ConnectScan::accept`, in this
  order: the task, the recipient, exactly `{ requestId }`, the window, the
  issuer's DID against the host rules **on its text, before it is resolved**,
  the `authentication` proof as the issuer, then the VTA's document, transport,
  mediators and endpoints against the host rules (`host_rules`). The first answer
  that passes wins under the scan's lock; every other, and every later one, is
  ignored with no reply and changes nothing, and one that fails does not count as
  the first. A decline sends nothing, so the wait ends at expiry. The request
  goes only through `request_access_via`, which refuses a client that is not the
  grant client of the code for the VTA that answered, on `urn:uuid:<request id>`.
  The match number is a wallet convention (`match_number`); nothing here checks
  a typed number. The task is pinned in `vti-specs-hcp`, and `uris::VTA_ANSWER` comes from
  its generated type: it is not in `vta_sdk::trust_tasks`, whose tasks a VTA
  serves or sends itself. `MediatorInbox`
  is not proven against a live mediator. Vectors:
  `tests/vectors/connect-scan.json`, for other bindings too.
- **One-scan is not proven live.** The code cannot settle three things, and no
  test here does: the mediator accepting a TSP sign-in from a `did:peer`; the
  TSP layer accepting the VTA's relationship invite to a `did:peer`; and the
  VTA's TSP and proof resolvers handling `did:peer:2`. Say so wherever it is
  offered, until an end-to-end run against a real VTA and mediator covers it.
- **Create is keyed.** `create_entry` (`hcp/entries/create/0.2`) takes the idempotency key as an argument and sends it as
  the document's top-level, signed `idempotencyKey`; a key the VTA would ignore (blank, over 255) or one inside the
  request is refused before sending. The client never resends: a caller with no answer asks again with the same key and
  request. It does not pre-check the grant's `write` action: the VTA decides (`permissionDenied`).

## Tests

Unit tests run the client over a scripted wire (`src/client/tests.rs`). The
one-scan code and readers are tested in `src/one_scan/tests.rs`, against the
vendored vector `tests/fixtures/hcp-fetch.json` too — do not edit that file;
`tests/fixtures/README.md` says where it comes from. End to end over both
transports against a real VTA and mediator:
`cargo test -p vta-mcp --features hcp-e2e -- hcp_e2e` (it covers create, not
one-scan).
