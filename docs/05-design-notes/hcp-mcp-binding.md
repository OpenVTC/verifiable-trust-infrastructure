# Serving HCP's MCP Binding

Status: **decided 2026-12-07: route 1** (section 9). Routes 2 and 3 are parked, and
nothing here is built. It answers one question:
what would it take for a VTA to publish an HCP discovery document (HCP 19), which
HCP allows only under its HTTP or MCP binding, and is the MCP binding the right way
there?

References are to HCP 2.0-draft-3 at `loyalagents/hcp-spec@324c4ee`, the commit the
`hcp/*` suite is drift-checked against (trust-tasks-tf #1492), and to the suite's
questions in `specs/hcp/_shared/0.1/QUESTIONS.md`. Background: [hcp.md](hcp.md)
(the provider, §9 the OAuth sidecar), [hcp-plan.md](hcp-plan.md) (V2 status, V3
phases H4 and H5).

## 1. Summary

- **The VTA speaks HCP over Trust Tasks.** HCP has no identifier for that carriage,
  so the VTA may claim nothing in `conformsTo` (suite question 1) and cannot publish
  a valid discovery document (question 36). Everything else HCP asks of a provider
  is built and released.
- **An MCP binding would give it a place to publish one**, but not a claim that fits
  how the VTA is used today. HCP 18.3: a provider that accepts HCP Clients run by
  another operator **must** claim Provider Interop, which requires the HTTP Binding
  and the OAuth Interop Profile. The agent client the VTA serves today is run by
  the client team, not the VTA's operator. MCP alone qualifies only for the
  First-Party package (18.2), whose clients are all run by the provider's own
  operator (12.1).
- **So there are three routes**, and choosing between them is a decision for you
  (section 9):
  1. **Ask HCP for a Trust Task binding** (questions 1 and 37). If HCP defines an
     identifier for the carriage, the VTA claims it and publishes the document with
     no new protocol surface. Cheapest by far; depends on HCP's editors.
  2. **Agent Interop** (V3 H4 + H5): the OAuth sidecar, the HTTP Binding (dropped
     with A10 on 2026-12-01 and so reopened by this route) and MCP over Streamable
     HTTP. The only route to an honest claim for third-party agents built from our
     own code. Large: a new internet-facing service, OAuth, an external review.
  3. **First-Party over MCP**, for deployments whose agents are run by the VTA's own
     operator (for example an operator that ships its own assistant). Moderate:
     the MCP gateway of section 4 with first-party authorization. It gives a valid
     discovery document for those deployments only.
- **None of the routes unblocks the conformance run or the 20.2 test hook.** Both
  wait on HCP's conformance suite, which 20.1 still calls "to be published"
  (question 48). The First-Party claim follows the run.

## 2. What HCP's MCP Binding requires (§10)

- **Context plane only.** Six tools map the context operations:
  `hcp_queryContext`, `hcp_getEntry`, `hcp_createEntry`, `hcp_reviseEntry`,
  `hcp_withdrawEntry`, `hcp_reportSharing` (10.3). Governance (grants, audit,
  export, hard delete, confirmation, categories) is never on MCP (10.1): it goes
  through the HTTP Binding or the provider's own person-facing interface (18.4).
- **Transports.** stdio qualifies for First-Party only; Streamable HTTP is required
  for Agent Interop (10.1). MCP version 2026-07-28, no session state: every request
  carries its own authorization.
- **Identification.** `server/discover` carries `capabilities.extensions["example.hcp/hcp"]`
  naming the discovery document URL and repeating `conformsTo`; the document
  governs where they differ (10.2, 19.1).
- **Results.** `structuredContent` conforming to the tool's `outputSchema`, with the
  same JSON in a text block; completion-only success (5.6) for committed writes,
  with no MCP idempotency argument and no automatic retry of a write (10.3).
- **Errors (10.4).** Core errors as tool execution errors (`isError: true`,
  `{type, detail}`); over Streamable HTTP, missing or bad authorization is HTTP 401,
  and a denial that follows from the request alone is HTTP 403 with
  `WWW-Authenticate: … error="insufficient_scope"`; a denial that depends on what is
  stored is always a tool error carrying `scope-denied`, never a challenge.
- **Who holds the grant (10.5).** The MCP host or its HCP integration, never the
  model; the token never enters the model's context or a tool result. A local stdio
  bridge to a remote provider is an HCP Client in its own right.
- **Authorization over Streamable HTTP (13.5).** The MCP server is an OAuth resource
  server; the Authorization Service is the OAuth authorization server; the provider
  publishes RFC 9728 Protected Resource Metadata, and the discovery document points
  at it. 13.6's security baseline applies (PKCE everywhere, exact redirect match,
  audience-restricted tokens, status checked on every request).

## 3. What exists today, and what it is not

- **`vta-mcp` is an HCP Client, not a provider.** Its HCP tools (#2957) hold a grant
  on the agent's behalf and keep the token out of the model's context, exactly
  10.5's "local stdio bridge … is an HCP Client in its own right". It must not
  become the provider's MCP endpoint: that would put the provider and one of its
  clients in one process with one guard, and would break `vta-mcp`'s rule that
  `--listen` is loopback-only behind a bearer token
  (`vti-mcp-common/CLAUDE.md`, "listen").
- **The VTA's only client surface is Trust Tasks** (workspace `CLAUDE.md`). A
  foreign-protocol interface is allowed only as a declared exception
  (`REST_EXCEPTIONS`), as OAuth and WebAuthn ceremonies are. An MCP endpoint is
  exactly such an interface, and it should not live in the VTA process at all:
  [hcp.md](hcp.md) §9 already keeps OAuth out of the VTA in a sidecar, and the same
  reasoning (attack surface, enclave memory, a mature library replacing ours)
  applies to MCP.

## 4. Where it would run: an HCP gateway

A new deployable, `vta-hcp-gateway` (name open), beside the VTA and the OAuth
sidecar, off by default:

```text
  MCP host ──Streamable HTTP + OAuth bearer──▶ vta-hcp-gateway ──TSP/DIDComm──▶ VTA
                                                  │  (resource server)            (provider; unchanged
  MCP host ──OAuth (PKCE, PAR, RAR)──▶ OAuth sidecar (H4, authorization server)    authorization model)
```

- **It translates, it does not decide.** Each MCP tool call becomes the matching
  `hcp/*` Trust Task (query/get/create/revise/withdraw/shares-report at their current
  versions), sent to the VTA over TSP > DIDComm as the gateway's own VID. The VTA
  stays the only place grants are checked (13.6: "the provider checks the grant's
  current status on every request").
- **It serves the discovery document** at an HTTPS URL and names it in its
  `server/discover` extension (19.1), and serves RFC 9728 metadata when OAuth is in
  play (13.5).
- **Under Nitro** it runs on the parent instance, like the sidecar, never in the
  enclave.

### 4.1 How authorization maps onto what the VTA already has

The VTA binds every HCP token to the VID that presents it (suite questions 22 and
53: a request proof on every token-carrying request). An MCP host has no VID; it
presents an OAuth bearer token. Two designs, a decision (section 9, D3):

- **(a) The gateway is a trusted relay.** The VTA learns a new caller class: the
  enrolled gateway VID may present a grant's token on behalf of an OAuth client the
  sidecar authenticated, naming that client. The token binding then holds between
  the grant and the OAuth client id, not a VID. Small change to `verify_grant`;
  widens trust in the gateway, which must be audited as a party.
- **(b) The OAuth token is the grant token.** The sidecar issues, as the OAuth access
  token, a VTA grant token for a grant the person approved in Keyring through the
  existing hold (`hcp/grants/request` → `task-consent/request`), and the gateway
  forwards it unchanged with its own proof. The binding rule changes to "the
  gateway VID, for a grant whose client is an OAuth client". Keeps one grant model;
  more coupling between sidecar and VTA.

Either way: the approval is still the person's act in Keyring (6.1.6), revocation
still ends access on the next request, the token never reaches the model (10.5), and
the Management Client keeps governance over Trust Tasks (MCP carries none, 10.1).

### 4.2 The discovery document the VTA would publish

| Member | Value |
|---|---|
| `hcp_version` | `2.0` |
| `provider` | the gateway's base URL |
| `provider_operator` | the VTA's operator (the person, or the hosting operator: question below) |
| `conformsTo` | Core, General Context, MCP Binding, and either First-Party Authorization (route 3) or HTTP Binding + OAuth Interop (route 2) |
| `bindings` | `["mcp"]` (route 3) or `["http", "mcp"]` (route 2) |
| `mcp_endpoint` | the gateway's MCP endpoint |
| `protected_resource_metadata` | route 2 only |
| `jwks_uri` | the keys signing `hcp/grants/revoked` notices: the VTA's own, derived from its DID document |
| `supported_categories`, `category_registry` | what the VTA holds (question 58 covers the declaration) |
| `accepts_entry_schemas` | entry 2.0 |
| `minimization_method` | `lexical` |
| `audit_durability` | `{ "default": "synchronous" }` |
| `audit_integrity` | `signed-checkpoints` (#3001) |
| `storage_encryption` | `server` |

**Binding it to the VTA's VID.** Every `hcp/*` specification's Parties rule wants
the discovery document bound to the provider VID. HCP's document has no member for a
VID. Proposal: the VTA's DID document advertises the discovery URL as a service
(type `HCPDiscovery`), and the gateway's document carries the VTA DID in an
extension member; a client trusts the document only when both agree. Whether HCP
admits that member is a question for its editors.

## 5. What it unblocks, and what it does not

| Item | Route 1 (Trust Task binding) | Route 2 (Agent Interop) | Route 3 (First-Party MCP) |
|---|---|---|---|
| Discovery document (19) | Yes | Yes | Yes, for first-party deployments |
| An honest `conformsTo` for today's third-party agent | Yes, if HCP says so | Yes | **No** (18.3) |
| Any MCP host without the plugin | No | Yes | First-party agents only |
| 20.2 test hook | No: needs the suite | No | No |
| Conformance run | No: needs the suite | No | No |
| First-Party claim | Follows the run | n/a (Provider Interop) | Follows the run |

## 6. Cost (rough)

- **Route 1:** a suite PR making the questions concrete, plus a small VTA change to
  publish the document once HCP answers. Days, after HCP's answer.
- **Route 3:** the gateway (MCP server over Streamable HTTP or stdio, six tools,
  error mapping, discovery and `server/discover`), first-party authorization, the
  VTA's relay or token change (4.1), deployment wiring, tests including an MCP host
  end to end. A few weeks.
- **Route 2:** route 3 plus H4: the OAuth sidecar (authorize with PKCE, PAR and RAR,
  token, metadata, registration, device flow, RFC 7009), the HTTP Binding (9.x,
  previously dropped), Provider Interop's governance endpoints, and an external
  security review. Months.

## 7. Security considerations

- **New internet-facing surface.** The gateway is the VTA's first network endpoint
  for strangers that is not a Trust Task. Rate limits per source and per OAuth
  client, request bounds before parsing, no unauthenticated tool calls.
- **The token stays out of models** (10.5): the gateway never echoes a token; tool
  results are scrubbed as `vta-mcp`'s are (#2957).
- **No authority in the gateway.** It cannot grant, widen or skip a check; a
  compromised gateway can act only within grants it is presented with (design 4.1
  (b)) or, under (a), for clients the sidecar authenticated. That difference is the
  main input to D3.
- **Governance stays off MCP** (10.1): Keyring keeps it over Trust Tasks, and the
  gateway refuses any non-context tool.
- **Enumeration:** stored-state denials are tool errors carrying `scope-denied`,
  never 403 challenges (10.4), so the gateway never reveals that an entry exists.
- **Enclave:** gateway and sidecar outside, VTA inside; nothing secret crosses
  except the grant token under 4.1 (b).

## 8. Open questions

For the client team:
- Do they need any MCP host to reach a VTA without their plugin (route 2/3), or is
  the plugin plus Trust Tasks enough?
- Who is the Provider Operator for a personal VTA: the person, or the hosting
  operator (the Farm)? It decides whether any of their agents can be first-party.

For HCP's editors (alongside suite questions 1, 36, 37 and 48):
- Will HCP define a binding identifier for a Trust Task carriage (questions 1/37)?
- May a discovery document carry a member binding it to a provider VID?
- When will the conformance suite and the 20.2 hook be published (question 48)?

## 9. Decisions

- **D1. Which route. Decided 2026-12-07: route 1.** VTI asks HCP for a Trust Task
  carriage. The questions went to HCP's editors as hcp-spec #53. The editors moved
  the carriage identifier and DID-based discovery to hcp-spec #81 (milestone
  Draft 5). Draft 4 states that a carriage outside the two bindings claims no
  identifier and that Core applies in full. VTI will offer the informative Trust
  Task mapping for hcp-spec #74 by 18 Dec, so it can go into Draft 4. Routes 2
  and 3 are parked; they are reopened only if HCP declines or the client team asks
  for MCP access without the plugin.

D2–D4 below apply only to routes 2 and 3, so they do not arise while those routes
are parked. They are kept for the record.

- **D2. Revisit the HTTP Binding?** Route 2 reopens what A10 dropped. Only if a
  third-party OAuth client is a real requirement.
- **D3. Gateway authorization model** (4.1 (a) relay vs (b) token pass-through), if
  route 2 or 3 goes ahead. Recommended: (b), which keeps one grant model and gives
  the gateway no authority of its own.
- **D4. Deployable.** A separate `vta-hcp-gateway` (recommended), never `vta-mcp` and
  never inside the VTA.

## 10. Phased plan (if route 2 or 3 is reopened)

1. **G0:** this note agreed; D2–D4 decided; the suite questions raised.
2. **G1:** the gateway skeleton over stdio, first-party, the six tools against the
   VTA over TSP, discovery document and `server/discover` extension (route 3, lab only).
3. **G2:** Streamable HTTP, rate limits, the 4.1 authorization change in the VTA,
   an end-to-end test with a real MCP host.
4. **G3 (route 2):** H4's OAuth sidecar and the HTTP Binding; RFC 9728 metadata;
   external security review; the Agent Interop claim.
5. **G4:** the conformance run, once HCP publishes the suite.
