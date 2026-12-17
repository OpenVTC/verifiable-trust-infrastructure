# A developer kit for native HCP and wallet sign-in

Status: **proposal for review, not a plan.** Nothing is built. **Most of the code it describes would live in a new
repository that does not exist yet** (proposed: `vta-developer-kit` under `OpenVTC`, Apache-2.0), and this note asks the
maintainers to create it (§5, G1). This repository would take only the Rust client gaps (§3.9) and, under its own
proposal, the OIDC provider ([draft pull request #3389][oidc]). This note and its plan move to the new repository once
it exists.
Companion to: [`native-hcp-developer-plan.md`](native-hcp-developer-plan.md) (the steps).
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-17.

[oidc]: https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3389

## 0. Summary

A person on a website or app presses one button, scans one code with their phone, and decides there what that app may
read about them. The app fills in from what they approved, keeps that approval over a server restart until it expires (24
hours at most; a connection the person chooses to keep comes in P2), and stops when they revoke. They can also sign in to it with their wallet. A developer gets this from a library in their own language,
starting with TypeScript and Rust, without learning the protocol.

- **The native path is the product.** The `hcp/*` and `auth/oob` Trust Task flows are first class. Older protocols are
  optional modules on top, and the core never depends on them.
- **One SDK interface**, named after HCP's operations and not after REST.
- **Server-side libraries hold the application's own keys and tokens.** The one exception is the throwaway key `auth/oob` has the browser
  make for one sign-in (§3.4).
- **The person's phone names the app** they are answering, as far as it can be checked (§3.8 says where it cannot yet).
- **It starts from what is published**: the Trust Task, TSP and DIDComm packages for TypeScript, and a public HCP over
  Trust Tasks example (§2).

```mermaid
flowchart LR
    APP["Any application"] --> TS["TypeScript library (kit)"]
    APP --> RS["Rust: vta-hcp-client, vti-oob-server"]
    APP -. "plain local API" .-> CS["Connect service (optional module)"]
    APP -. "OpenID Connect" .-> OIDC["OIDC provider (#3389)"]
    CS --> RS
    OIDC --> RS
    TS -- "HCP: Trust Tasks" --> VTA["Person's VTA"]
    RS -- "HCP: Trust Tasks" --> VTA
    VTA -- "consent" --> K["Wallet"]
    K -- "sign-in: auth/oob over HTTPS" --> TS
    K -- "sign-in: auth/oob over HTTPS" --> RS
```

*Read it as: modules point at the core and nothing in the core points at a module. HCP goes from the application to the
VTA over TSP or DIDComm. Sign-in goes from the wallet to the application's service over HTTPS; the service never calls
the VTA for it.*

## 1. Scope

**In scope.** An SDK interface and contract tests; native libraries in TypeScript and Rust for the HCP Context Client and
for the service side of wallet sign-in, with the small browser half sign-in needs; a connect service for languages with
no library yet; a Python client once a Python Trust Tasks library exists (the VTI team plans one, with DIDComm and TSP
bindings; timing to follow); demo applications; the gaps in `vta-hcp-client`; the wallet changes these need (§3.10, in Keyring's
repository).

**Not in scope.** In P0 and P1, any change to what a VTA enforces or to HCP Provider behaviour (a checked app name, R5,
would be one and needs its own proposal); an HCP HTTP Binding or OAuth module
until something needs it; a hosted service; libraries that hold grant keys or tokens in a browser or phone app; the
`hcp/*` tools over MCP, which `vta-mcp` already carries; the OIDC provider's design, which is #3389's.

**Not claimed.** HCP conformance, because HCP defines no Trust Task binding (§4). End-to-end protection past a module
(§3.6). A checked application name on an HCP connection before P2 (§3.8).

**Who it is for.** A developer adding context or sign-in to an application; a visitor using that application with a
wallet; an operator running the application's server.

| Tier | What works at its end |
|---|---|
| P0 | A TypeScript app connects a visitor from one code, reads what they approved, keeps the temporary grant over a restart until it expires, and stops on revoke |
| P1 | Apps also sign a visitor in, including an app the wallet has not met, in TypeScript and Rust; the Rust client gaps R1 to R3 |
| P2 | A connection the person chooses to keep, one scan with no number, a checked app name, a Python client on the VTI team's planned Trust Tasks library; the connect service |

## 2. How it works today (read on 2026-12-17)

This repository at `main` `27fd872f4`; the VTI specification at `trustoverip/dtgwg-vti-spec` `b72a2f2`; Keyring at
`OpenVTC/openvti-keyring` `154b29f`.

- **Releases.** HCP is not in the current named release, Fig ([`RELEASES.md`](../../RELEASES.md)): `release/fig` has no
  `vta-hcp` crates and no `hcp` feature. The kit builds on `main` until Ginkgo.
- **Rust HCP client.** [`vta-hcp-client`](../../vta-hcp-client/README.md) 0.9.0 asks for a grant and reads and writes
  under it over one mediator session, TSP else DIDComm, handing the caller a handle and never the token. It renews a
  persistent grant, has no create operation, and keeps grants in memory only (`src/client.rs:248`); its client identity
  can already be kept in a `vta-sdk` `SessionStore` (`src/config.rs:116-165`). Its one-scan start (`offer_by_code`,
  `wait_for_pushed_grant`) is TSP only and needs the VTA's DID before the code is made. It is not yet proven against a live VTA
  and mediator. It does not answer the "which
  VTA?" code that lets a site start knowing no VTA.
- **VTA.** It serves `hcp/*` behind the non-default cargo feature `hcp`, and refuses `hcp/*` over REST
  ([`hcp.md`](hcp.md)). A grant is temporary by default (4 hours, 24 at most). A persistent one is a separate election by
  the person (`hcp/grants/elect`), is renewed by `hcp/grants/renew` with no token, and lapses past the renewal horizon.
- **Wallet, grants.** Keyring approves temporary grants only: it declines any other
  ([`approveFlow.ts`](https://github.com/OpenVTC/openvti-keyring/blob/154b29f151e2cf908457c39911ac13b8cf99663e/packages/core/src/modules/connected-agents/hcp/approveFlow.ts#L15), item 7), and its "keep it connected" act is a stub that
  sends nothing ([`keepConnected.ts`](https://github.com/OpenVTC/openvti-keyring/blob/154b29f151e2cf908457c39911ac13b8cf99663e/packages/core/src/modules/connected-agents/hcp/keepConnected.ts#L47)).
- **Wallet, connect.** It answers the "which VTA?" code ([`vtaAsk.ts`](https://github.com/OpenVTC/openvti-keyring/blob/154b29f151e2cf908457c39911ac13b8cf99663e/packages/core/src/modules/trust-tasks/module/vtaAsk.ts#L212)) and goes on to
  the connect link and match number. It does not send `hcp/grants/fetch-request`.
- **Sign-in.** [`vti-oob-server`](../../vti-oob-server/README.md) implements the service side of `auth/oob/*` with a
  host trait, `OobHost`. The browser makes a key, signs `request` and `redeem` with it, and `request` is accepted only
  from the service's own origin. It serves `request` 0.2, `claim` 0.2, `prove` 0.3, `respond` 0.3 (with `grant` 0.3),
  `redeem` 0.2, `identify` 0.1 and `cancel` 0.1; newer revisions are pinned (`request` and `claim` 0.3, `identify` 0.2,
  `respond`, `grant` and `redeem` 0.4, `prove` 0.5; `vti-specs-core/trust-tasks.toml:17-24`).
- **Wallet, sign-in.** Keyring signs in to a community it has joined, to a VTA Farm it claimed an agent from, and to a
  service for which a linked agent's vault holds a `did-self-issued` entry it did not make itself
  ([`signInSteps.ts`](https://github.com/OpenVTC/openvti-keyring/blob/154b29f151e2cf908457c39911ac13b8cf99663e/packages/core/src/modules/trust-tasks/module/signInSteps.ts#L420), `community`, `findIdentities`). Anything else is refused
  before any network use ([`oobSignIn.ts`](https://github.com/OpenVTC/openvti-keyring/blob/154b29f151e2cf908457c39911ac13b8cf99663e/packages/core/src/modules/trust-tasks/module/oobSignIn.ts#L549)).
- **Wallet rules for sign-in** (`spec/07a-links.md`). Before any network use a wallet shows who the code claims to be,
  marked unverified, as domain and path, and waits (VTI-LNK-050). It acts only for a service in its own records, and
  sends nothing to another until the person has added it (VTI-LNK-101). The verified DID document must list a
  `SignInPortal` (VTI-LNK-102). Host rules apply to every host it contacts (VTI-LNK-060).
- **Published TypeScript pieces** (all Apache-2.0): `@openvtc/trust-tasks` 0.32.1, `@openvtc/trust-tasks-proof` 0.2.11,
  `@openvtc/trust-tasks-tsp` 0.3.3 (on `@openvtc/vti-tsp-js`), `@openvtc/vti-didcomm-js` 0.18.0, and `@openvtc/rp-sdk`
  0.4.0, which has browser and server helpers for wallet sign-in at `auth/oob` 0.1.
- **A worked example.**
  [`dtgwg-trust-tasks-tf/examples/hcp-demo-ts`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/tree/221112ab/examples/hcp-demo-ts)
  runs HCP (2.0-draft-3) as Trust Tasks over TSP between a toy provider, a Context Client and a Management Client in one
  process, with no network: discovery, a held grant request, query, revoke and notice, decline and expiry.
- **Demo sites.** The school demo sites in the proposer's public `bmiller59/openvti-starter` (`e44e374`) run one agent
  plugin process per visit, from a fork build: a "which VTA?" code, a four-digit number, approval, read, revoke.

## 3. Design

### 3.1 The native rule

1. `hcp/*` and `auth/oob` Trust Task flows are the product.
2. The **core** is the SDK interface and its native implementations. It never imports, calls or configures a module.
3. A **module** is legacy support: the HCP HTTP Binding and OAuth, a plain local API, OpenID Connect.
4. A new feature arrives in the core first. A module may expose it later, or never.
5. Native tests pass with every module deleted.
6. Each module says, in its README and discovery answer, where end-to-end proof stops.
7. A module never substitutes for a native library. A supported language is one that has a native library.
8. All of the kit's native work is built before its modules. The one exception is native work that waits on an upstream
   library (the Python client), which does not hold the connect service back.

### 3.2 The SDK interface

A written specification in the kit, a binding per language, and language-neutral contract tests.

| Interface operation | HCP operation | Trust Task | `vta-hcp-client` today |
|---|---|---|---|
| `requestAccess`, returns a connection | grant request | `hcp/grants/request` | `request_access_on` |
| `waitForGrant` | grant decision | resubmission on the thread | `wait_for_grant` |
| `query` | Query | `hcp/entries/query` | `query` |
| `getEntry` | Get entry | `hcp/entries/get` | `get_entry` |
| `createEntry` | Create | `hcp/entries/create` | missing |
| `reviseEntry` | Revise | `hcp/entries/revise` | `revise_entry` |
| `withdrawEntry` | Withdraw | `hcp/entries/withdraw` | `withdraw_entry` |
| `readGrant` | Read own grant | `hcp/grants/read-own` | `read_grant` |
| `relinquish` | Relinquish own grant | `hcp/grants/relinquish` | `relinquish` |
| `reportSharing` | Report onward sharing | `hcp/shares/report` | `report_share` |
| `onEvent` | revocation, renewal, directive, expiry | `hcp/grants/revoked`; the client's `hcp/grants/renew`; directives arrive with query, get and read-own; expiry is local | `HcpObserver` |
| `connections` | local | none | `grants` |
| `confirm` | local: the visitor confirms what arrived | none | missing |

- **A new connection is unconfirmed.** The application MUST show the visitor what arrived and have them confirm it before
  it uses or stores it (§3.3). Until `confirm`, reads are for display only, and writes and `reportSharing` fail.
  A contract test holds this.
- A handle is opaque. No operation returns, logs or puts in an error an access token.
- Grants are temporary until P2; renewal, for a persistent grant, is internal and the caller sees an event.
- Errors are HCP's Core codes, plus `not-supported`, `unreachable`, `declined`, `expired`, `revoked`, `not-connected`.
- Governance operations are not in the interface; they belong to the person's Management Client.

A connection goes: code shown, VTA known, pending, granted, ended. It ends on a "no", a decline, expiry, revocation or
relinquishment. A wrong number denies the request, so the application sees it as not connected.

Sign-in is not an HCP operation, and has two halves (§3.4).

### 3.3 The connect scan

A site starts knowing no VTA.

1. The client mints a `did:key` (the grant client), a request id (a lower-case v4 UUID) and a `did:peer` on the site's
   mediator for the answer.
2. The site shows a trigger link: flow type `https://link.trustoverip.org/vti/flow/vta-ask` 0.1, the `did:peer` as
   sender, the request id as `_id`, `_exp` at most 10 minutes ahead, `_label`, `_c=site`, `_agent` the `did:key`.
3. The wallet asks the person, then sends `{ id, vtaDid, decision }`, as DIDComm message type
   `keyring/hcp/vta-answer/1.0`, to the `did:peer`. The client applies the host rules (VTI-LNK-060) to the answered VTA
   DID and to its mediator before it contacts either.
4. The client sends `hcp/grants/request` on thread `urn:uuid:<request id>`.
5. The site shows a match number: the first 4 bytes of `SHA-256(UTF-8(threadId) || 0x00 || UTF-8(clientVid))` as an
   unsigned big-endian integer, modulo 10000, written as 4 digits with leading zeros. The person types it in the wallet
   and approves.

**None of this is in a specification, and P0 departs from one requirement.** VTI-LNK-046 says a new flow is added to the
links specification's registry. The `vta-ask` flow and the connect flow the wallet goes on to
(`https://link.trustoverip.org/vti/flow/hcp-connect/0.1`) are not registered; the answer's message type and the match
number are Keyring's own conventions. The resolution is G3 (§5); until then the departure belongs in the
specification's divergence register (Appendix F).
**Assumption:** the TypeScript library uses them as they are in P0 and moves when G3 is answered. A flow URI on a host
the kit controls, which VTI-LNK-040's absolute `_type` form allows, was not chosen: the kit has no such host, and Keyring would have to change to accept it.
Fallback: the visitor gives the site their VTA's address by hand, which has no code and no number.

The client takes the first answer and ignores the rest. The same phone scanning twice is told the code was already
answered. A second phone is not told: its answer is ignored and it ends at the number or at expiry.

**Keeping a connection (P2).** The client asks with `grantType: persistent`; the VTA holds the approval until the
person elects (`hcp/grants/elect`, [`hcp.md`](hcp.md)), and the wallet asks them then. It needs the wallet to stop
declining such requests and to send the election (§3.10).

**One scan (P2).** The site shows one `hcp-fetch` code, the wallet sends `hcp/grants/fetch-request/0.2`, the VTA
fetches the site's signed request and pushes the grant after approval. There is no number. Because the VTA contacts the
site before approval, the wallet asks "tell this site your VTA's address?" before sending, as it does today.

### 3.4 Sign-in

The application is the `auth/oob` service: a `did:webvh` whose document lists `TrustTaskHTTPS` and `SignInPortal`. It has
two halves:

- **Browser half** (small, no dependencies): makes the throwaway key, signs `request` and `redeem`, shows the code and
  the two-digit number, and asks the person to confirm the identity that signed in.
- **Server half**: the `OobHost` (Rust, on `vti-oob-server`) or its TypeScript equivalent. It receives the persona DID
  that approved, once.

**Binding rule.** The server binds each sign-in request to the browser that started it and gives the session only to
a `redeem` from that browser, so a sign-in started in one browser cannot set a session in another.

- `vti-oob-server` hands a host no inbound cookie, so the Rust server uses the mechanism of #3389 §3.2 rule 3 (the
  host's own door reads the cookie, and the library's `audit` hook records the binding). Fallback: a `vti-oob-server`
  change that passes inbound cookies to the host.
- The cookie is `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`. A fresh session id is issued at `redeem`; an id the
  browser brought is never reused.
- The browser key is a non-extractable WebCrypto key.

**Recommendation:** bring `@openvtc/rp-sdk` up to the served `auth/oob` versions and depend on it, for both halves in
TypeScript. Fallback: the kit implements its own.

### 3.5 Keeping grants across restarts

The grant store is the existing `vta-sdk` `SessionStore`, not a new one: it already picks a backend (OS keyring, Azure
Key Vault, a file only by explicit choice, or refusal) and `ClientSecrets` already keeps the client identity in it. It
is extended with a grant record per handle: VTA DID, thread id, grant id, the grant as answered without its token,
whether it is confirmed, the token and its end. TypeScript follows the same rules.

- **Surviving a restart** means: a temporary grant is used again after the restart until it expires (24 hours at most).
  Then the person connects again.
- **Secret-store backends** (keyring, Azure) protect the record themselves.
- **The plaintext file backend** takes a grant record only with a seal key the operator supplies: the client's key and the
  token are sealed with AES-256-GCM (the workspace's `aes-gcm`, as `vti-common/src/store/encryption.rs` uses it), with the
  record's key as associated data. With no seal key no grant is written, and after a restart the person connects again.
  Keeping an identity alone (`ClientSecrets::store`) is unchanged.
- A persistent grant (P2) stores no token: the client's key renews it. It lapses past the renewal horizon.
- The record is written before a grant is reported as granted. After a restart each grant is read (`read-own`) before it
  is served from; a revocation that arrived meanwhile ends the handle. A record that cannot be read ends its handle.

### 3.6 Modules

**Whose keys a service holds.** An optional service holds only its own: the connect service its client identities, grant
handles and tokens; the OIDC provider its service identity and token-signing keys. **A person's keys stay in their
VTA.**

**Connect service** (in the kit, Rust). For a language with no native library yet, and the fallback for Python until the
Python client exists. A process beside the application that
holds them and offers the interface as JSON over a Unix socket or loopback, one
`POST /v1/<operation>` each. Callers authenticate with a configured secret; the application's name comes from its
configuration. It serves loopback only and needs a bearer secret, as `--listen` does in `vti-mcp-common`
(`vti-mcp-common/src/listen.rs:153,192`). **Proof stops at the service**: the application trusts it.

**OIDC provider** ([#3389][oidc]). For software that only speaks OpenID Connect. That proposal is the authority and is
not repeated here. What connects the two:

- **First sign-in.** The provider is a service the person has not met. Its G3 asks whether adding it on a consent screen
  meets VTI-LNK-101; §3.7 is that screen. Until then a linked agent needs a vault entry for it made by hand (§3.7).
- **Admission.** The provider admits only DIDs on an allow list, so a person given a new identity must be able to send it
  to the operator first (§3.7).
- **The app behind it.** The wallet's approval names the provider, not the app. That proposal lists the specification
  changes that would name the app.
- **No shared code.** It is built on `vti-oob-server` directly and does not use the kit.

### 3.7 The wallet adds a new sign-in service

A Keyring change, needed by both the kit's sign-in and the OIDC provider.

| Screen | Copy | Then |
|---|---|---|
| Unchecked code | "A sign-in code from an app you haven't used" · "It says it is from:" · domain and path · "Nothing has been checked or sent yet." · "Check it" / "Not now" | "Check it" resolves and verifies the DID |
| New app | "Sign in to a new app?" · the portal's host · where the DID's domain and path differ from it, "Its identifier is hosted at …" · "You haven't signed in here before. It will know you by an identity made only for it." · "Continue" / "Not now" | "Continue" makes the identity, adds the app, then the existing number and approval screens |
| Not checked | "This app couldn't be checked, so nothing was signed in." | nothing is sent |
| Refused | "This app didn't let you in. If it only admits people it knows, send this identifier to whoever runs it." · the persona DID · "Copy identifier" | the app and identity are kept for the next try |

- **Until this ships**, a sign-in works where a linked agent's vault holds a `did-self-issued` entry for the service, made
  by hand with `pnm vault upsert`: a persona as principal, its `contextId`, the service's DID as a `did` target, status
  `active`, and a label that is not the wallet's own sign-in label. Read in the code (§2), not yet tried. Fallback: sign-in only for joined communities and
  Farms.
- Nothing is resolved before "Check it" for a code read from a camera or pasted, and nothing is sent to the service
  before "Continue". "Not now" records nothing.
- A DID that does not verify, a missing `https` `SignInPortal`, or a portal or `TrustTaskHTTPS` host that breaks the host
  rules (VTI-LNK-060) ends at "Not checked".
- A method the wallet has no resolver for stops with `unsupported-vid` ("This code needs a newer version of the app.").
  A contact that does not name its host (not route A, VTI-LNK-119) also needs the domain-linkage check of VTI-LNK-120,
  made only after "Check it".
- **The identity is new and has to be made.** Community sign-in reuses the persona made at joining; there is none here.
  **Assumption:** the wallet mints a persona in the person's VTA on "Continue", in the context and on the DID host it
  uses for a joined community's persona. Fallback: the person picks an identity they already have, and the screen's
  second sentence changes.
- A claim has 120 seconds from `request`, which may not cover two screens and a mint. If it has passed, the app and
  identity are kept and the person is asked for a new code.
- "Refused" is shown when the service answers the identity step with `notAuthorized` or a refusal: the wallet cannot tell
  "not on the list" from another refusal, so the copy says "if".
- A requested delegation (`signingScope`) is refused for an app added this way.
- A community not yet joined is told apart by what its DID document advertises and keeps the "join first" message, now
  after "Check it". **Assumption:** the document is enough to tell; fallback: offer "add" for both.

### 3.8 Security and privacy

| Threat | What limits it | What remains |
|---|---|---|
| The application's server is taken over | only what was granted; revocation stops new reads | what was read is gone |
| The grant store is copied | secrets sealed (§3.5) | the seal key and the running process |
| **A connect code is copied to another page**, so a person approves for the wrong app | short lifetime | **The match number does not help**: it is computed from what the code carries. The label is the app's own claim until a checked name exists (P2) |
| **The number step is skipped** | the connect screen requires it | It is Keyring's convention only: approving the same request from the wallet's ordinary Requests screen asks no number, and another wallet need not ask one |
| **Someone else answers a "which VTA?" code first** with their own VTA, and the visitor's page fills with their data | the code is shown only on the visitor's screen; the visitor MUST confirm what arrived (§3.2) | **The answer is not authenticated**: confirmation relies on the visitor noticing |
| The answer names a hostile or internal host | host rules on the VTA DID and mediator (§3.3) | a public host of the attacker's choosing is still contacted |
| **A sign-in code is relayed** from the real site to a phishing page (QR phishing) | the wallet shows the portal's host before approval (VTI-LNK-104) | **Not mitigated for a camera scan**: there is no page origin to compare (VTI-LNK-105), and an approval signs the attacker's browser in |
| One sign-in sets a session in another browser | the binding of §3.4 | |
| A code makes the wallet contact a host | nothing is fetched before "Check it"; host rules | the host learns the person checked |
| One DID names a portal on a host its owner does not control | both are shown | the person must read both |
| Apps match a person across apps | one identity per app | persona DID documents name the same VTA's mediator and DID host, which can correlate them |
| The "which VTA?" answer identifies a person | the wallet asks before sending it | the site keeps it |

### 3.9 What this repository would take

Gaps in `vta-hcp-client`, each useful on its own; the kit's TypeScript path needs none of them:

| Gap | Tier |
|---|---|
| R1. A host-supplied grant store, with §3.5's rules | P1 |
| R2. The "which VTA?" connect scan of §3.3, once the asks of §5, G3, are answered | P1 |
| R3. Create (`hcp/entries/create`) | P1 |

Two later items are not client gaps alone and are not asked for here: a one-scan offer made before the VTA is known, and
over DIDComm as well as TSP (R4), and an application identity in a grant request that the VTA and wallet can check (R5).
Each touches the specification or the VTA and would come as its own proposal.

### 3.10 Wallet changes (Keyring)

| Change | Tier | Without it |
|---|---|---|
| Add a new sign-in service on first use, making its identity (§3.7) | P1 | a hand-made vault entry, or joined communities only |
| Keep a connection: accept a persistent request and send `hcp/grants/elect` | P2 | temporary grants, 24 hours at most |
| Send `hcp/grants/fetch-request` for one scan | P2 | the connect scan with its number |
| Show a checked app name on the approval | P2 | the app's own label |

## 4. Constraints (cited)

- HCP 2.0-draft-4, spec 1.5: "This specification defines two: the HTTP Binding (9) and the MCP Binding
  (10)." A Trust Task carriage is not an HCP binding. Whether HCP may be carried another way is open
  upstream (`loyalagents/hcp-spec` #53, #81, #88, as read on 2026-12-17).
- [`hcp.md`](hcp.md) targets HCP 2.0-draft-3; the wire behaviour is the VTA's.
- `vta-hcp-client/src/lib.rs`: "`hcp/*` is refused over REST, so a VTA advertising neither is
  `VtaError::NoMatchingProtocol`, never a downgrade."
- VTI-LNK-040, -046, -050, -060, -101, -102, -104, -105, -118, -119, -120 (`spec/07a-links.md`), as in §2, §3.3, §3.7
  and §3.8. No requirement changes; §3.3 departs from VTI-LNK-046 in P0.

## 5. Decisions for the maintainers

Recommendation first in each.

**G1. Create the developer kit repository.** Recommendation: `vta-developer-kit` under `OpenVTC`, Apache-2.0, with the
proposer able to push branches and open pull requests; the proposer is an organisation member and cannot create
repositories. Pro: the libraries, contract tests and module change together, and belong to no existing repository.
Con: one more repository to own and set up CI for. Alternative: start under another organisation and transfer it later.

**G2. Take the Rust client gaps R1 to R3 (§3.9) here.** Recommendation: yes, as ordinary pull requests to `vta-hcp-client`; the
proposer can write them for review. Pro: every consumer of the published crate gets them. Con: review load, and a store
of secrets becomes part of a published interface. Alternative: keep them in the kit, which forks the client's behaviour.

**G3. Specify the connect scan.** Recommendation: register the `vta-ask` and `hcp-connect` flows in the links
specification, with the match number, and define a Trust Task for the VTA answer to replace
`keyring/hcp/vta-answer/1.0`. Pro: any wallet and client can interoperate, and the number becomes a requirement. Con:
specification work, and Keyring moves. This repository's own rule is one client surface, Trust Tasks
(`CLAUDE.md:293-305`), and the answer is today a private DIDComm message type outside it. Alternative: they stay Keyring conventions, and R2 is not taken here.

The OIDC provider is asked about in [#3389][oidc], not here.

The proposer's own choices, with their fallbacks, are in §6; comment is welcome.

## 6. Assumptions (collected)

| Assumption | Where | Fallback |
|---|---|---|
| The maintainers create the repository | G1 | the kit starts elsewhere and is transferred |
| No consumer needs the HCP HTTP Binding or OAuth before P2 | §1 | a further module |
| An application's name is checked through a DID on its own domain | §3.9, R5 | the label stays the app's own claim |
| A new app sees an identity made for it | §3.7 | the person picks an existing identity |
| A portal on another host than the DID is accepted, showing both, since VTI-LNK-118 and -119 ask no further check of a `did:webvh` | §3.7 | require the same host, which refuses conforming services |
| A temporary grant's token is stored, protected as §3.5 says | §3.5 | not stored; the person connects again after a restart |
| The wallet can mint a persona for a new app | §3.7 | the person picks an existing identity |
| P0 can use Keyring's unregistered connect conventions | §3.3 | the visitor gives their VTA's address by hand |
| A hand-made vault entry signs in, as the code reads | §3.7 | sign-in only for joined communities and Farms |
| A community is told apart by its DID document | §3.7 | offer "add" for both |
| The VTI team's Python Trust Tasks library arrives in time for P2 | §1 | Python applications use the connect service |

## 7. Rejected alternatives

- **A connect service for every language.** It moves keys and plain data into a second process and ends end-to-end proof.
- **A module built before the native work.** It would be the first proof of the product and shape the interface.
- **A REST-shaped interface.** It would force native features into a legacy binding's limits.
- **The HCP HTTP Binding as the native path.** A VTA is reached by DID over a mediator and refuses `hcp/*` over REST.
- **Treating an approval to read as a sign-in.** They are separate operations and separate consent.
- **The kit inside this repository.** It is for application developers, in more than one language, on its own cadence.

## 8. References

- Steps: [`native-hcp-developer-plan.md`](native-hcp-developer-plan.md).
- [`hcp.md`](hcp.md), [`hcp-plan.md`](hcp-plan.md); [`vta-hcp-client`](../../vta-hcp-client/README.md);
  [`vti-oob-server`](../../vti-oob-server/README.md).
- VTI specification `spec/07a-links.md`; HCP 2.0-draft-4; `OpenVTC/rp-sdk-js`.
- [OIDC provider proposal][oidc].
