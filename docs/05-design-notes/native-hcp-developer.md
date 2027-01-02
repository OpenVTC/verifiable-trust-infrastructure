# A developer kit for native HCP and wallet sign-in

Status: **design, partly built.** The maintainers reviewed the proposal and agreed it, with the changes recorded in §5.
Most of it has since been built in [`OpenVTC/vta-developer-kit`][kit] and in this repository; "As built" below says what
was built, what differs and what is not built or not proven. No step that needs a real phone has been run on one. This
note and its plan were to move to the kit repository once it existed; they have not moved, and the kit points here.
Companion to: [`native-hcp-developer-plan.md`](native-hcp-developer-plan.md) (the steps).
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-30.

[oidc]: https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3449
[kit]: https://github.com/OpenVTC/vta-developer-kit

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

## As built (2026-12-30)

Read at the kit's `main` `10a58a1`, this repository's `main` `f16391ef8`, `dtgwg-vti-spec` `3bf3325`, Keyring `main`
`92136a5` and `bmiller59/openvti-starter` `6c4aa0b`. The kit's packages and crates are pre-release and unpublished.

**Built.**

| Part | Where | What it has been run against |
|---|---|---|
| Interface, fake, contract cases, vectors, demo (step 1) | kit `spec/`, TypeScript and Rust bindings | the fake |
| TypeScript HCP client, grant store, connect scan, open one scan, persistent grants (steps 4, 10d, 14) | kit `packages/hcp` | a fake VTA; the lab below |
| Rust client gaps R1 to R4, persistent grants (steps 2, 3, 6, 10b, 14) | this repository (#3448): `vta-hcp-client` 0.18.0, `vta-sdk` 0.123.0 on crates.io; step notes in [the assumptions file][assumed] | tests over a scripted wire; `hcp_e2e` (a test VTA and embedded mediator) for create, restart, revoke and persistence, not the scans |
| Sign-in, Rust and TypeScript (steps 7, 9) | kit `crates/vta-kit-signin`, `packages/signin` | tests with a simulated wallet |
| Inbound cookies on `HttpContext`; the OIDC provider | this repository (#3449; `vti-oidc-provider` is not published) | the provider's [own lab](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/oidc-provider-lab-results.md), stand-in wallet |
| Connect service and a standard-library Python client of it (step 13; step 12's fallback) | kit `modules/connect-service`, `examples/python-connect` | a fake VTA only |
| School demo sites on the TypeScript library (step 5, not done) | `openvti-starter` `examples/hcp-schools` | the fake; its README reports a partial pass with Keyring in an Android emulator |

The kit's CI passed at `10a58a1`, including the native tests with `modules/` deleted. Its lab (a real VTA and mediator, a
stand-in wallet, no phone) recorded 16 passes and 4 cases not run on VTA 0.100.0 (`lab/RESULTS.md`, 2026-12-20): connect
by number and by connect scan, create, restart, revoke, election of a persistent grant, and the open one scan
(`fetch-request` 0.1) over DIDComm and TSP. The lab driver supplied the site's mediator inbox and TSP carrier. The kit's
`docs/KNOWN-LIMITS.md` reports a later run on VTA 0.111.0 (15 passed, 5 not run). Both predate the VTI commit the kit
now pins. The lab has no sign-in case.

**Differs from the proposal.**

- **The libraries do not yet connect from a code by themselves.** `packages/hcp` has a DIDComm connector only: the site's
  mediator inbox, which both scans need, and a TSP carrier over a mediator are the host's to supply, since the published
  packages have neither. A typed VTA address needs no inbox; the school sites use that and leave one scan off.
- **Rust has no implementation of the kit's interface.** A Rust application uses `vta-hcp-client` directly; the shared
  contract cases reach it only through the connect service. No plan step writes one.
- **The scans are not in the interface.** `requestAccess` takes a VTA; the connect scan and one scan are calls on the
  TypeScript implementation. `requestAccess` is temporary only; asking to keep a grant is a separate call.
- **The TypeScript library also accepts Keyring's unsigned answer** (`keyring/hcp/vta-answer/1.0`), by default, because
  the wallet sends nothing else. VTI-LNK-141 asks the wallet for the signed `hcp/grants/vta-answer`, and VTI-LNK-142 has
  the site ignore an answer with no proof. Neither departure is in the divergence register (Appendix F). The Rust connect
  scan accepts the signed answer only, so it does not work with today's Keyring.
- **TypeScript sign-in carries its own `auth/oob` host**, the fallback of §3.4: `@openvtc/rp-sdk` 0.4.0 serves 0.1 only.
  It serves only the attested exchange (`claim` 0.2, `prove` 0.3, `respond` 0.3), so a service at key assurance level 2
  or 3 cannot use it (VTI-KEY-087). The Rust host gets both exchanges from `vti-oob-server`.
- **The grant store in TypeScript** has file and memory backends and a host-supplied one, no OS keyring. Whether the Rust
  and TypeScript stores open each other's records has not been tested.
- **The connect service came before steps 5, 8, 10c and 11**, against §3.1's rule 8. It is under `modules/` and nothing
  native depends on it.

**Not built.**

- **Keyring** (§3.10): adding a new sign-in service, sending `fetch-request`, sending the signed answer and electing a
  persistent grant are none of them in its `main`.
- **A checked app name** (R5, step 11), including its design.
- **A native Python client** (step 12). No Python Trust Tasks library was found in `dtgwg-trust-tasks-tf` to build on.

**Not proven live:** anything on a physical phone; a real wallet signing a sign-in or a signed answer; `fetch-request`
0.2; a persistent token renewed at its horizon; the Rust connect scan and one scan against a VTA and mediator; the
connect service and the Python client against a real VTA.

[assumed]: https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/native-hcp-developer-assumptions.md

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
| P0 | A TypeScript app connects a visitor from one code, with a number to type (a stopgap, §3.3), reads what they approved, keeps the temporary grant over a restart until it expires, and stops on revoke |
| P1 | The visitor connects with one scan and no number; apps also sign a visitor in, including an app the wallet has not met, in TypeScript and Rust; the Rust client gaps R1 to R4 |
| P2 | A connection the person chooses to keep, a checked app name, a Python client on the VTI team's planned Trust Tasks library; the connect service |

## 2. What it stands on (read on 2026-12-30)

- **Releases.** HCP is not in the current named release, Fig ([`RELEASES.md`](../../RELEASES.md)): `release/fig` has no
  `vta-hcp` crates. The kit builds on `main` until Ginkgo, pinned to one commit (its `docs/VTI-DEPENDENCIES.md`).
- **Rust HCP client.** [`vta-hcp-client`](../../vta-hcp-client/README.md) 0.18.0 asks for a grant and reads and writes
  under it over one mediator session, TSP else DIDComm, handing the caller a handle and never the token. It creates
  entries, keeps grants across restarts, asks for persistent ones and renews them, runs the connect scan, and offers one
  scan with the VTA known or not. A renewal the VTA refuses only for now keeps the grant (#3623, after the commit read
  above). Most of its tests run over a scripted wire.
- **VTA.** It serves `hcp/*` behind the non-default cargo feature `hcp`, and refuses `hcp/*` over REST
  ([`hcp.md`](hcp.md)). A grant is temporary by default (4 hours, 24 at most). A persistent one is a separate election by
  the person (`hcp/grants/elect`), is renewed by `hcp/grants/renew` with no token, and lapses past the renewal horizon.
  It fetches from a one-scan site with `fetch-request` 0.1.
- **Wallet, grants.** Keyring approves temporary grants only: it declines any other (`approveFlow.ts`), and its "keep it
  connected" act is a stub that sends nothing (`keepConnected.ts`).
- **Wallet, connect.** It answers the "which VTA?" code with its own unsigned message (`vtaAsk.ts`) and goes on to the
  connect link and match number. It does not send `hcp/grants/fetch-request`.
- **Sign-in.** [`vti-oob-server`](../../vti-oob-server/README.md) implements the service side of `auth/oob/*` with a
  host trait, `OobHost`, and hands the host the request's cookies. The browser makes a key, signs `request` and `redeem`
  with it, and `request` is accepted only from the service's own origin. It serves an operational and an attested
  exchange; its README lists the versions.
- **Wallet, sign-in.** Keyring signs in to a community it has joined, to a VTA Farm it claimed an agent from, and to a
  service for which a linked agent's vault holds an entry it did not make itself (`signInSteps.ts`). It has no way to
  add a service it has not met.
- **Wallet rules for sign-in** (`spec/07a-links.md`). Before any network use a wallet shows who the code claims to be,
  marked unverified, as domain and path, and waits (VTI-LNK-050). It acts only for a service in its own records, and
  sends nothing to another until the person has added it (VTI-LNK-101). The verified DID document must list a
  `SignInPortal` (VTI-LNK-102). Host rules apply to every host it contacts (VTI-LNK-060).
- **Published TypeScript pieces** (Apache-2.0): the kit pins `@openvtc/trust-tasks` 0.32.3, `-proof` 0.2.11, `-tsp`
  0.3.3, `vti-didcomm-js` 0.18.0 and `rp-sdk` 0.4.0; all but `rp-sdk` have newer releases.
- **A worked example.** `dtgwg-trust-tasks-tf/examples/hcp-demo-ts` runs HCP as Trust Tasks over TSP between a toy
  provider and two clients in one process, with no network.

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
   library (the Python client), which does not hold the connect service back. The maintainers set the same order across
   proposals: the native libraries are built before the OIDC provider and the connect service.

### 3.2 The SDK interface

A written specification in the kit, a binding per language, and language-neutral contract tests.

| Interface operation | HCP operation | Trust Task | `vta-hcp-client` |
|---|---|---|---|
| `requestAccess`, returns a connection | grant request | `hcp/grants/request` | `request_access_on` |
| `waitForGrant` | grant decision | resubmission on the thread | `wait_for_grant` |
| `query` | Query | `hcp/entries/query` | `query` |
| `getEntry` | Get entry | `hcp/entries/get` | `get_entry` |
| `createEntry` | Create | `hcp/entries/create` | `create_entry` |
| `reviseEntry` | Revise | `hcp/entries/revise` | `revise_entry` |
| `withdrawEntry` | Withdraw | `hcp/entries/withdraw` | `withdraw_entry` |
| `readGrant` | Read own grant | `hcp/grants/read-own` | `read_grant` |
| `relinquish` | Relinquish own grant | `hcp/grants/relinquish` | `relinquish` |
| `reportSharing` | Report onward sharing | `hcp/shares/report` | `report_share` |
| `onEvent` | revocation, renewal, directive, expiry | `hcp/grants/revoked`; the client's `hcp/grants/renew`; directives arrive with query, get and read-own; expiry is local | `HcpObserver` |
| `connections` | local | none | `grants` |
| `confirm` | local: the visitor confirms what arrived | none | `confirm_grant` records it; the host enforces it |

- **A new connection is unconfirmed.** The application MUST show the visitor what arrived and have them confirm it before
  it uses or stores it (§3.3). Until `confirm`, reads are for display only, and writes and `reportSharing` fail.
  A contract test holds this. As built, such a write fails `not-connected` with reason `unconfirmed`, and reads carry
  `displayOnly`.
- A handle is opaque. No operation returns, logs or puts in an error an access token.
- Grants are temporary until P2; renewal, for a persistent grant, is internal and the caller sees an event.
- Errors are HCP's Core codes, plus `not-supported`, `unreachable`, `declined`, `expired`, `revoked`, `not-connected`.
- Governance operations are not in the interface; they belong to the person's Management Client.

A connection goes: code shown, VTA known, pending, granted, ended. It ends on a "no", a decline, expiry, revocation or
relinquishment. A wrong number denies the request, so the application sees it as not connected.

Sign-in is not an HCP operation, and has two halves (§3.4).

### 3.3 The connect scan

A site starts knowing no VTA. There are two ways: the **connect scan** below, which works with the wallet as it is and is
the P0 stopgap, and **one scan** (P1), which replaces it.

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
   and approves. The number is Keyring's convention: it is computed from what the code carries, so it does not stop a
   code relayed to another page, and it can be skipped (§3.8). It is not to be made a requirement.

**The flows are registered; the wallet's answer is not yet the specified one.** `vta-ask` and `hcp-connect` are in the
links specification's registry as a stopgap (VTI-LNK-140 to 149), and `hcp/grants/vta-answer` 0.1 is a published task
that the VTA signs (§5, G3). The number stays a Keyring convention. Keyring still sends its unsigned
`keyring/hcp/vta-answer/1.0`, which VTI-LNK-141 and -142 do not allow; the TypeScript library accepts it until the wallet
changes (`acceptLegacyAnswer`).
A signature shows which DID answered and that the answer was not altered; it does not show that the answerer is the
person at the screen, so the visitor's confirmation of §3.2 stays.
**Assumption:** accepting the unsigned answer is acceptable while it is all the wallet sends. Fallback: turn it off, and
the visitor gives the site their VTA's address by hand, which has no code and no number.

The client takes the first answer and ignores the rest. The same phone scanning twice is told the code was already
answered. A second phone is not told: its answer is ignored and it ends at the number or at expiry.

**Keeping a connection (P2).** The client asks with `grantType: persistent`; the VTA holds the approval until the
person elects (`hcp/grants/elect`, [`hcp.md`](hcp.md)), and the wallet asks them then. It needs the wallet to stop
declining such requests and to send the election (§3.10).

**One scan (P1).** The site shows one `hcp-fetch` code, the wallet sends `hcp/grants/fetch-request/0.2` to the person's
own VTA, the VTA fetches the site's signed request and pushes the grant after approval. There is no number and no private
message type, and the person approves in their own wallet. Because the VTA contacts the site before approval, the wallet
asks "tell this site your VTA's address?" before sending. Where it stands:

- **The task exists and the VTA serves it.** The wallet's `fetch-request` 0.2 does not require the site to know the VTA
  when it shows the code: the site learns it from the fetch.
- **The libraries do (R4).** `vta-hcp-client` and the TypeScript library make a code before the VTA is known, over
  DIDComm or TSP, and hold the push to the VTA that fetched.
- **The wallet does not send it yet** (§3.10).
- **The flow is registered** (`hcp-fetch`, VTI-LNK-132 to 139).
- **It is partly proven.** The kit's lab ran the TypeScript open offer against a real VTA and mediator with a stand-in
  wallet and `fetch-request` 0.1. The Rust starts and the known-VTA variant have not run live, and no phone has.

**A relayed code is a stated risk.** A code copied from the real site to another page still names the session that first
showed it, so an approval fills that session. Neither the match number nor one scan stops this, and nor does a checked
app name: the code really is the real site's, so the wallet would show the real site's name, which looks right to someone
on the other page. A checked name protects against a false label, not against relay. Sign-in has the same risk for a
camera scan, which cannot tell which page showed the code (rationale of VTI-LNK-105). It is limited, not prevented:

- the code is short-lived (at most 10 minutes) and the site hands its request over once;
- a grant is temporary by default (4 hours, 24 at most) unless the person separately chooses to keep it;
- the wallet lists the new connection, so the person can revoke it. Keyring lists HCP grants and revokes them; a grant
  made by one scan has to appear there too. Revoking stops new reads and does not recall what was read.

Where the wallet sees the page the link was activated on (the same device), a page-origin check like VTI-LNK-105's can
refuse a relayed page. That requirement covers `sign-in` only and compares with a portal origin from the service's DID
document. A connect or one-scan code names a `did:peer` with no origin, so using the check here needs a verified origin
for the site, which is part of the checked-name design (R5), and a rule for these flows. Keyring does not make the check
today. Anyone who sees a code can also fetch it first with their own VTA, so the visitor's confirmation of §3.2 stays.

### 3.4 Sign-in

The application is the `auth/oob` service: a `did:webvh` whose document lists `TrustTaskHTTPS` and `SignInPortal`. It has
two halves:

- **Browser half** (small, no dependencies): makes the throwaway key, signs `request` and `redeem`, shows the code and
  the two-digit number, and asks the person to confirm the identity that signed in.
- **Server half**: the `OobHost` (Rust, on `vti-oob-server`) or its TypeScript equivalent. It receives the persona DID
  that approved, once.

**Binding rule.** The server binds each sign-in request to the browser that started it and gives the session only to
a `redeem` from that browser, so a sign-in started in one browser cannot set a session in another.

- `vti-oob-server` now hands a host the request's cookies (`HttpContext::with_cookies`, merged with the OIDC provider,
  [#3449][oidc]), and the Rust server binds on that.
- The cookie is `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`. A fresh session id is issued at `redeem`; an id the
  browser brought is never reused.
- The browser key is a non-extractable WebCrypto key.

**Recommendation:** bring `@openvtc/rp-sdk` up to the served `auth/oob` versions and depend on it, for both halves in
TypeScript. **As built:** the fallback. The kit has its own TypeScript host and uses `rp-sdk` for the proof, link and QR
helpers only.

### 3.5 Keeping grants across restarts

Grants are kept where `vta-sdk`'s `SessionStore` already keeps the client identity (`ClientSecrets`): it picks a backend
(OS keyring, Azure Key Vault, a file only by explicit choice, or refusal). `SessionStore` is shaped around sessions, so
`vta-sdk` gets a general **sealed-record** API over the same backends, which knows nothing of HCP. The HCP grant record
type lives in `vta-hcp-client`, one per handle: VTA DID, thread id, grant id, the grant as answered without its token,
whether it is confirmed, the token and its end. TypeScript follows the same rules.

- **Surviving a restart** means: a temporary grant is used again after the restart until it expires (24 hours at most).
  Then the person connects again.
  As built, the API is `vta-sdk`'s `session::RecordStore`; TypeScript has no OS-keyring backend.
- **Secret-store backends** (keyring, Azure) protect the record themselves.
- **The plaintext file backend** takes a grant record only with a seal key the operator supplies: the client's key and the
  token are sealed with AES-256-GCM (the workspace's `aes-gcm`, as `vti-common/src/store/encryption.rs` uses it), with a
  fresh random 96-bit nonce on every write, never reused when a record is rewritten, and the record's key as associated
  data. With no seal key no grant is written, and after a restart the person connects again.
  Keeping an identity alone (`ClientSecrets::store`) is unchanged.
- A persistent grant (P2) stores no token: the client's key renews it. It lapses past the renewal horizon.
- The record is written before a grant is reported as granted. After a restart each grant is read (`read-own`) before it
  is served from; a revocation that arrived meanwhile ends the handle. A record that cannot be read ends its handle.

### 3.6 Modules

**Whose keys a service holds.** An optional service holds only its own: the connect service its client identities, grant
handles and tokens; the OIDC provider its service identity and token-signing keys. **A person's keys stay in their
VTA.**

**Connect service** (in the kit, Rust). For a language with no native library. Python is to be a native language (the
kit's Python client builds on the VTI team's library, P2) and uses the service only until then. A process beside the application that
holds them and offers the interface as JSON over a Unix socket or loopback, one
`POST /v1/<operation>` each. Callers authenticate with a configured secret; the application's name comes from its
configuration. It serves loopback only and needs a bearer secret, as `--listen` does in `vti-mcp-common`
(`vti-mcp-common/src/listen.rs:153,192`). **Proof stops at the service**: the application trusts it.

**OIDC provider** ([`oidc-provider.md`](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/oidc-provider.md), built in [#3449][oidc]). For software that only speaks OpenID
Connect. That note is the authority and is not repeated here. What connects the two:

- **First sign-in.** The provider is a service the person has not met. The maintainers agreed that adding it on a consent
  screen meets VTI-LNK-101; §3.7 is that screen. Until then a linked agent needs a vault entry for it made by hand (§3.7).
- **Admission.** The provider admits only DIDs on an allow list, so a person given a new identity must be able to send it
  to the operator first (§3.7).
- **The app behind it.** The wallet's approval names the provider, not the app. That proposal lists the specification
  changes that would name the app.
- **No shared code.** It is built on `vti-oob-server` directly and does not use the kit.

### 3.7 The wallet adds a new sign-in service

A Keyring change, needed by both the kit's sign-in and the OIDC provider. **Not built.**

| Screen | Copy | Then |
|---|---|---|
| Unchecked code | "A sign-in code from an app you haven't used" · "It says it is from:" · domain and path · "Nothing has been checked or sent yet." · "Check it" / "Not now" | "Check it" resolves and verifies the DID |
| New app | "Sign in to a new app?" · the portal's host · where the DID's domain and path differ from it, "Its identifier is hosted at …" · "You haven't signed in here before. It will know you by an identity made only for it." · "Continue" / "Not now" | "Continue" makes the identity, adds the app, then the existing number and approval screens |
| Not checked | "This app couldn't be checked, so nothing was signed in." | nothing is sent |
| Refused | "This app didn't let you in. If it only admits people it knows, send this identifier to whoever runs it." · the persona DID · "Copy identifier" | the app and identity are kept for the next try |

- **Until this ships**, a sign-in works where a linked agent's vault holds a `did-self-issued` entry for the service, made
  by hand with `pnm vault upsert`: a persona as principal, its `contextId`, the service's DID as a `did` target, status
  `active`, and a label that is not the wallet's own sign-in label. Read in the code; the kit shows no run of it. Fallback: sign-in only for joined communities and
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
| **A connect or one-scan code is relayed to another page**, so a person approves for someone else's session | a short-lived code handed over once; temporary grants by default; the connection is listed in the wallet and revocable | **A stated risk** (§3.3): neither the match number, one scan nor a checked name stops it, and what was read is gone |
| **A site claims a name that is not its own** | the person's own judgement of the label | the label is the app's own claim until a checked name exists (R5, P2) |
| **The number step is skipped** | the connect screen requires it | It is Keyring's convention only: approving the same request from the wallet's ordinary Requests screen asks no number, and another wallet need not ask one |
| **Someone else answers a "which VTA?" code first** with their own VTA, and the visitor's page fills with their data | the code is shown only on the visitor's screen; the visitor MUST confirm what arrived (§3.2) | **The answer is not authenticated**: confirmation relies on the visitor noticing |
| The answer names a hostile or internal host | host rules on the VTA DID and mediator (§3.3) | a public host of the attacker's choosing is still contacted |
| **A sign-in code is relayed** from the real site to a phishing page (QR phishing) | the wallet shows the portal's host before approval (VTI-LNK-104) | **Not mitigated for a camera scan**: there is no page origin to compare (VTI-LNK-105), and an approval signs the attacker's browser in |
| One sign-in sets a session in another browser | the binding of §3.4 | |
| A code makes the wallet contact a host | nothing is fetched before "Check it"; host rules | the host learns the person checked |
| One DID names a portal on a host its owner does not control | both are shown | the person must read both |
| Apps match a person across apps | one identity per app | persona DID documents name the same VTA's mediator and DID host, which can correlate them |
| The "which VTA?" answer identifies a person | the wallet asks before sending it | the site keeps it |

### 3.9 What this repository took

Gaps in `vta-hcp-client`, each useful on its own; the kit's TypeScript path needs none of them. All four merged in #3448:

| Gap | Tier | As built |
|---|---|---|
| R1. A host-supplied grant store, with §3.5's rules; with it, the general sealed-record API in `vta-sdk` | P1 | `GrantStore`, `session::RecordStore` |
| R2. The "which VTA?" connect scan of §3.3, with the signed answer task | P1 | `connect_scan`; not run live |
| R3. Create (`hcp/entries/create`) | P1 | `create_entry` (0.2) |
| R4. One scan with a code made before the VTA is known, over DIDComm as well as TSP (§3.3) | P1 | `open_scan::OpenOffer`; not run live |

One later item is not a client gap alone and is not part of this: an application identity in a grant request that the
VTA and wallet can check (R5). It touches the specification and the VTA and would come as its own proposal.

### 3.10 Wallet changes (Keyring)

None is in Keyring's `main` (2026-12-30).

| Change | Tier | Without it |
|---|---|---|
| Add a new sign-in service on first use, making its identity (§3.7) | P1 | a hand-made vault entry, or joined communities only |
| Keep a connection: accept a persistent request and send `hcp/grants/elect` | P2 | temporary grants, 24 hours at most |
| Send `hcp/grants/fetch-request` for one scan, after asking whether to tell the site the VTA's address | P1 | the connect scan with its number |
| Send the VTA's answer as the signed task, once published | P1 | Keyring's private message type |
| Show a checked app name on the approval | P2 | the app's own label |

## 4. Constraints (cited)

- HCP 2.0-draft-4, spec 1.5: "This specification defines two: the HTTP Binding (9) and the MCP Binding
  (10)." A Trust Task carriage is not an HCP binding. Whether HCP may be carried another way is open
  upstream (`loyalagents/hcp-spec` #53, #81, #88, as read on 2026-12-17).
- [`hcp.md`](hcp.md) targets HCP 2.0-draft-3; the wire behaviour is the VTA's.
- `vta-hcp-client/src/lib.rs`: "`hcp/*` is refused over REST, so a VTA advertising neither is
  `VtaError::NoMatchingProtocol`, never a downgrade."
- VTI-LNK-040, -046, -050, -060, -101, -102, -104, -105, -118, -119, -120 (`spec/07a-links.md`), as in §2, §3.3, §3.7
  and §3.8. No requirement changes. The departure from VTI-LNK-046 ended when the flows were registered; the unsigned
  answer of §3.3 departs from VTI-LNK-141 and -142.
- VTI-KEY-087: a service at key assurance level 2 or 3 does not serve the attested exchange.

## 5. Decisions

Taken by the maintainers in review:

- **G1.** They will create `vta-developer-kit` under `OpenVTC`: Apache-2.0, signed commits with DCO. (Created.)
- **G2.** Yes to the Rust client gaps R1 to R3, and then R4 on the same terms, written by us and reviewed here. A
  general sealed-record API goes into `vta-sdk`; the HCP grant record type stays in `vta-hcp-client`. We open the
  specification pull request registering the `hcp-fetch` flow alongside R4.
- **G3.** Yes to specifying the connect scan: the VTA's answer becomes a signed Trust Task. The match number is not made
  a requirement. One scan is brought forward and the connect scan is the P0 stopgap.
- **Python.** The VTI team builds a Python Trust Tasks library with DIDComm and TSP; the kit's Python client builds on
  it.
- **Sign-in binding.** Depend on the `vti-oob-server` inbound-cookies change.
- **Order.** Design both proposals now; build the native libraries before the OIDC provider and the connect service.
  TypeScript before the Rust gaps is fine.

- **G4. A relayed code.** Ship one scan and design the checked app name (R5) next. Relay is a stated risk, limited as
  §3.3 says; a checked name does not stop it. **Assumption:** "next" means R5's design follows one scan and R5 stays in
  P2; fallback: move it to P1.

The OIDC provider is decided in [its own note](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/oidc-provider.md), not here.

## 6. Assumptions (collected)

| Assumption | Where | Fallback |
|---|---|---|
| No consumer needs the HCP HTTP Binding or OAuth before P2 | §1 | a further module |
| An application's name is checked through a DID on its own domain | §3.9, R5 | the label stays the app's own claim |
| A new app sees an identity made for it | §3.7 | the person picks an existing identity |
| A portal on another host than the DID is accepted, showing both, since VTI-LNK-118 and -119 ask no further check of a `did:webvh` | §3.7 | require the same host, which refuses conforming services |
| A temporary grant's token is stored, protected as §3.5 says | §3.5 | not stored; the person connects again after a restart |
| The wallet can mint a persona for a new app | §3.7 | the person picks an existing identity |
| The TypeScript library may accept Keyring's unsigned answer until the wallet signs | §3.3 | the visitor gives their VTA's address by hand |
| One scan needs no new Trust Task version | §3.3 | a new `fetch-request` version, which keeps one scan waiting |
| A hand-made vault entry signs in, as the code reads | §3.7 | sign-in only for joined communities and Farms |
| A community is told apart by its DID document | §3.7 | offer "add" for both |
| The VTI team's Python Trust Tasks library arrives in time for P2 (not found yet) | §1 | Python applications use the connect service |

## 7. Rejected alternatives

- **A connect service for every language.** It moves keys and plain data into a second process and ends end-to-end proof.
- **A module built before the native work.** It would be the first proof of the product and shape the interface.
- **A REST-shaped interface.** It would force native features into a legacy binding's limits.
- **The HCP HTTP Binding as the native path.** A VTA is reached by DID over a mediator and refuses `hcp/*` over REST.
- **Treating an approval to read as a sign-in.** They are separate operations and separate consent.
- **The kit inside this repository.** It is for application developers, in more than one language, on its own cadence.

## 8. References

- Steps: [`native-hcp-developer-plan.md`](native-hcp-developer-plan.md).
- [The kit][kit] (`docs/assumptions.md`, `docs/KNOWN-LIMITS.md`, `lab/RESULTS.md`); [the assumptions made building
  this repository's steps][assumed].
- [`hcp.md`](hcp.md), [`hcp-plan.md`](hcp-plan.md); [`vta-hcp-client`](../../vta-hcp-client/README.md);
  [`vti-oob-server`](../../vti-oob-server/README.md).
- VTI specification `spec/07a-links.md`; HCP 2.0-draft-4; `OpenVTC/rp-sdk-js`.
- [OIDC provider](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/oidc-provider.md).
