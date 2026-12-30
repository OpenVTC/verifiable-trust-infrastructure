# Plan: the native HCP and sign-in developer kit

Status: **partly carried out.** The maintainers agreed [`native-hcp-developer.md`](native-hcp-developer.md) as a design.
Each step below says how far it got; the note's "As built" section has the evidence and limits. It was to move to the
developer kit repository ([`OpenVTC/vta-developer-kit`](https://github.com/OpenVTC/vta-developer-kit)) once that existed;
it has not moved.
Companion to: [`native-hcp-developer.md`](native-hcp-developer.md) (design and decisions).
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-30.

The design note is normative; where this plan and the note disagree, the note wins and this plan is the bug. `§n` means
the note's section n.

## 0. Baseline and conventions

- **Planning baseline** (the state column is as of 2026-12-30). This repository `main` `27fd872f4` (HCP is not in the
  current named release, Fig, so the work builds on `main` until Ginkgo); VTI specification `b72a2f2`;
  `OpenVTC/openvti-keyring` `154b29f`; `OpenVTC/rp-sdk-js` `77aa04a`; `dtgwg-trust-tasks-tf` `221112ab`; all read on
  2026-12-17.
- **Tiers.** P0, P1 and P2 each work on their own, and none depends on a later one (note §1).
- **Order.** Every native step comes before the connect service (step 13) and before the OIDC provider is built. The
  provider has its own plan ([`oidc-provider-plan.md`](https://github.com/OpenVTC/verifiable-trust-infrastructure/blob/main/docs/05-design-notes/oidc-provider-plan.md)); its inbound cookies on
  `vti-oob-server`'s `HttpContext`, which step 7 needs, merged with it (#3449).
- **Before steps 2, 3, 6 and 10**, re-read `vta-hcp-client` against current `main`; this plan was read at the baseline.
- **Changes in this repository** follow its rules: conventional titles, signed and signed-off commits, no `version =`
  edits, `#[non_exhaustive]` for types that will grow.

## 1. Steps

```mermaid
flowchart LR
    S1["1 interface, demo"] --> S4["4 TypeScript HCP"]
    S1 --> S2["2 grant store (here)"]
    S1 --> S3["3 connect scan (here)"]
    S4 --> S5["5 school sites, native"]
    S1 --> S6["6 create (here)"]
    S1 --> S7["7 Rust sign-in"]
    S1 --> S8["8 wallet adds an app"]
    S4 --> S9["9 TypeScript sign-in"]
    S7 --> S9
    S4 --> S10["10 one scan"]
    S8 --> S11["11 checked name"]
    S4 --> S12["12 Python client"]
    S2 --> S13["13 connect service"]
    S5 --> S13
    S6 --> S13
    S9 --> S13
    S10 --> S13
    S11 --> S13
    S4 --> S14["14 keep a connection"]
    S14 --> S13
```

*A longest chain is 1, 4, 9, 13. Steps 2 and 3 do not block step 4, since the TypeScript library does both itself and
takes its link and number vectors from step 1. Step 10 replaces the connect scan of step 4 as the usual way in. Step 12 waits on an upstream library, so step 13 does not wait on it.*

| Step | What | Tier | Repository | Who | State, 2026-12-30 |
|---|---|---|---|---|---|
| 1 | SDK specification, contract tests, demo site | P0 | developer kit | kit maintainers | built |
| 2 | Grant store in `vta-hcp-client` (R1) | P1 | this one | proposer, maintainers review | merged (#3448) |
| 3 | Connect scan in `vta-hcp-client` (R2) | P1 | this one; specification | proposer, maintainers review | merged (#3448); not run live |
| 4 | TypeScript library, HCP | P0 | developer kit | kit maintainers | built; inbox and TSP carrier not provided |
| 5 | School demo sites run on it | P0 | `openvti-starter` | proposer | not done: no physical phone |
| 6 | Create in `vta-hcp-client` (R3) | P1 | this one | proposer, maintainers review | merged (#3448) |
| 7 | Rust sign-in: server and browser halves | P1 | developer kit | kit maintainers | built; no real wallet |
| 8 | The wallet adds a new sign-in service | P1 | Keyring | Keyring maintainers | not built |
| 9 | TypeScript sign-in: server and browser halves | P1 | developer kit | kit maintainers | built (own host); no real wallet |
| 10 | One scan (R4) | P1 | this one, Keyring, kit; specification | proposer; Keyring and VTI maintainers review | 10b, 10d built; 10a partial; 10c not built |
| 11 | A checked app name (R5) | P2 | Keyring, its own proposal | Keyring maintainers | not built |
| 12 | Python client | P2 | developer kit | kit maintainers | native not built; stdlib client of step 13 |
| 13 | Connect service | P2 | developer kit | kit maintainers | built; fake VTA only |
| 14 | Keep a connection (`hcp/grants/elect`) | P2 | Keyring, kit | Keyring and kit maintainers | libraries built; wallet not |

The kit maintainers are the proposer until the repository has others.

### Step 1: interface and demo (P0)

`spec/` with the interface of §3.2, TypeScript and Rust bindings, an in-memory fake, contract tests, link and number
vectors taken from Keyring's, and a demo site. The number vectors test compatibility with Keyring; the number is not
part of the interface.
- Contract tests cover every operation and error code, including that an unconfirmed connection refuses writes. The demo's source holds no task URI, key or token.
- CI deletes `modules/` and runs the native tests.

**As built:** in the kit's `spec/`, `packages/interface` and `crates/vta-kit-interface`. The demo runs on the fake;
CI deletes `modules/` before the native tests.

### Step 2: grant store (P1)

A general sealed-record API in `vta-sdk`, over the backends `SessionStore` uses and with no HCP type in it; §3.5's grant
record type in `vta-hcp-client`, stored through it.
- Dropping the client and building a new one over the store reads under the same temporary grant until it expires.
- On the file backend a raw read shows no private key or token in the clear, and with no seal key no grant is written.
- Two writes of one record use different nonces, and a record moved to another key does not open.
- A revocation made while the client was down ends the handle.

**Fallback:** a Rust application keeps the client alive, and after a restart asks the person to connect again.

**As built:** `session::RecordStore` in `vta-sdk`, `GrantStore` in `vta-hcp-client`, tested over a scripted wire and,
for a restart, in `hcp_e2e`. The OS keyring and Azure backends were not exercised.

### Step 3: connect scan (P1)

§3.3 in `vta-hcp-client`, passing step 1's vectors, with the host rules on the answered VTA DID and mediator. The VTA's
answer is read as the signed task of §5, G3, which is to be written first (`dtgwg-trust-tasks-tf`), with the two flows
registered in the links specification.
- Passes the link and number vectors; a second answer to one code changes nothing.
- An answered VTA DID or mediator that breaks VTI-LNK-060 is not contacted.
- An answer with no proof, or a proof that does not verify, is ignored.

**Fallback:** the Rust application takes a typed VTA address and calls `request_access`. There is then no code and no
number: the person approves from the wallet's Requests screen.

**As built:** `connect_scan`, reading the signed answer only; `hcp/grants/vta-answer` 0.1 and the two flows are
published. The camera scan, a real VTA and mediator, and the mediator inbox have not been run. Keyring does not send the
signed answer.

### Step 4: TypeScript library, HCP (P0)

§3.2, §3.3 and §3.5, over TSP and DIDComm, with `createEntry`, on the published packages of §2, starting from the
`hcp-demo-ts` example's flow.
- Passes the contract tests and shared vectors; the demo of step 1 runs on it with only setup code changed.
- A wrong number, expiry, a "no" and a decline each leave no grant. No log or error holds a token.
- A VTA DID or mediator that breaks the host rules is not contacted.
- The store tests of step 2 pass against it.

**As built:** `packages/hcp`. Its own connector is DIDComm only, and a site's mediator inbox and TSP carrier are the
host's to supply. It accepts Keyring's unsigned answer by default (note §3.3). Run against a fake VTA and in the kit's
lab with a stand-in wallet; not on a phone.

### Step 5: school demo sites (P0)

The sites call the library in process and drop the fork binary.
- Each site shows the visitor what arrived and waits for them to confirm it.
- **Done** when both pass connect, confirm, restart and revoke against a local VTA and mediator with a real phone, with no
  module.

**As built:** the sites in `openvti-starter` call the library in process, with a typed VTA address and one scan off.
Its README reports connect, confirm, restart and revoke (one site) with Keyring in an Android emulator. **Not done:** the
run on a physical phone.

### Step 6: create in Rust (P1)

`hcp/entries/create` in `vta-hcp-client`.
- Against a VTA built with `hcp`, an entry created under a grant with that action is read back; without the action it is
  refused `scope-denied`, and a repeated idempotency key creates nothing twice.

**Fallback:** the Rust path answers `not-supported`; TypeScript has it.

**As built:** `create_entry` (`hcp/entries/create/0.2`), shown against a test VTA in `hcp_e2e`.

### Step 7: Rust sign-in (P1)

`OobHost` over `vti-oob-server` with a pluggable record store, the service's DID document, a browser half, an example.
- Passes the `auth/oob` flow tests; returns the persona DID once.
- A `redeem` without the cookie the `request` was bound to gets no session; the session id is fresh; the cookie has the
  attributes of §3.4.

**As built:** `crates/vta-kit-signin` with a browser half and an example, its flow tests in CI. The example is not
reachable by a wallet; no real wallet has signed a grant.

### Step 8: the wallet adds a new sign-in service (P1)

The screens and rules of §3.7.
- Nothing is fetched before "Check it", nothing sent before "Continue"; host and path are shown.
- A host that breaks VTI-LNK-060, on the portal or the Trust Task endpoint, sends nothing.
- The persona is minted on "Continue"; a mint failure says so and adds nothing. An expired claim keeps the app and
  identity and asks for a new code.
- A refused identity can be copied and is reused on the next try.
- A joined community behaves exactly as before.

**Fallback:** until this ships, a linked agent gets a vault entry for the service by hand (§3.7); a lab run proves that
first. If it fails, sign-in works only for joined communities and Farms.

**As built:** not built. The vault-entry fallback below has no recorded run in the kit.

### Step 9: TypeScript sign-in (P1)

Both halves, passing step 7's vectors and binding test, with no Rust process. It brings `@openvtc/rp-sdk` up to the
served `auth/oob` versions and depends on it. **Fallback:** the kit implements its own.

**As built:** the fallback. `packages/signin` has its own host (attested exchange only, so not for a service at key
assurance level 2 or 3, VTI-KEY-087) and uses `rp-sdk` 0.4.0 for helpers. Its browser half is tested under Node, with no
real browser or wallet.

### Step 10: one scan (P1)

§3.3, "One scan". In order:

- **10a.** Prove the existing one-scan start (VTA known, TSP) against a live VTA and mediator, and record the result.
- **10b.** R4 in `vta-hcp-client`: a site with its own mediator makes a code before it knows a VTA, takes the first fetch
  whose sender proves itself as the VTA it names, over TSP or DIDComm, and holds the push to that VTA. The host rules of
  VTI-LNK-060 apply before the site contacts it.
- **10c.** Keyring sends `hcp/grants/fetch-request/0.2`, after asking whether to tell the site the VTA's address.
- **10d.** The TypeScript library offers the same code.
- **Specification:** the `hcp-fetch` flow is registered (VTI-LNK-132 to 139).

Done when, on a real phone, one scan and one approval fill the site with no number; refusing to tell the site sends
nothing; a declined approval pushes no grant; a second fetch of one code gets nothing; the visitor confirms what
arrived before it is used; and the new connection is listed in the wallet, where revoking it ends the reads. A relayed
code stays a stated risk (note §3.3).

**Assumption:** `fetch-request` 0.2 needs no change for a site that does not yet know the VTA (read, not run).
**Fallback:** the connect scan with the number.

**As built:** 10a is shown by tests, not live for a known VTA; 10b and 10d are built. The kit's lab ran the TypeScript
open offer with a real VTA and mediator, a stand-in wallet and `fetch-request` 0.1, over DIDComm and TSP. 10c is not
built, so the "done when" above is not met.

### Step 11: a checked app name (P2)

Its design follows step 10. It guards against a false label, not against a relayed code (note §3.3). First a short
design tying a per-visitor client key to the application's DID. Then the approval shows the checked domain,
and a code whose tie fails is refused. **Fallback:** the label is shown as the app's own claim, as today.

**As built:** not built or designed.

### Step 12: Python client (P2)

The HCP client of §3.2 in Python, on the Python Trust Tasks library the VTI team plans, with DIDComm and TSP bindings
(timing to follow). It is the native path for Python applications.
- Passes the contract tests and shared vectors; a Python demo connects, reads, survives a restart and is revoked.

**Fallback:** until the library exists, Python applications use the connect service (step 13).

**As built:** the native client is not built: no Python Trust Tasks library was found to build on.

### Step 13: connect service (P2)

§3.6's service on the Rust library. It was to start after every native step, step 5 included, except step 12 while that
waits on its library (note §3.1, rule 8).
- Passes the contract tests over its local API; no response or log holds a token.
- Refuses a non-loopback address and a caller with no or a wrong secret.
- An example in a language with no native library connects, survives a restart and is revoked through it.

**As built:** `modules/connect-service` and `examples/python-connect`, built before steps 5, 8, 10c and 11 were done.
Run against its fake VTA only.

### Step 14: keep a connection (P2)

The wallet accepts a persistent request and sends `hcp/grants/elect`; the libraries ask with `grantType: persistent` and
renew.
- A kept connection works after 24 hours and after a restart, with no stored token; one not elected stays temporary.
- Revocation ends it; a grant past the renewal horizon reads as ended.

**Fallback:** temporary grants, 24 hours at most.

**As built:** both libraries ask for and renew a persistent grant (`requestAccessPersistent` sits beside the interface
in TypeScript). The election ran with a stand-in wallet; renewal at the horizon has run only with fake clocks. Keyring
does not elect.

## 2. Testing summary

| Claim | Test | Where |
|---|---|---|
| Native works without modules | delete `modules/`, run `cargo test` and the TypeScript tests | kit CI |
| Interface behaviour and errors | contract tests | kit CI |
| No token reaches a caller, log or error | record every output, search for the issued token | kit CI |
| Secrets at rest are sealed | read the raw store | kit CI, `cargo nextest run -p vta-hcp-client` |
| Restart and late revocation | new client over a kept store; revoke while down | kit CI, this repository's tests |
| Sign-in | `auth/oob` flow tests; wrong number, expired, replayed, wrong cookie | kit CI |
| Wallet adds an app | screen and claim tests for each rule of §3.7 | Keyring CI |
| End to end | demo sites against a local stack with a real phone | by hand, results in the PR |

As of 2026-12-30 the kit's CI covers every row but the Keyring and end-to-end ones, which have not been run; the Rust
grant store is tested in this repository.
The camera scan and the phone's owner check are proved only on a real phone. Nothing here claims a hosted VTA result.

## 3. Blocked on whom

The repository (G1), the client gaps (G2), the signed answer task, the flow registrations and the inbound cookies are in.
What is left:

| Item | On whom | Blocks | Meanwhile |
|---|---|---|---|
| Wallet changes: add a service, send `fetch-request`, sign the answer, elect | Keyring maintainers | steps 8, 10c, 11, 14; dropping the unsigned answer | each step's fallback |
| A site mediator inbox and TSP carrier in the TypeScript library (the lab driver has both) | kit maintainers | scans without host code | a typed VTA address |
| The school run-book on a physical phone | proposer | step 5 | the fake and the emulator |
| Python Trust Tasks library with DIDComm and TSP bindings | VTI team (planned; timing to follow) | step 12 | the connect service (step 13) |
| Served `auth/oob` versions in `@openvtc/rp-sdk` | `rp-sdk-js` maintainers | dropping the kit's own host | the kit's own host |
