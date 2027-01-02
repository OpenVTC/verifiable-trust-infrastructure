# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.20.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.20.0...vta-hcp-client-v0.20.1) — 2027-01-02


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.19.0...vta-hcp-client-v0.20.0) — 2027-01-02


### Added

- **hcp-client**: Use a reply only when the VTA signed it ([#3690](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3690))

* fix(hcp-client): a refusal counts only when the VTA signed it

  The client checked who sent a refusal, not whether the VTA had signed it. A
  refusal without a valid proof by the VTA, or one that names another recipient,
  now changes nothing: the call fails with `UnexpectedReply` and the request
  counts as unanswered. One valid proof is enough, as for every other reply.

  Where a key's acknowledgement and its refusal of a removal notice arrive
  together, the first one recorded stands.



### Fixed

- **hcp-client**: Read a proof set in the one-scan flow ([#3671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3671))
- **hcp-client**: A refusal counts only when the VTA signed it ([#3660](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3660))

* fix(hcp-client): a refusal counts only when the VTA signed it

  The client checked who sent a refusal, not whether the VTA had signed it. A
  refusal without a valid proof by the VTA, or one that names another recipient,
  now changes nothing: the call fails with `UnexpectedReply` and the request
  counts as unanswered. One valid proof is enough, as for every other reply.

  Where a key's acknowledgement and its refusal of a removal notice arrive
  together, the first one recorded stands.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.18.0...vta-hcp-client-v0.19.0) — 2026-12-31


### Fixed

- **hcp-client**: Keep a grant whose renewal is refused only for now ([#3623](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3623))


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.17.0...vta-hcp-client-v0.18.0) — 2026-12-30


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.16.0...vta-hcp-client-v0.17.0) — 2026-12-29


### Fixed

- **auth**: A session answers only to its own token and subject

- An access token is accepted only for the subject of its session, and only
    while it is the token that session issued.
  - A login, and a refresh, store the session together with its token.
  - The assurance level is read from the session. A step-up counts only while its
    window is open.
  - A signed sign-in document must name its signer as the issuer.
  - A signed Trust Task is verified as its issuer's by default. The check that
    returns only the signer has a name that says so; the old name is deprecated.



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.15.0...vta-hcp-client-v0.16.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.14.0...vta-hcp-client-v0.15.0) — 2026-12-27


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.13.0...vta-hcp-client-v0.14.0) — 2026-12-26


### Fixed

- **vta**: Harden ACL bootstrap, step-up writes and auth challenges (VTI-ACL-059, ACL-053, SES-005/007, AUD-001, LNK-145) ([#3499](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3499))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.12.0...vta-hcp-client-v0.13.0) — 2026-12-23


### Added

- **hcp-client**: Native HCP client steps 2 to 14 - grant store, connect scan, create entries, open scan, persistent grants ([#3448](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3448))

* feat(vta-sdk): sealed records over the session store's backends

  A RecordStore keeps opaque records on the backends SessionStore uses. Secret-store backends hold them as they are; the plaintext file backend, or a custom backend that does not declare itself a secret store, takes a record only sealed under an operator-supplied key (AES-256-GCM, a fresh nonce per write, the storage key as associated data), and writes nothing without one.



### Fixed

- **vta-hcp-client**: Refuse a non-canonical request id and fix the one-scan vector's id (VTI-LNK-033) ([#3418](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3418))

A one-scan fetch link's request id (`_id`) is 16 to 32 bytes of unpadded
  base64url, 22 to 43 characters, with the unused bits of its last character zero
  (VTI-LNK-033). `FetchCode::with_request_id` and `FetchCode::parse` now refuse
  any other id: a length of 1 mod 4, more than 43 characters, or a last character
  that sets unused bits. The `hcp/grants/fetch-request` handler and the leg-B
  reader keep the schema's wider range, so no Trust Task peer is refused; every id
  `FetchCode::new` generates (32 random bytes) is canonical.

  The published one-scan vector's id did not round-trip (42 characters with an
  unused bit set); it is replaced by a canonical 43-character id and the fixture
  regenerated, which is now the source of truth over the plugin's generator. The
  VTA's HCP fetch tests use the same canonical id in place of 33-character ones.



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.11.0...vta-hcp-client-v0.12.0) — 2026-12-20


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.9.0...vta-hcp-client-v0.11.0) — 2026-12-18


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.8.0...vta-hcp-client-v0.9.0) — 2026-12-17


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.7.0...vta-hcp-client-v0.8.0) — 2026-12-17


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.6.0...vta-hcp-client-v0.7.0) — 2026-12-16


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.5.0...vta-hcp-client-v0.6.0) — 2026-12-15


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.4.0...vta-hcp-client-v0.5.0) — 2026-12-14


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.3.0...vta-hcp-client-v0.4.0) — 2026-12-13


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.2.0...vta-hcp-client-v0.3.0) — 2026-12-12


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-client-v0.1.0...vta-hcp-client-v0.2.0) — 2026-12-08


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-hcp-client-v0.1.0) — 2026-12-06


### Added

- **vta-hcp-client**: A published HCP Context Client library

Extract the Human Context Protocol Context Client out of vta-mcp into its
  own published crate, so every host that asks a person's VTA for a grant
  shares one client instead of hand-rolling one: vta-mcp's hcp_* tools now,
  and the vta-agent-memory Claude Code plugin, which drops its own copy.

  It is the other end of vta-hcp (the provider), so it is vta-hcp-client. A
  separate crate rather than a vta-sdk feature: the SDK's VtaClient::hcp_*
  methods are stateless typed calls, while this is a stateful component with
  its own lifecycle (grant handles, token custody, a notice listener) and its
  own consumers; keeping it out of vta-sdk keeps the SDK's API smaller and
  lets the client move at its own version. Its closure is vta-sdk and below,
  all published.

  What moved, unchanged in behaviour: the token (zeroized, never printed),
  scrub, grant handles, held-request resubmission on the request's own thread
  and payload never before retryAfter (read by vta_sdk::next_step::NextStep),
  persistent-grant renewal, revocation notices (verified as the VTA's, applied
  once, acknowledged every time), and choose_leg: one vta-sdk DIDCommSession,
  TSP > DIDComm from the VTA's DID document by service type, NoMatchingProtocol
  rather than REST (hcp.md 4.2), TSP on the session's one socket. A transport
  failure is returned (HcpError::NoAnswer), never resent: retry has one owner.

  The library returns typed results (GrantStatus, GrantInfo, Answer) and
  errors (HcpError with Operation and EndReason); wording is the host's.

  Added for hosts outside vta-mcp:
  - ClientSecrets::load_or_create / stored / store: the client identity kept
    in a vta-sdk SessionStore under hcp:<vta_did>, minted on first use; a
    stored session for another VTA, or not an Ed25519 did:key, is refused.
  - HcpObserver / HcpEvent: held, granted, ended, renewed, revoked (told after
    the acknowledgement), notice ignored, and the directives an answer carried.
    No event can carry a token.
  - NoticeLog: a durable record of handled notices, so one re-delivered after
    a restart is acknowledged but not handled again (MemNoticeLog by default).
  - request_access_on: a request on a thread the host chose and showed the
    person first; wait_for_grant: follow a hold up to a limit (resubmission,
    not retry); grant_covering / GrantInfo::covers; connect(); status().
  - Transport errors are scrubbed of the token they carried.



### Documentation

- **vta-hcp-client**: Record where the client came from

The crate started from vta-mcp's HCP client and the one written for the vta-agent-memory plugin (OpenVTC/vta-agent-memory#72). Say so in its README and crate docs, as that plugin's authors asked.



### Fixed

- **vta-hcp-client**: The cases the vta-agent-memory client settled: late grants, dead tokens, relinquish

Port the grant, notice, read-own and relinquish cases Brendan A. Miller and Alberto Leon settled against a fake VTA in vta-agent-memory (tests/hcp_a9.rs, tests/hcp_v1.rs), each test naming its case, and fix what they found:

  - A grant answer naming a grant a verified notice already revoked is refused, and its token never used; an ended handle is never brought back by a late answer.
  - A temporary grant's token past tokenExpiresAt, and any grant past its expiresAt, is not presented: the handle ends as Expired.
  - hcp:invalidToken or grantRevoked on a request under a grant forgets the grant at once (EndReason::TokenRefused).
  - A refused purpose and an unavailable relinquish keep the grant.

- **vta-hcp-client**: Review follow-ups to reply handling, threads, the token and the resolver

- A reply is read only when it names the VTA as issuer, answers the thread the request was sent on, and is that request's response, an error or a next step.
  - A thread is reserved under the lock before its request goes, and an ended thread is not used again; a thread id with a control character is refused.
  - wait_for_grant takes any max_wait without overflowing the clock.
  - The access token's string is moved into the zeroizing token, not copied, and the docs say exactly what is zeroed.
  - Notices are verified with the host's resolver when it gave one.
  - Re-export vta_sdk, whose types the API uses.


